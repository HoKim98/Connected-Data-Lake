//! What the Verilog machine promises, checked on the demo guest's own bodies.
//!
//! Two kinds of assertion live here. One is agreement: for every record, the
//! design must answer what the host machine answers, leave the same memory
//! and retire the same instructions, so a difference between the two is a
//! difference in the design rather than in the measurement. The other is
//! cost: the cycle counter must charge exactly what the design's options say
//! a port access, a taken transfer and a host handshake cost. No assertion
//! reads a clock.

use polyasm_format::{
    executable::{Opcode, instructions},
    syscall::Id,
};
use polytime_core::capability::Ground;
use polytime_machine_host::{
    HostMachine, HostMachineOptions,
    scenario::{Program, Scenario},
    step::STEP_BYTES,
};
use polytime_machine_verilog::{
    Machine, NoopMachine, VerilogMachine, VerilogMachineOptions, decode::fields,
};

/// How much room an emitted design is given.
const OBJECT_BYTES: usize = 1 << 20;

/// How wide a register file the design under test carries.
const REGISTERS: usize = 8;

/// The byte a copying record's source is filled with, as the demo fills it.
const FILLER: u8 = 42;

/// How many bytes one memory port access carries.
const WORD: u64 = 8;

fn options() -> VerilogMachineOptions {
    VerilogMachineOptions {
        address_bits: 32,
        branch_cycles: 0,
        cycle_limit: 1 << 34,
        host_call_cycles: 0,
        identity: 7,
        instruction_cycles: 1,
        memory_cycles: 0,
        module_prefix: "polytime".into(),
        register_bits: 64,
        reset_active_high: true,
        stack_bytes: 8 * 1024 * 1024,
    }
}

fn program() -> Program {
    Program::all().expect("the demo bodies build")
}

/// Answers what one record cost the design under the options given.
fn run(
    program: &Program,
    name: &str,
    options: VerilogMachineOptions,
) -> (u32, u64, u64) {
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    linear[..4096].fill(FILLER);
    let mut machine = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options,
    )
    .expect("the design takes the image");
    let record = program.record(name).expect("the record is there");
    let status = machine.enter(record).expect("the record runs");
    (status, machine.cycles(), machine.retired())
}

/// Answers how many port accesses and taken transfers one body makes.
fn shape(scenario: Scenario) -> (u64, u64) {
    match scenario {
        Scenario::Copy { bytes, repeats } => {
            let words = u64::from(bytes) / WORD;
            let repeats = u64::from(repeats);
            (2 * words * repeats, (words - 1) * repeats + repeats - 1)
        }
        Scenario::Malloc {
            bytes,
            repeats,
            zeroed,
        } => {
            let words = u64::from(bytes) / WORD;
            let repeats = u64::from(repeats);
            let stores = if zeroed { words * repeats } else { 0 };
            let inner = if zeroed && words > 0 {
                (words - 1) * repeats
            } else {
                0
            };
            (stores, inner + repeats - 1)
        }
        Scenario::Noop | Scenario::YieldNowByHost => (0, 0),
    }
}

#[test]
fn every_record_answers_what_the_host_machine_answers() {
    let program = program();
    let mut lent = vec![0; program.linear_bytes()];
    let mut lent_object = vec![0; OBJECT_BYTES];
    let mut synthesized = vec![0; program.linear_bytes()];
    let mut synthesized_object = vec![0; OBJECT_BYTES];
    lent[..4096].fill(FILLER);
    synthesized[..4096].fill(FILLER);
    let mut host = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut lent,
        &mut lent_object,
        HostMachineOptions {
            identity: 7,
            stack_bytes: 8 * 1024 * 1024,
            step_limit: 1 << 32,
        },
    )
    .expect("the machine takes the program");
    let mut design = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut synthesized,
        &mut synthesized_object,
        options(),
    )
    .expect("the design takes the image");
    for (record, named) in program.named().iter().enumerate() {
        let record = record as u32;
        let answered = host.enter(record).expect("the host machine runs it");
        let emitted = design.enter(record).expect("the design runs it");
        assert_eq!(answered, emitted, "{}", named.name);
        assert_eq!(host.retired(), design.retired(), "{}", named.name);
        assert_eq!(host.stack(), design.stack(), "{}", named.name);
        assert_eq!(*host.registers(), *design.registers(), "{}", named.name);
        assert_eq!(host.linear(), design.linear(), "{}", named.name);
    }
}

#[test]
fn a_design_that_never_stalls_spends_one_cycle_for_each_instruction() {
    let program = program();
    for named in program.named() {
        let (_, cycles, retired) = run(&program, named.name, options());
        assert_eq!(cycles, retired, "{}", named.name);
    }
}

#[test]
fn a_slower_clock_charges_every_instruction_the_same_multiple() {
    let program = program();
    for named in program.named() {
        let (_, cycles, retired) = run(
            &program,
            named.name,
            VerilogMachineOptions {
                instruction_cycles: 3,
                ..options()
            },
        );
        assert_eq!(cycles, 3 * retired, "{}", named.name);
    }
}

#[test]
fn memory_cycles_are_charged_once_for_each_port_access() {
    let program = program();
    for named in program.named() {
        let (accesses, _) = shape(named.scenario);
        let (_, quick, _) = run(&program, named.name, options());
        let (_, slow, _) = run(
            &program,
            named.name,
            VerilogMachineOptions {
                memory_cycles: 5,
                ..options()
            },
        );
        assert_eq!(slow - quick, 5 * accesses, "{}", named.name);
    }
}

#[test]
fn branch_cycles_are_charged_once_for_each_taken_transfer() {
    let program = program();
    for named in program.named() {
        let (_, taken) = shape(named.scenario);
        let (_, quick, _) = run(&program, named.name, options());
        let (_, slow, _) = run(
            &program,
            named.name,
            VerilogMachineOptions {
                branch_cycles: 7,
                ..options()
            },
        );
        assert_eq!(slow - quick, 7 * taken, "{}", named.name);
    }
}

#[test]
fn the_handshake_is_charged_only_where_a_host_call_stands() {
    let program = program();
    let slower = VerilogMachineOptions {
        host_call_cycles: 9,
        ..options()
    };
    let (_, quick, _) = run(&program, "host-timed-op-call", options());
    let (_, slow, _) = run(&program, "host-timed-op-call", slower.clone());
    assert_eq!(slow - quick, 9);
    let (_, quick, _) = run(&program, "constant-return", options());
    let (_, slow, _) = run(&program, "constant-return", slower);
    assert_eq!(slow, quick);
}

#[test]
fn a_thousand_passes_cost_a_thousand_times_what_one_pass_costs() {
    let program = program();
    for (once, repeatedly) in [
        ("copy-one-word", "copy-one-word-in-loop"),
        ("copy-one-cache-line", "copy-one-cache-line-in-loop"),
        ("copy-one-page", "copy-one-page-in-loop"),
        (
            "allocate-one-word-zeroed",
            "allocate-one-word-zeroed-in-loop",
        ),
        (
            "allocate-one-page-zeroed",
            "allocate-one-page-zeroed-in-loop",
        ),
        (
            "allocate-one-page-uninitialized",
            "allocate-one-page-uninitialized-in-loop",
        ),
    ] {
        let (_, single, _) = run(&program, once, options());
        let (_, many, _) = run(&program, repeatedly, options());
        assert!(many > single, "{repeatedly}");
        assert_eq!((many - single) % 999, 0, "{repeatedly}");
    }
}

#[test]
fn a_record_that_outruns_its_cycle_limit_is_given_up_on() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        VerilogMachineOptions {
            cycle_limit: 16,
            ..options()
        },
    )
    .expect("the design takes the image");
    let record = program
        .record("copy-one-page-in-loop")
        .expect("it is there");
    assert!(machine.enter(record).is_err());
    let record = program.record("constant-return").expect("it is there");
    assert!(machine.enter(record).is_ok());
}

#[test]
fn a_record_this_design_has_not_is_refused() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");
    assert!(machine.enter(program.named().len() as u32).is_err());
}

#[test]
fn a_host_call_answers_into_the_slice_it_was_given_or_refuses() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");
    let mut answers = [u64::MAX; 4];
    assert_eq!(
        machine
            .call(Id::RuntimeCurrentId as u32, &[], &mut answers)
            .expect("the design knows which one it is"),
        1
    );
    assert_eq!(answers[0], u64::from(options().identity));
    assert_eq!(answers[1], u64::MAX);
    assert!(
        machine
            .call(Id::RuntimeCurrentId as u32, &[], &mut [])
            .is_err()
    );
    assert!(
        machine
            .call(Id::TimeSleepRaw as u32, &[], &mut [0; 4])
            .is_err()
    );
    assert!(machine.call(u32::MAX, &[], &mut [0; 4]).is_err());
    assert!(
        machine
            .call(Id::EdmaRead as u32, &[0; 4], &mut [0; 4])
            .is_err()
    );
    assert!(
        machine
            .call(Id::RuntimeAbort as u32, &[0], &mut [0; 4])
            .is_err()
    );
}

/// Answers what any machine answers for one record, naming no machine.
fn through_the_boundary<const REGISTERS: usize>(
    machine: &mut impl Machine<REGISTERS>,
    record: u32,
) -> u32 {
    machine.enter(record).expect("the record runs")
}

#[test]
fn the_no_op_machine_and_this_design_are_reached_the_same_way() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");
    let record = program.record("copy-one-word").expect("it is there");
    assert_eq!(through_the_boundary(&mut machine, record), 1);

    let mut nothing = NoopMachine::<REGISTERS>::default();
    assert_eq!(through_the_boundary(&mut nothing, record), 0);
    assert!(nothing.linear().is_empty());
}

/// The register a lowering borrows to materialise what PolyASM folded in.
///
/// PolyASM adds an immediate and compares-and-branches in one instruction;
/// the directive family names neither, so whoever walks it must borrow a
/// register to hold the immediate and the comparison. That choice is the
/// backend's, which is why it is made here and not in either machine.
const SCRATCH: u8 = (REGISTERS - 1) as u8;

/// Answers the wire tag one opcode carries.
fn tag(opcode: Opcode) -> u32 {
    u32::from(opcode.tag())
}

/// Issues one directive of every kind, as a backend walking a record does.
fn direct<const WIDE: usize>(
    machine: &mut impl Machine<WIDE>,
    record: u32,
) -> usize {
    machine.open(record).expect("the record opens");
    machine.emit_const(1, 42).expect("a constant");
    machine.emit_move(2, 1).expect("a move");
    machine
        .emit_binary(tag(Opcode::Xadd64), 3, 1, 2)
        .expect("a sum");
    machine
        .emit_binary_constant(tag(Opcode::Xadd64U32), 3, 1, 16)
        .expect("a folded sum");
    machine
        .emit_unary(tag(Opcode::Zext8), 4, 3)
        .expect("an extension");
    machine
        .emit_load(tag(Opcode::XLoad64LeO32), 5, 1, 0)
        .expect("a load");
    machine
        .emit_store(tag(Opcode::XStore64LeO32), 5, 2, 8)
        .expect("a store");
    machine
        .emit_binary(tag(Opcode::Xult64), 6, 1, 2)
        .expect("a comparison");
    machine
        .emit_branch(tag(Opcode::BrIfXult64), 1, 2, 0, 0)
        .expect("a branch");
    machine.emit_jump(11).expect("a jump");
    machine.emit_frame_open(64).expect("a frame opening");
    machine.emit_frame_pointer(7).expect("a frame pointer");
    machine.emit_frame_close(64).expect("a frame closing");
    machine
        .emit_host_call(Id::TimeSleepRaw as u32)
        .expect("a host call");
    machine.emit_trap(3, 7).expect("a guard");
    machine.emit_return().expect("a return");
    16
}

/// Answers how many arms one emitted module carries.
fn arms(text: &str) -> usize {
    text.matches(": begin").count() - text.matches("default: begin").count()
}

/// Walks one record's PolyASM and directs the lowering, as a backend does.
///
/// Two PolyASM instructions do not correspond to one directive: an add of an
/// immediate must materialise the immediate first, and a compare-and-branch
/// must compare into a register the branch then reads. Both are the walk's
/// business, which is exactly what keeps them out of the machine.
fn walk<const WIDE: usize>(
    program: &Program,
    record: u32,
    machine: &mut impl Machine<WIDE>,
) -> usize {
    let body = program.bodies()[record as usize];
    let start = body[0] as usize;
    let bytes = &program.code()[start..start + body[1] as usize];

    let mut positions = Vec::new();
    let mut pc = 0_u32;
    let mut position = 0_u32;
    for frame in instructions(bytes, body[2]).expect("the body is framed") {
        positions.push((pc, position));
        position += 1;
        pc += u32::from(frame.advance());
    }
    let at = |target: u32| {
        positions
            .iter()
            .find(|(pc, _)| *pc == target)
            .map(|(_, position)| *position)
            .expect("the target names an instruction")
    };

    machine.open(record).expect("the record opens");
    let mut pc = 0_u32;
    for frame in instructions(bytes, body[2]).expect("the body is framed") {
        let fields = fields(frame, pc).expect("the operands read");
        let [first, second, _] = fields.regs;
        match frame.opcode() {
            Opcode::Xzero => machine.emit_const(first, 0).expect("a constant"),
            Opcode::Xconst64 => machine
                .emit_const(first, fields.immediate as u64)
                .expect("a constant"),
            Opcode::XLoad64LeO32 => machine
                .emit_load(tag(frame.opcode()), first, second, fields.immediate)
                .expect("a load"),
            Opcode::XStore64LeO32 => machine
                .emit_store(
                    tag(frame.opcode()),
                    first,
                    second,
                    fields.immediate,
                )
                .expect("a store"),
            Opcode::Xadd64U32 => machine
                .emit_binary_constant(
                    tag(frame.opcode()),
                    first,
                    second,
                    i64::from(fields.aux),
                )
                .expect("a folded sum"),
            Opcode::BrIfXult64 => machine
                .emit_branch(
                    tag(frame.opcode()),
                    first,
                    second,
                    0,
                    at(fields.target),
                )
                .expect("a branch"),
            Opcode::Ret => machine.emit_return().expect("a return"),
            opcode => panic!("the walk does not direct {opcode:?}"),
        }
        pc += u32::from(frame.advance());
    }
    position as usize
}

#[test]
fn one_directive_stream_reaches_both_machines_and_both_answer_for_it() {
    let program = program();
    let mut lent = vec![0; program.linear_bytes()];
    let mut lent_object = vec![0; OBJECT_BYTES];
    let mut synthesized = vec![0; program.linear_bytes()];
    let mut synthesized_object = vec![0; OBJECT_BYTES];
    let mut host = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut lent,
        &mut lent_object,
        HostMachineOptions {
            identity: 7,
            stack_bytes: 8 * 1024 * 1024,
            step_limit: 1 << 32,
        },
    )
    .expect("the machine takes the program");
    let mut design = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut synthesized,
        &mut synthesized_object,
        options(),
    )
    .expect("the design takes the image");

    let record = program.record("constant-return").expect("it is there");
    let directed = direct(&mut host, record);
    assert_eq!(directed, direct(&mut design, record));

    for (name, refused) in [("a vector step", true), ("an atomic step", true)] {
        assert_eq!(host.emit_vector(0, 1, 2, 3).is_err(), refused, "{name}");
        assert_eq!(design.emit_vector(0, 1, 2, 3).is_err(), refused, "{name}");
        assert_eq!(host.emit_atomic(0, 1, 2, 3).is_err(), refused, "{name}");
        assert_eq!(design.emit_atomic(0, 1, 2, 3).is_err(), refused, "{name}");
    }
    assert!(
        !host
            .emit_memory_constant(0, 1, 2, 8)
            .expect("the host answers"),
        "the host declines an expansion, as its capabilities say"
    );
    assert!(
        !design
            .emit_memory_constant(0, 1, 2, 8)
            .expect("the design answers"),
        "the design declines an expansion, as its capabilities say"
    );
    assert!(
        host.emit_call(record).is_ok(),
        "a machine with a step table can call a record"
    );
    assert!(
        design.emit_call(record).is_err(),
        "a design of one module per record has no stack to return through"
    );

    host.close().expect("the record closes");
    design.close().expect("the record closes");
    let text =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    assert_eq!(arms(&text), directed);
    assert_eq!(host.emitted().len(), (directed + 1) * STEP_BYTES);
}

#[test]
fn a_record_walked_from_polyasm_becomes_one_arm_for_each_directive() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");
    let record = program.record("copy-one-word").expect("it is there");
    let directed = walk(&program, record, &mut design);
    let written = design.close().expect("the record closes");
    assert_eq!(design.emitted_records(), 1);
    let text =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    assert_eq!(written, text.len());
    assert_eq!(arms(&text), directed);
    for position in 0..directed {
        assert!(
            text.contains(&format!("32'd{position}: begin")),
            "no arm stands at {position}"
        );
    }
    let last = text
        .split(&format!("32'd{}: begin", directed - 1))
        .nth(1)
        .expect("the last directive has an arm");
    assert!(
        last.contains("done <= 1'b1;") && !last.starts_with("\n        pc"),
        "the record answers at its last position rather than transferring"
    );
}

#[test]
fn nothing_unsynthesizable_is_written() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");
    let record = program.record("copy-one-cache-line").expect("it is there");
    walk(&program, record, &mut design);
    design.close().expect("the record closes");
    design.emit_top().expect("the top module is written");
    let text =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    for forbidden in ["initial", "$display", "$finish", "/*", "//"] {
        assert!(!text.contains(forbidden), "{forbidden} was emitted");
    }
    assert_eq!(
        text.matches('#').count(),
        text.matches(" #(").count(),
        "the only hash a synthesizable design carries opens a parameter list"
    );
    assert!(text.contains("always @(posedge clk) begin"));
    assert!(text.contains("case (pc)"));
    assert!(text.contains("endcase"));
    assert!(text.starts_with("module polytime_r"));
    assert_eq!(text.matches("\nendmodule").count(), 2);
    assert!(text.contains("module polytime_top #("));
    assert!(text.contains("u_record_0 ("));
    assert!(text.contains("assign status = record_status[record];"));
}

#[test]
fn a_load_drives_the_registered_port_in_two_phases() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");
    design.open(0).expect("the record opens");
    design
        .emit_load(tag(Opcode::XLoad64LeO32), 4, 5, 0)
        .expect("a load");
    design
        .emit_store(tag(Opcode::XStore8O32), 4, 6, 16)
        .expect("a store");
    design.close().expect("the record closes");
    let text =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    assert!(text.contains("if (!phase) begin"));
    assert!(text.contains("mem_address <= x[5][ALEN-1:0] + 32'd0;"));
    assert!(text.contains("mem_read <= 1'b1;"));
    assert!(text.contains("mem_strobe <= 8'hff;"));
    assert!(text.contains("x[4] <= mem_rdata;"));
    assert!(text.contains("mem_address <= x[6][ALEN-1:0] + 32'd16;"));
    assert!(text.contains("mem_wdata <= x[4];"));
    assert!(text.contains("mem_write <= 1'b1;"));
    assert!(text.contains("mem_strobe <= 8'h1;"));
}

#[test]
fn a_guard_becomes_a_signal_rather_than_a_transfer() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");
    design.open(0).expect("the record opens");
    design.emit_trap(9, 4).expect("a guard");
    design.emit_return().expect("a return");
    design.close().expect("the record closes");
    let text =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    assert!(text.contains("trapped <= 1'b1;"));
    assert!(text.contains("trap_kind <= 8'd9;"));
    assert!(text.contains("output reg trapped,"));
    let arm = text
        .split("32'd0: begin")
        .nth(1)
        .expect("the guard has an arm");
    let arm = arm.split("32'd1: begin").next().expect("the arm ends");
    assert!(!arm.contains("pc <="), "a guard is no transfer");
}

#[test]
fn a_host_call_names_the_ordinal_it_hands_the_host() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");
    design.open(0).expect("the record opens");
    design
        .emit_host_call(Id::TimeSleepRaw as u32)
        .expect("a host call");
    assert!(design.emit_host_call(u32::MAX).is_err());
    design.close().expect("the record closes");
    let text =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    assert!(text.contains("host_request <= 1'b1;"));
    assert!(
        text.contains(&format!(
            "host_ordinal <= 8'd{};",
            Id::TimeSleepRaw as u8
        ))
    );
    assert!(text.contains("if (host_ready) begin"));
    assert!(text.contains("x[0] <= host_answer;"));
}

#[test]
fn the_shape_of_the_design_is_the_shape_the_options_named() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        VerilogMachineOptions {
            address_bits: 16,
            module_prefix: "acme".into(),
            register_bits: 32,
            reset_active_high: false,
            ..options()
        },
    )
    .expect("the design takes the image");
    design.open(0).expect("the record opens");
    design.emit_const(1, 7).expect("a constant");
    design.close().expect("the record closes");
    let text =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    assert!(text.starts_with("module acme_r0 #("));
    assert!(text.contains("parameter integer XLEN = 32,"));
    assert!(text.contains("parameter integer ALEN = 16,"));
    assert!(
        text.contains(&format!("parameter integer REGISTERS = {REGISTERS},"))
    );
    assert!(text.contains("if (!rst) begin"));
    assert!(text.contains("x[1] <= 32'h7;"));
    assert!(text.contains("16'd0: begin"));
    assert!(!text.contains("32'd0: begin"));
}

#[test]
fn a_register_the_design_has_not_is_refused() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<4>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");
    design.open(0).expect("the record opens");
    design.emit_const(3, 1).expect("a register it has");
    assert!(design.emit_const(4, 1).is_err());
    assert!(design.emit_move(0, 9).is_err());
    assert!(
        design
            .emit_load(tag(Opcode::XLoad64LeO32), 9, 0, 0)
            .is_err()
    );
    assert!(
        design
            .emit_load(tag(Opcode::XLoad64LeG32), 0, 0, 0)
            .is_err()
    );
    assert!(
        design
            .emit_store(tag(Opcode::XLoad64LeO32), 0, 0, 0)
            .is_err()
    );
}

#[test]
fn a_buffer_that_cannot_hold_the_design_is_refused() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; 64];
    let mut design = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");
    assert!(design.open(0).is_err());
}

#[test]
fn the_same_record_is_emitted_the_same_way_twice() {
    let program = program();
    let mut first = Vec::new();
    let mut second = Vec::new();
    for kept in [&mut first, &mut second] {
        let mut linear = vec![0; program.linear_bytes()];
        let mut object = vec![0; OBJECT_BYTES];
        let mut design = VerilogMachine::<REGISTERS>::new(
            program.code(),
            program.bodies(),
            &mut linear,
            &mut object,
            options(),
        )
        .expect("the design takes the image");
        let record =
            program.record("copy-one-cache-line").expect("it is there");
        walk(&program, record, &mut design);
        design.close().expect("the record closes");
        design.emit_top().expect("the top module is written");
        kept.extend_from_slice(design.emitted());
    }
    assert_eq!(first, second);
}

#[test]
fn what_this_design_can_be_asked_for_is_what_it_was_parameterised_with() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let design = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        VerilogMachineOptions {
            address_bits: 24,
            register_bits: 32,
            ..options()
        },
    )
    .expect("the design takes the image");
    let capabilities = design.capabilities();
    assert_eq!(capabilities.ground, Ground::Bare);
    assert!(!capabilities.hosted());
    assert_eq!(capabilities.page_bytes, None);
    assert_eq!(capabilities.pointer_width, 32);
    assert_eq!(capabilities.word_bytes, 4);
    assert_eq!(capabilities.design.address_bits, 24);
    assert_eq!(capabilities.design.data_bits, 32);
    assert!(capabilities.design.synthesised);
    assert!(capabilities.design.reset_low != options().reset_active_high);
    let timing = capabilities.timing.expect("a design states its cycles");
    assert_eq!(
        timing.scalar,
        options().instruction_cycles as u32
    );
    assert_eq!(
        timing.load,
        (options().instruction_cycles + options().memory_cycles) as u32
    );
    assert!(capabilities.checked().is_ok());
    assert!(!capabilities.needs_atomics());
    assert!(!capabilities.needs_fences());
    assert_eq!(capabilities.vector_bytes(), 0);
    assert!(!capabilities.vectorises_search());
    assert!(!capabilities.expands_copy(1));
    assert_eq!(capabilities.held_registers, REGISTERS as u32);
}

#[test]
fn a_branch_carries_its_own_comparator_rather_than_reading_a_predicate() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");
    design.open(0).expect("the record opens");
    design
        .emit_branch(tag(Opcode::BrIfXult64), 1, 2, 0, 6)
        .expect("an unsigned wide branch");
    design
        .emit_branch(tag(Opcode::BrIfXslt32), 1, 2, 0, 6)
        .expect("a signed narrow branch");
    design
        .emit_branch(tag(Opcode::BrIfXeq64I32), 3, 0, -1, 6)
        .expect("a branch against a constant");
    design
        .emit_branch(tag(Opcode::BrIf), 4, 0, 0, 6)
        .expect("a branch on a register alone");
    assert!(
        design.emit_branch(tag(Opcode::Xadd64), 1, 2, 0, 6).is_err(),
        "an arithmetic tag is no transfer"
    );
    design.close().expect("the record closes");
    let text =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    assert!(
        text.contains("pc <= (x[1] < x[2]) ? 32'd6 : 32'd1;"),
        "the comparator is the arm's own"
    );
    assert!(
        text.contains(
            "pc <= ($signed(x[1][31:0]) < $signed(x[2][31:0])) ? 32'd6 : \
             32'd2;"
        ),
        "a narrow signed comparison reads the low half through $signed"
    );
    assert!(
        text.contains(
            "pc <= ($signed(x[3]) == $signed(64'hffffffffffffffff)) ? 32'd6 \
             : 32'd3;"
        ),
        "a folded comparison operand is a literal of the width compared"
    );
    assert!(
        text.contains("pc <= (x[4] != 64'h0) ? 32'd6 : 32'd4;"),
        "a branch on a register alone compares it against zero"
    );
}

#[test]
fn a_folded_constant_becomes_a_literal_in_the_arm_it_is_read_in() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");
    design.open(0).expect("the record opens");
    design
        .emit_binary_constant(tag(Opcode::Xadd64U32), 1, 1, 4096)
        .expect("a folded sum");
    design
        .emit_binary_constant(tag(Opcode::Xband64S32), 2, 1, 255)
        .expect("a folded mask");
    assert!(
        design
            .emit_binary_constant(tag(Opcode::Xult64), 3, 1, 1)
            .is_err(),
        "a comparison carries no folded constant here"
    );
    design.close().expect("the record closes");
    let text =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    assert!(text.contains("x[1] <= x[1] + 64'h1000;"));
    assert!(text.contains("x[2] <= x[1] & 64'hff;"));
    assert_eq!(arms(&text), 2, "each folded step is one arm and no more");
}

#[test]
fn a_landing_writes_no_arm_and_is_held_to_the_arm_it_stands_before() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");
    design.open(0).expect("the record opens");
    design.emit_label(0).expect("a landing at the first arm");
    design.emit_const(1, 7).expect("a constant");
    assert!(
        design.emit_label(0).is_err(),
        "a landing that names a written arm has drifted"
    );
    design.emit_label(1).expect("a landing at the next arm");
    design.emit_jump(0).expect("a jump back to the landing");
    design.close().expect("the record closes");
    let text =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    assert_eq!(arms(&text), 2, "a landing is no arm of its own");
    assert!(text.contains("32'd1: begin"));
}

#[test]
fn the_frame_pointer_a_guest_reads_is_the_stack_pointer_the_module_holds() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");
    design.open(0).expect("the record opens");
    design.emit_frame_open(32).expect("a frame opening");
    design.emit_frame_pointer(2).expect("a frame pointer");
    assert!(
        design.emit_frame_pointer(REGISTERS as u8).is_err(),
        "a register the design has not is refused"
    );
    design.close().expect("the record closes");
    let text =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    assert!(text.contains("sp <= sp - 32'd32;"));
    assert!(text.contains("x[2] <= sp;"));
}

#[test]
fn a_narrow_load_widens_the_way_its_tag_asks_and_no_other_way() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");
    design.open(0).expect("the record opens");
    design
        .emit_load(tag(Opcode::XLoad8U32O32), 1, 0, 0)
        .expect("an unsigned byte");
    design
        .emit_load(tag(Opcode::XLoad8S32O32), 2, 0, 0)
        .expect("a signed byte");
    design
        .emit_load(tag(Opcode::XLoad16LeS32O32), 3, 0, 0)
        .expect("a signed halfword");
    design.close().expect("the record closes");
    let text =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    assert!(text.contains("x[1] <= {{(XLEN-8){1'b0}}, mem_rdata[7:0]};"));
    assert!(
        text.contains("x[2] <= {{(XLEN-8){mem_rdata[7]}}, mem_rdata[7:0]};")
    );
    assert!(
        text.contains("x[3] <= {{(XLEN-16){mem_rdata[15]}}, mem_rdata[15:0]};")
    );
    assert_eq!(text.matches("mem_strobe <= 8'h1;").count(), 2);
    assert_eq!(text.matches("mem_strobe <= 8'h3;").count(), 1);
}
