//! What the Verilog machine promises, checked on a real PolyASM image.
//!
//! The bodies come from [`fixture`], which assembles them as canonical
//! PolyASM frames, encodes them into a `.poly` container, writes it to a file
//! and reads it back. So a claim made here about a record is a claim about a
//! record the format carries.
//!
//! Two kinds of assertion live here. One is agreement: for every record, the
//! design must answer what the host machine answers, leave the same memory
//! and retire the same instructions, so a difference between the two is a
//! difference in the design rather than in the measurement. The other is
//! cost: the cycle counter must charge exactly what the design's options say
//! a port access, a taken transfer and a host handshake cost. No assertion
//! reads a clock.

#![feature(const_trait_impl)]

use wasm_direct_core::primitive::{Primitive, ShortPrimitive};

use polyasm_format::{
    executable::{Opcode, instructions},
    ir::{STEP_REGISTERS, Step},
    syscall::Id,
};
use polytime_core::capability::Ground;
use polytime_machine_host::{
    HostMachine, HostMachineOptions, step::STEP_BYTES,
};
use polytime_machine_verilog::{
    Emitter, Environment, Machine, Selected, VerilogMachine,
    VerilogMachineOptions, decode::fields,
};

mod fixture;

use fixture::{Program, program};

/// The callee-saved set a fixture frame preserves.
///
/// Empty: these bodies open a frame for their locals and save no
/// register, which is the plain `PushFrame` PolyASM spells.
const SAVES_NOTHING: u32 = 0;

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
        let record =
            u32::try_from_usize(record).expect("the record numbers fit");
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
        let accesses = named.accesses;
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
        let taken = named.taken;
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
    let (_, quick, _) = run(&program, "host-current-id-call", options());
    let (_, slow, _) = run(&program, "host-current-id-call", slower.clone());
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
    assert!(
        machine
            .enter(
                u32::try_from_usize(program.named().len())
                    .expect("the record count fits")
            )
            .is_err()
    );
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
            .call(u32::from(Id::RuntimeCurrentId.to_byte()), &[], &mut answers)
            .expect("the design knows which one it is"),
        1
    );
    assert_eq!(answers[0], u64::from(options().identity));
    assert_eq!(answers[1], u64::MAX);
    assert!(
        machine
            .call(u32::from(Id::RuntimeCurrentId.to_byte()), &[], &mut [])
            .is_err()
    );
    assert!(
        machine
            .call(u32::from(Id::TimeSleepRaw.to_byte()), &[], &mut [0; 4])
            .is_err()
    );
    assert!(machine.call(u32::MAX, &[], &mut [0; 4]).is_err());
    assert!(
        machine
            .call(u32::from(Id::EdmaRead.to_byte()), &[0; 4], &mut [0; 4])
            .is_err()
    );
    assert!(
        machine
            .call(u32::from(Id::RuntimeAbort.to_byte()), &[0], &mut [0; 4])
            .is_err()
    );
}

/// Answers what any machine answers for one record, naming no machine.
fn through_the_boundary(machine: &mut impl Machine, record: u32) -> u32 {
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

    let mut nothing = ();
    assert_eq!(through_the_boundary(&mut nothing, record), 0);
    assert!(nothing.linear().is_empty());
}

/// The register a lowering borrows to materialise what PolyASM folded in.
///
/// PolyASM adds an immediate and compares-and-branches in one instruction;
/// the directive family names neither, so whoever walks it must borrow a
/// register to hold the immediate and the comparison. That choice is the
/// backend's, which is why it is made here and not in either machine.
const SCRATCH: u8 = match (REGISTERS - 1).try_to_u8() {
    Some(name) => name,
    None => panic!("the scratch register has to name one byte"),
};

/// Answers the wire tag one opcode carries.
fn tag(opcode: Opcode) -> u32 {
    u32::from(opcode.tag())
}

/// Issues one directive of every kind, as a backend walking a record does.
fn direct(machine: &mut impl Machine, record: u32) -> usize {
    Emitter::open(&mut *machine, record).expect("the record opens");
    Emitter::emit_const(&mut *machine, tag(Opcode::Xconst64), 1, 42)
        .expect("a constant");
    Emitter::emit_move(&mut *machine, tag(Opcode::Xmov), 2, 1).expect("a move");
    Emitter::emit_binary(&mut *machine, tag(Opcode::Xadd64), 3, 1, 2)
        .expect("a sum");
    Emitter::emit_binary_constant(
        &mut *machine,
        tag(Opcode::Xadd64U32),
        3,
        1,
        16,
    )
    .expect("a folded sum");
    Emitter::emit_unary(&mut *machine, tag(Opcode::Zext8), 4, 3)
        .expect("an extension");
    Emitter::emit_load(&mut *machine, tag(Opcode::XLoad64LeO32), 5, 1, 0)
        .expect("a load");
    Emitter::emit_store(&mut *machine, tag(Opcode::XStore64LeO32), 5, 2, 8)
        .expect("a store");
    Emitter::emit_binary(&mut *machine, tag(Opcode::Xult64), 6, 1, 2)
        .expect("a comparison");
    Emitter::emit_branch(&mut *machine, tag(Opcode::BrIfXult64), 1, 2, 0, 0)
        .expect("a branch");
    Emitter::emit_jump(&mut *machine, 11).expect("a jump");
    Emitter::emit_frame_open(&mut *machine, 64, SAVES_NOTHING)
        .expect("a frame opening");
    Emitter::emit_frame_pointer(&mut *machine, 7).expect("a frame pointer");
    Emitter::emit_frame_close(&mut *machine, 64, SAVES_NOTHING)
        .expect("a frame closing");
    Emitter::emit_host_call(
        &mut *machine,
        u32::from(Id::TimeSleepRaw.to_byte()),
    )
    .expect("a host call");
    Emitter::emit_trap(&mut *machine, 3, 7).expect("a guard");
    Emitter::emit_return(&mut *machine).expect("a return");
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
fn walk(program: &Program, record: u32, machine: &mut impl Machine) -> usize {
    let body = program.bodies()[record.to_usize()];
    let start = body[0].to_usize();
    let bytes = &program.code()[start..start + body[1].to_usize()];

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

    Emitter::open(&mut *machine, record).expect("the record opens");
    let mut pc = 0_u32;
    for frame in instructions(bytes, body[2]).expect("the body is framed") {
        let fields = fields(frame, pc).expect("the operands read");
        let [first, second, _, _] = fields.regs;
        match frame.opcode() {
            Opcode::Xzero => Emitter::emit_const(
                &mut *machine,
                tag(Opcode::Xconst64),
                first,
                0,
            )
            .expect("a constant"),
            Opcode::Xconst64 => Emitter::emit_const(
                &mut *machine,
                tag(Opcode::Xconst64),
                first,
                u128::from(fields.immediate.cast_unsigned()),
            )
            .expect("a constant"),
            Opcode::XLoad64LeO32 => Emitter::emit_load(
                &mut *machine,
                tag(frame.opcode()),
                first,
                second,
                fields.immediate,
            )
            .expect("a load"),
            Opcode::XStore64LeO32 => Emitter::emit_store(
                &mut *machine,
                tag(frame.opcode()),
                first,
                second,
                fields.immediate,
            )
            .expect("a store"),
            Opcode::Xadd64U32 => Emitter::emit_binary_constant(
                &mut *machine,
                tag(frame.opcode()),
                first,
                second,
                i64::from(fields.aux),
            )
            .expect("a folded sum"),
            Opcode::BrIfXult64 => Emitter::emit_branch(
                &mut *machine,
                tag(frame.opcode()),
                first,
                second,
                0,
                at(fields.target),
            )
            .expect("a branch"),
            Opcode::Ret => {
                Emitter::emit_return(&mut *machine).expect("a return")
            }
            opcode => panic!("the walk does not direct {opcode:?}"),
        }
        pc += u32::from(frame.advance());
    }
    position.to_usize()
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
        assert_eq!(
            Emitter::emit_vector(&mut host, 0, 1, 2, 3).is_err(),
            refused,
            "{name}"
        );
        assert_eq!(
            Emitter::emit_vector(&mut design, 0, 1, 2, 3).is_err(),
            refused,
            "{name}"
        );
        assert_eq!(
            Emitter::emit_atomic(&mut host, 0, 1, 2, 0, 3).is_err(),
            refused,
            "{name}"
        );
        assert_eq!(
            Emitter::emit_atomic(&mut design, 0, 1, 2, 0, 3).is_err(),
            refused,
            "{name}"
        );
    }
    assert!(
        !Emitter::emit_memory_constant(&mut host, 0, 1, 2, 8)
            .expect("the host answers"),
        "the host declines an expansion, as its capabilities say"
    );
    assert!(
        !Emitter::emit_memory_constant(&mut design, 0, 1, 2, 8)
            .expect("the design answers"),
        "the design declines an expansion, as its capabilities say"
    );
    assert!(
        Emitter::emit_call(&mut host, record, &[]).is_ok(),
        "a machine with a step table can call a record"
    );
    assert!(
        Emitter::emit_call(&mut design, record, &[]).is_err(),
        "a design of one module per record has no stack to return through"
    );

    Emitter::close(&mut host).expect("the record closes");
    Emitter::close(&mut design).expect("the record closes");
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
    let written = Emitter::close(&mut design).expect("the record closes");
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
    Emitter::close(&mut design).expect("the record closes");
    design.emit_top().expect("the top module is written");
    let text =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    for forbidden in ["initial", "$display", "$finish", "/*", "//"] {
        assert!(!text.contains(forbidden), "{forbidden} is emitted");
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
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit_load(&mut design, tag(Opcode::XLoad64LeO32), 4, 5, 0)
        .expect("a load");
    Emitter::emit_store(&mut design, tag(Opcode::XStore8O32), 4, 6, 16)
        .expect("a store");
    Emitter::close(&mut design).expect("the record closes");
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
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit_trap(&mut design, 9, 4).expect("a guard");
    Emitter::emit_return(&mut design).expect("a return");
    Emitter::close(&mut design).expect("the record closes");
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
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit_host_call(&mut design, u32::from(Id::TimeSleepRaw.to_byte()))
        .expect("a host call");
    assert!(Emitter::emit_host_call(&mut design, u32::MAX).is_err());
    Emitter::close(&mut design).expect("the record closes");
    let text =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    assert!(text.contains("host_request <= 1'b1;"));
    assert!(text.contains(&format!(
        "host_ordinal <= 8'd{};",
        Id::TimeSleepRaw.to_byte()
    )));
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
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit_const(&mut design, tag(Opcode::Xconst64), 1, 7)
        .expect("a constant");
    Emitter::close(&mut design).expect("the record closes");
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

/// A register file this design synthesises none of is refused on the
/// directive road too, and not only on the selection road.
///
/// Both roads write into the same `case` arm. `select::banked` stands on the
/// selection road and names the reason: the difference between a design that
/// cannot spell `FConst32` and one that spells it as an integer assignment
/// and says nothing. A directive road that read only the register number and
/// the value would be the second of those, and a backend walking directives
/// would get a module whose float constants are integers with nothing said.
///
/// `Xconst64` beside each refusal is what keeps this about the register file:
/// the same register, the same value and the same road answer for the integer
/// row, so the refusals below are the file and never the operands.
#[test]
fn a_register_file_this_design_has_not_is_refused_on_the_directive_road() {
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
    Emitter::open(&mut design, 0).expect("the record opens");

    Emitter::emit_const(&mut design, tag(Opcode::Xconst64), 1, 7)
        .expect("the integer constant this design does spell");
    assert!(
        Emitter::emit_const(&mut design, tag(Opcode::FConst32), 1, 7).is_err(),
        "a float constant was written into the integer file with nothing \
         said, which is the exact fault asking on the selection road exists \
         to prevent",
    );
    assert!(
        Emitter::emit_const(&mut design, tag(Opcode::Vconst128), 1, 7)
            .is_err(),
        "a vector constant was written into the integer file with nothing \
         said",
    );

    Emitter::emit_move(&mut design, tag(Opcode::Xmov), 2, 1)
        .expect("the integer move this design does spell");
    assert!(
        Emitter::emit_move(&mut design, tag(Opcode::Fmov), 2, 1).is_err(),
        "a float move carried a rounding file's value through the integer \
         file",
    );
    assert!(
        Emitter::emit_move(&mut design, tag(Opcode::Vmov), 2, 1).is_err(),
        "a vector move carried a packed lane layout through the integer file",
    );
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
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit_const(&mut design, tag(Opcode::Xconst64), 3, 1)
        .expect("a register it has");
    assert!(
        Emitter::emit_const(&mut design, tag(Opcode::Xconst64), 4, 1).is_err()
    );
    assert!(Emitter::emit_move(&mut design, tag(Opcode::Xmov), 0, 9).is_err());
    assert!(
        Emitter::emit_load(&mut design, tag(Opcode::XLoad64LeO32), 9, 0, 0)
            .is_err()
    );
    assert!(
        Emitter::emit_load(&mut design, tag(Opcode::XLoad64LeG32), 0, 0, 0)
            .is_err()
    );
    assert!(
        Emitter::emit_store(&mut design, tag(Opcode::XLoad64LeO32), 0, 0, 0)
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
    assert!(Emitter::open(&mut design, 0).is_err());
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
        Emitter::close(&mut design).expect("the record closes");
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
    let design = capabilities
        .design
        .expect("a built machine states a design");
    assert_eq!(design.address_bits, 24);
    assert_eq!(design.data_bits, 32);
    assert!(design.synthesised);
    assert!(design.reset_low != options().reset_active_high);
    let timing = capabilities.timing.expect("a design states its cycles");
    assert_eq!(
        timing.scalar,
        options()
            .instruction_cycles
            .try_to_u32()
            .expect("the cycle count fits")
    );
    assert_eq!(
        timing.load,
        (options().instruction_cycles + options().memory_cycles)
            .try_to_u32()
            .expect("the cycle count fits")
    );
    assert!(capabilities.checked().is_ok());
    assert!(!capabilities.needs_atomics());
    assert!(!capabilities.needs_fences());
    assert_eq!(capabilities.vector_bytes(), 0);
    assert!(!capabilities.vectorises_search());
    assert!(!capabilities.expands_copy(1));
    assert_eq!(
        capabilities.held_registers,
        u32::try_from_usize(REGISTERS).expect("the count fits a register name")
    );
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
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit_branch(&mut design, tag(Opcode::BrIfXult64), 1, 2, 0, 6)
        .expect("an unsigned wide branch");
    Emitter::emit_branch(&mut design, tag(Opcode::BrIfXslt32), 1, 2, 0, 6)
        .expect("a signed narrow branch");
    Emitter::emit_branch(&mut design, tag(Opcode::BrIfXeq64I32), 3, 0, -1, 6)
        .expect("a branch against a constant");
    Emitter::emit_branch(&mut design, tag(Opcode::BrIf), 4, 0, 0, 6)
        .expect("a branch on a register alone");
    assert!(
        Emitter::emit_branch(&mut design, tag(Opcode::Xadd64), 1, 2, 0, 6)
            .is_err(),
        "an arithmetic tag is no transfer"
    );
    Emitter::close(&mut design).expect("the record closes");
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
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit_binary_constant(
        &mut design,
        tag(Opcode::Xadd64U32),
        1,
        1,
        4096,
    )
    .expect("a folded sum");
    Emitter::emit_binary_constant(
        &mut design,
        tag(Opcode::Xband64S32),
        2,
        1,
        255,
    )
    .expect("a folded mask");
    assert!(
        Emitter::emit_binary_constant(
            &mut design,
            tag(Opcode::Xult64),
            3,
            1,
            1
        )
        .is_err(),
        "a comparison carries no folded constant here"
    );
    Emitter::close(&mut design).expect("the record closes");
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
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit_label(&mut design, 0).expect("a landing at the first arm");
    Emitter::emit_const(&mut design, tag(Opcode::Xconst64), 1, 7)
        .expect("a constant");
    assert!(
        Emitter::emit_label(&mut design, 0).is_err(),
        "a landing that names a written arm has drifted"
    );
    Emitter::emit_label(&mut design, 1).expect("a landing at the next arm");
    Emitter::emit_jump(&mut design, 0).expect("a jump back to the landing");
    Emitter::close(&mut design).expect("the record closes");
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
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit_frame_open(&mut design, 32, SAVES_NOTHING)
        .expect("a frame opening");
    Emitter::emit_frame_pointer(&mut design, 2).expect("a frame pointer");
    assert!(
        Emitter::emit_frame_pointer(
            &mut design,
            REGISTERS
                .try_to_u8()
                .expect("the count fits a register name")
        )
        .is_err(),
        "a register the design has not is refused"
    );
    Emitter::close(&mut design).expect("the record closes");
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
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit_load(&mut design, tag(Opcode::XLoad8U32O32), 1, 0, 0)
        .expect("an unsigned byte");
    Emitter::emit_load(&mut design, tag(Opcode::XLoad8S32O32), 2, 0, 0)
        .expect("a signed byte");
    Emitter::emit_load(&mut design, tag(Opcode::XLoad16LeS32O32), 3, 0, 0)
        .expect("a signed halfword");
    Emitter::close(&mut design).expect("the record closes");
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

/// The tool this crate's emitted design is checked against.
///
/// `iverilog`, because a claim that this machine emits Verilog is a claim
/// about what a Verilog front end accepts and elaborates, and nothing weaker.
/// A missing tool fails the assertion rather than skipping it: an unmade
/// check reported as a pass is the exact trap these tests exist to avoid.
///
/// It is the weakest of the three tools this design is handed to, and it is
/// kept because it is the one that answers about elaboration alone. What a
/// linter and a synthesiser add is asserted separately, below.
const ELABORATOR: &str = "iverilog";

/// How wide a buffer one selection is written into.
const SELECTION_BYTES: usize = 1 << 14;

/// The bodies a design under test is built over.
///
/// One record whose window is empty, because these fixtures emit rather than
/// run: the module a selection is spliced into is opened for record zero and
/// nothing reads its instruction image.
const ONE_EMPTY_BODY: &[[u32; 3]] = &[[0, 0, 0]];

/// Answers what `iverilog` said about one emitted design.
///
/// `named` is what keeps two assertions running at once out of each other's
/// file. This took a fixed path until the mutation runs on the machine beside
/// this one showed what that costs: a shared path means one test elaborating
/// the text another test just overwrote, and the failure names a test whose
/// own design is fine. One caller reaches this, which is exactly when a
/// shared path is cheapest to remove and hardest to notice.
fn elaborated(text: &str, named: &str) -> std::process::Output {
    use std::process::Command;

    let path = written(text, named);
    Command::new(ELABORATOR)
        .arg("-g2012")
        .arg("-t")
        .arg("null")
        .arg("-o")
        .arg("/dev/null")
        .arg(&path)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "this assertion needs {ELABORATOR} and it is not on this \
                 machine ({error}); the claim that this text is Verilog \
                 cannot be checked without it"
            )
        })
}

/// Answers one step naming registers and no transfer.
fn step(opcode: Opcode, registers: [u8; STEP_REGISTERS], pc: u32) -> Step {
    Step {
        opcode,
        registers: ::polyasm_format::register::named(registers),
        immediate: 0,
        auxiliary: 0,
        mask: 0,
        target: None,
        callee: None,
        pc,
    }
}

/// Answers the whole design one selection of steps becomes.
///
/// The steps carry a constant, a sum, a load and a transfer, which is the
/// set an arm can be written wrong for. The module is the record's text with
/// the selection spliced into it and the top module after, because a design
/// is what a tool is handed and an arm on its own is not one.
///
/// The sum into register zero at the end is what makes the body observable.
/// `Ret` answers through register zero, so a body that never writes it leaves
/// the whole register file unreachable from any port, and a synthesiser is
/// entitled to fold every one of those bits away. An earlier version of this
/// fixture did exactly that: it elaborated, it linted, it synthesised, and
/// the circuit it becomes answered the constant zero. Nine flip-flops survived
/// out of a file holding five hundred and twelve bits.
fn one_design() -> String {
    let steps = [
        Step {
            opcode: Opcode::Xconst64,
            registers: ::polyasm_format::register::named([1, 0, 0, 0, 0, 0]),
            immediate: 42,
            auxiliary: 0,
            mask: 0,
            target: None,
            callee: None,
            pc: 0,
        },
        step(Opcode::Xadd64, [3, 1, 2, 0, 0, 0], 1),
        Step {
            opcode: Opcode::XLoad32LeO32,
            registers: ::polyasm_format::register::named([4, 2, 0, 0, 0, 0]),
            immediate: 8,
            auxiliary: 0,
            mask: 0,
            target: None,
            callee: None,
            pc: 2,
        },
        Step {
            opcode: Opcode::BrIfXeq64,
            registers: ::polyasm_format::register::named([3, 2, 0, 0, 0, 0]),
            immediate: 0,
            auxiliary: 0,
            mask: 0,
            target: Some(0),
            callee: None,
            pc: 3,
        },
        step(Opcode::Xadd64, [0, 3, 4, 0, 0, 0], 4),
        step(Opcode::Ret, [0; STEP_REGISTERS], 5),
    ];

    let mut linear = vec![0_u8; 1 << 16];
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        &[],
        ONE_EMPTY_BODY,
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");

    let mut emits = vec![Selected::default(); steps.len()];
    let mut written = 0;
    for held in &steps {
        written += Emitter::select(&design, *held, &mut emits[written..])
            .expect("the step is selected");
    }
    assert_eq!(written, steps.len(), "one arm names one step");
    let mut bytes = vec![0_u8; SELECTION_BYTES];
    let length = Emitter::finish(&design, &emits[..written], &mut bytes)
        .expect("the selection is written");
    bytes.truncate(length);
    let arms = String::from_utf8(bytes).expect("it is text");

    assert!(
        arms.contains("32'd3: begin"),
        "the arm number of a step is its index in the selection: {arms}"
    );
    assert!(
        arms.contains("? 32'd0 :"),
        "the transfer names arm zero, which is the step it reaches, with \
         nothing measured in between: {arms}"
    );

    Emitter::open(&mut design, 0).expect("the record opens");
    let opened = design.emitted().len();
    Emitter::close(&mut design).expect("the record closes");
    design.emit_top().expect("the top module is written");
    let emitted =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    let (head, tail) = emitted.split_at(opened);
    let module = format!("{head}{arms}{tail}");

    module
}

#[test]
fn a_selection_becomes_a_design_iverilog_elaborates() {
    let module = one_design();
    let answer = elaborated(&module, "elaborated");
    assert!(
        answer.status.success(),
        "iverilog refused this design:\n{module}\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

#[test]
fn refuses_a_floating_point_step_rather_than_assigning_an_integer_register() {
    let mut linear = vec![0_u8; 1 << 16];
    let mut object = vec![0_u8; OBJECT_BYTES];
    let design = VerilogMachine::<REGISTERS>::new(
        &[],
        ONE_EMPTY_BODY,
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");
    let mut emits = [Selected::default(); 1];

    for opcode in [Opcode::FConst64, Opcode::Fmov, Opcode::Vconst128] {
        let refusal = Emitter::select(
            &design,
            step(opcode, [1, 2, 0, 0, 0, 0], 0),
            &mut emits,
        );
        assert!(
            refusal.is_err(),
            "{opcode:?} names a register file this design synthesises none \
             of, and a design that selected it would assign an integer \
             register"
        );
    }
}

#[test]
fn refuses_a_call_because_a_record_here_is_a_module_with_no_return_stack() {
    let mut linear = vec![0_u8; 1 << 16];
    let mut object = vec![0_u8; OBJECT_BYTES];
    let design = VerilogMachine::<REGISTERS>::new(
        &[],
        ONE_EMPTY_BODY,
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");
    let mut emits = [Selected::default(); 1];

    for opcode in [Opcode::Call, Opcode::CallIndirect] {
        let refusal = Emitter::select(
            &design,
            step(opcode, [1, 0, 0, 0, 0, 0], 0),
            &mut emits,
        );
        assert!(
            refusal.is_err(),
            "{opcode:?} enters another module, and there is no stack to \
             return through"
        );
    }
    let host = Emitter::select(
        &design,
        step(Opcode::CallIndirectHost, [0; STEP_REGISTERS], 0),
        &mut emits,
    );
    assert!(
        host.is_ok(),
        "the host call is a handshake on this design's own port and is the \
         one call it spells"
    );
}

/// The linter this crate's emitted design is checked against.
///
/// `verilator --lint-only`, which reads the same text `iverilog` elaborates
/// and refuses four things it lets through: a non-blocking assignment in a
/// combinational process, an assignment whose right side is wider than its
/// left, a delay a synthesiser cannot honour, and an identifier nobody
/// declared. Each of those is a design that elaborates and is still wrong.
const LINTER: &str = "verilator";

/// The synthesiser this crate's emitted design is checked against.
///
/// `yosys`, because the design going to an FPGA is the claim this machine
/// exists to support, and elaborating is not synthesising.
const SYNTHESISER: &str = "yosys";

/// The top module a design is synthesised from.
const TOP: &str = "polytime_top";

/// How many designs this process has written out.
///
/// `named` keeps two assertions of one run out of each other's file and
/// nothing more. Two runs of this binary at once name the same file for the
/// same assertion, and one lints the text the other wrote. The process
/// identifier and this counter together give every write its own name, which
/// is the same defect and the same shape of fix the fixture beside this file
/// already carries.
static WRITTEN: ::std::sync::atomic::AtomicU64 =
    ::std::sync::atomic::AtomicU64::new(0);

/// Writes one design out and answers the path it reached.
fn written(text: &str, named: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "polytime-{named}-{}-{}.v",
        std::process::id(),
        WRITTEN.fetch_add(1, ::std::sync::atomic::Ordering::Relaxed),
    ));
    std::fs::write(&path, text).expect("the design reaches a file");
    path
}

/// Answers what the linter said about one emitted design.
fn linted(text: &str, named: &str) -> std::process::Output {
    use std::process::Command;

    let path = written(text, named);
    Command::new(LINTER)
        .arg("--lint-only")
        .arg(&path)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "this assertion needs {LINTER} and it is not on this machine \
                 ({error}); the claim that this design lints cannot be \
                 checked without it"
            )
        })
}

/// Answers what the synthesiser said about one emitted design.
///
/// `-noautowire` is passed because without it an identifier nobody declared
/// is implicitly given a one-bit net and the run still exits zero, which
/// would make this assertion accept a design naming a register that does not
/// exist. With it, that is an error.
fn synthesised(text: &str, named: &str) -> std::process::Output {
    use std::process::Command;

    let path = written(text, named);
    let script = format!(
        "read_verilog -sv -noautowire {}; hierarchy -top {TOP}; \
         synth -top {TOP}; stat",
        path.display()
    );
    Command::new(SYNTHESISER)
        .arg("-p")
        .arg(&script)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "this assertion needs {SYNTHESISER} and it is not on this \
                 machine ({error}); the claim that this design synthesises \
                 cannot be checked without it"
            )
        })
}

/// A design this machine emits is one a linter reads without complaint.
///
/// Stricter than elaboration and cheaper than synthesis. What it defends is
/// the set of mistakes a Verilog front end is required to accept and a
/// synthesiser is not: widths that do not match across an assignment, a
/// clocked process written as a combinational one, and a name nobody
/// declared.
#[test]
fn a_design_this_machine_emits_is_one_a_linter_reads_without_complaint() {
    let module = one_design();
    let answer = linted(&module, "linted");
    assert!(
        answer.status.success(),
        "{LINTER} refused this design:\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

/// How few flip-flops mean the register file is folded away.
///
/// The file this fixture runs holds eight registers of sixty-four bits, and the
/// body writes three of them and answers through a fourth. Not all five hundred
/// and twelve bits can survive (a register nothing reads is still dead, and
/// that is the optimiser doing its job), but the answer travels through a full
/// word and a loaded half word, so the state that reaches a port is counted in
/// tens and never in single figures. Sixty-four is set below what this design
/// synthesises to and far above what a design with a folded file does, which is
/// nine.
const LIVE_STATE_FLOOR: usize = 64;

/// Answers how many flip-flops one synthesis report counted.
///
/// The report names each cell type on its own line with a count after it,
/// and the flop types are the ones whose name carries `DFF`. They are summed
/// rather than matched one by one because the exact type a synthesiser picks
/// depends on how the reset and the enable came out, and what is being asked
/// here is how much state survived and not which flop holds it.
fn flops(said: &str) -> usize {
    let Some(hierarchy) = said.split("=== design hierarchy ===").nth(1) else {
        return 0;
    };
    hierarchy
        .lines()
        .filter(|line| line.contains("DFF"))
        .filter_map(|line| line.split_whitespace().nth(1))
        .filter_map(|count| count.parse::<usize>().ok())
        .sum()
}

/// A design this machine emits is one a synthesiser takes down to gates.
///
/// This is the claim the crate exists to support: the text is not merely
/// Verilog, it is a circuit. What passing means is that `yosys` mapped both
/// modules to a gate-level netlist, that the record module survived as an
/// instance inside the top, and that the register file survived with it.
///
/// The last of those is the one worth stating. Synthesis accepting a design
/// says the text is a circuit; it says nothing about the circuit computing
/// the body, because a body whose result reaches no port folds to a constant
/// and folding to a constant is a thing synthesis does gladly and quietly.
/// Counting the state that survived is what separates the two, and it is the
/// assertion an earlier version of this fixture would have failed.
#[test]
fn a_design_this_machine_emits_is_one_a_synthesiser_takes_down_to_gates() {
    let module = one_design();
    let answer = synthesised(&module, "gates");
    assert!(
        answer.status.success(),
        "{SYNTHESISER} refused this design:\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
    let said = String::from_utf8_lossy(&answer.stdout);
    assert!(
        said.contains("polytime_r0"),
        "the record module did not survive synthesis into the top:\n{said}"
    );
    let held = flops(&said);
    assert!(
        held >= LIVE_STATE_FLOOR,
        "only {held} flip-flops survived synthesis, which is too few to be \n         holding this body's register file: the result reaches no port and \n         the optimiser folded the file away, so this design synthesises and \n         computes nothing:\n{said}"
    );
}

/// The synthesiser refuses a design naming a register nothing declared.
///
/// The counterpart, and what keeps the assertion above from being vacuous.
/// Without `-noautowire` this mutation synthesises and exits zero, so what
/// is being defended here is the flag as much as the design.
#[test]
fn the_synthesiser_refuses_a_design_naming_a_register_nothing_declared() {
    let module =
        one_design().replace("status <= x[0];", "status <= x_gone[0];");
    assert!(
        module.contains("x_gone"),
        "the mutation did not reach the design it is meant to change"
    );
    let answer = synthesised(&module, "undeclared");
    assert!(
        !answer.status.success(),
        "{SYNTHESISER} accepted an undeclared register, so the assertion \
         above is checking nothing"
    );
    assert!(
        String::from_utf8_lossy(&answer.stdout).contains("implicitly declared")
            || String::from_utf8_lossy(&answer.stderr)
                .contains("implicitly declared"),
        "{SYNTHESISER} refused for some reason other than the missing \
         declaration"
    );
}

/// What this design demands of a chain is what its emission cannot state.
///
/// One role and not two, and the second is the finding. `bounds` is required
/// because the memory port checks nothing: an address wider than the port is
/// truncated by the wire onto a real location, and the guarded family, which
/// is the one bound the format spells inside an instruction, is refused at
/// decode. `loops` is *not* required, and the reason is in the emitted text:
/// this module declares a reset port, so a design that does not end is one a
/// host resets rather than one a host has lost. A GPU launch and a data-path
/// thread have no such port, which is why those two machines require the
/// proof and this one does not.
#[test]
fn what_this_design_demands_of_a_chain_is_what_its_emission_cannot_state() {
    use polyasm_format::plugin::Role;
    use polytime_core::capability::Context;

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
    let capabilities = machine.capabilities();

    assert!(
        capabilities.requires.contains(&Role::Bounds),
        "the memory port checks nothing and the guarded family is refused, \
         so a chain with no bounds plugin drives a truncated address onto a \
         real location"
    );
    assert!(
        !capabilities.requires.contains(&Role::Loops),
        "this module declares a reset port, so a body that does not end is a \
         design a host resets; demanding the proof would ask a chain for what \
         the hardware itself answers"
    );
    assert_eq!(
        capabilities.context,
        Context::None,
        "nothing above this design takes a body away from it"
    );

    let record = program.record("constant-return").expect("it is there");
    Emitter::open(&mut machine, record).expect("the record opens");
    Emitter::close(&mut machine).expect("the record closes");
    let design =
        String::from_utf8(machine.emitted().to_vec()).expect("it is text");
    assert!(
        design.contains("rst"),
        "the reason `loops` is not required is a port in the emitted module, \
         and the module names none: {design}"
    );
}

/// The registry rows this machine writes are counted, so a loss is visible.
///
/// A count of `bail!(Unsupported, ...)` sites in the source measures nothing:
/// splitting one refusal that covered a whole register file into a precise
/// one per row *raises* it while the machine writes strictly more. What can
/// only go one way is how many of the registry's rows survive selection and
/// then emission, so that is what is counted here, and the floor is asserted
/// rather than the exact number: a row added to `polyasm-format` must not
/// have to be spelled here before this test passes again.
///
/// The two counts differ and the difference is the point. Selection weighs
/// the opcode alone, so an access whose operands this machine cannot form
/// passes it; emission weighs the operands, and that is where it is refused.
#[test]
fn the_registry_rows_this_design_writes_are_counted_so_a_loss_is_visible() {
    /// The rows that pass both selection and emission, when this floor last
    /// stood measured.
    ///
    /// Written down rather than computed, because a floor computed from the
    /// design is a tautology. It moves only when somebody moves it.
    const WRITES_AT_LEAST: usize = 155;

    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let machine = VerilogMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the design takes the image");

    let mut rows = 0_usize;
    let mut selects = 0_usize;
    let mut writes = 0_usize;
    for tag in 0..=u16::MAX {
        let Some(opcode) = Opcode::from_tag(tag) else {
            continue;
        };
        rows += 1;
        let asked = Step {
            opcode,
            registers: ::polyasm_format::register::named([1, 2, 3, 4, 1, 2]),
            immediate: 8,
            auxiliary: 8,
            mask: 0,
            target: Some(0),
            callee: None,
            pc: 0,
        };
        let mut emits = [Selected::default(); 8];
        let Ok(taken) = Emitter::select(&machine, asked, &mut emits) else {
            continue;
        };
        selects += 1;
        let mut bytes = vec![0_u8; SELECTION_BYTES];
        if Emitter::finish(&machine, &emits[..taken], &mut bytes).is_ok() {
            writes += 1;
        }
    }

    assert!(
        writes >= WRITES_AT_LEAST,
        "this design writes {writes} of the registry's {rows} rows and \
         {selects} pass selection; the floor is {WRITES_AT_LEAST}, so a row \
         this floor counts stands refused"
    );
}
