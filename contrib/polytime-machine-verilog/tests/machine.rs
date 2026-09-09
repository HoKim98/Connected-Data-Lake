//! What the Verilog machine promises, checked on a real PolyASM image.
//!
//! The bodies come from [`fixture`], which assembles them as canonical
//! PolyASM frames, encodes them into a `.poly` container, writes it to a file
//! and reads it back. So a claim made here about a record is a claim about a
//! record the format carries.
//!
//! Two kinds of assertion live here. One is behaviour: every record must
//! answer what its fixture declares, leave the expected memory and retire the
//! expected instructions. The other is cost: the cycle counter must charge
//! exactly what the selected FPGA board's immutable instruction table says a
//! port access, transfer and host handshake cost.

#![feature(const_trait_impl)]

use wasm_direct_core::{
    error::ErrorKind,
    primitive::{Primitive, ShortPrimitive},
};

use polyasm_format::{
    bank::{FloatFile, IntegerFile, SCHEMA_SLOTS, VectorFile},
    board::InstructionClass,
    decode::{Fields as OperandFields, decoded},
    executable::{Opcode, PACKED_REGISTER_BITS, instructions},
    fault::Refusal,
    operands::{self, OpCode},
    register::{Banked, Register},
    syscall::{Id, PointerWidth},
};
use polytime_core::{
    capability::Ground,
    environment::Calling,
    machine::{Finishing, Labeled, Selecting, Trapped},
    portable::site::Site,
};
use polytime_machine_verilog::{
    Emitter, Environment, Machine, Selected, VerilogMachine,
    VerilogMachineOptions, decode::fields,
};

mod fixture;

use fixture::{Built, Program, constant, framed, program};

/// How much room an emitted design is given.
const OBJECT_BYTES: usize = 1 << 20;

/// How wide a register file the design under test carries.
const REGISTERS: usize = 8;

/// The byte a copying record's source is filled with, as the demo fills it.
const FILLER: u8 = 42;

fn options() -> VerilogMachineOptions {
    VerilogMachineOptions {
        address_bits: 32,
        identity: 7,
        module_prefix: "polytime".into(),
        register_bits: 64,
        reset_active_high: true,
        stack_bytes: 8 * 1024 * 1024,
        target: "xilinx-zynq-7000-100mhz".into(),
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
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options,
        },
    )
    .expect("the design takes the image");
    let record = program.record(name).expect("the record is there");
    let status = machine.enter(record).expect("the record runs");
    (status, machine.cycles(), machine.retired())
}

/// Runs one hand-sized record and returns its integer file at retirement.
fn evaluate(built: &[Built]) -> Result<(u32, [u64; REGISTERS]), ErrorKind> {
    let stream = framed(built);
    let code = stream.bytes().to_vec();
    let length = u32::try_from_usize(code.len())
        .expect("the hand-sized record fits its body window");
    let bodies = [::polytime_machine_verilog::machine::Body {
        offset: 0,
        length: length,
        code_size: stream.code_size(),
    }];
    let mut linear = vec![0; 1 << 16];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: &code,
            bodies: &bodies,
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes the hand-sized record");
    let status = machine.enter(0).map_err(|error| *error.kind())?;
    let mut registers = [0; REGISTERS];
    registers.copy_from_slice(machine.registers());
    Ok((status, registers))
}

/// Carries one stepped branch in its wire order, targeting itself.
fn stepped(opcode: Opcode, register: u8, by: i32, bound: u32) -> Built {
    let mut fields = vec![register];
    fields.extend_from_slice(&by.to_le_bytes());
    fields.extend_from_slice(&bound.to_le_bytes());
    fields.extend_from_slice(&0_i32.to_le_bytes());
    Built::Plain(opcode, fields)
}

/// Carries one in-place operation in its wire order.
fn accumulated(opcode: Opcode, register: u8, constant: u32) -> Built {
    let mut fields = vec![register];
    fields.extend_from_slice(&constant.to_le_bytes());
    Built::Plain(opcode, fields)
}

/// Carries three packed register names in their wire word.
fn packed(opcode: Opcode, first: u8, second: u8, third: u8) -> Built {
    let bits = u16::from(first)
        | (u16::from(second) << PACKED_REGISTER_BITS)
        | (u16::from(third) << (2 * PACKED_REGISTER_BITS));
    Built::Plain(opcode, bits.to_le_bytes().to_vec())
}

#[test]
fn a_stepped_branch_repeats_until_the_value_it_writes_reaches_its_bound() {
    for (opcode, initial) in [
        (Opcode::XaddBrIfXneq32I32, 0xffff_ffff_0000_0000),
        (Opcode::XaddBrIfXneq64I32, 0),
    ] {
        let built = [
            constant(1, initial),
            stepped(opcode, 1, 1, 3),
            Built::Plain(Opcode::Xmov, vec![0, 1]),
            Built::Plain(Opcode::Ret, Vec::new()),
        ];
        let (status, registers) =
            evaluate(&built).expect("the stepped record runs");
        assert_eq!(status, 3, "{opcode:?} did not reach its bound");
        assert_eq!(
            registers[1], 3,
            "{opcode:?} tested the old value or retained a narrow high half"
        );
    }
}

#[test]
fn a_record_reads_the_typed_integer_registers_its_host_prepared() {
    let stream = framed(&[
        packed(
            Opcode::Xadd64,
            Register::R0.number(),
            Register::R0.number(),
            Register::R1.number(),
        ),
        Built::Plain(Opcode::Ret, Vec::new()),
    ]);
    let code = stream.bytes().to_vec();
    let length = u32::try_from_usize(code.len())
        .expect("the hand-sized record fits its body window");
    let bodies = [::polytime_machine_verilog::machine::Body {
        offset: 0,
        length: length,
        code_size: stream.code_size(),
    }];
    let mut linear = vec![0; 1 << 16];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: &code,
            bodies: &bodies,
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes the record");
    let registers = Environment::registers(&mut machine);
    registers[usize::from(Register::R0.number())] = 40;
    registers[usize::from(Register::R1.number())] = 2;
    assert_eq!(machine.enter(0).expect("the record runs"), 42);
}

#[test]
fn a_direct_call_places_typed_arguments_and_returns_to_its_caller() {
    let mut call_operands = vec![Register::R2.number(), Register::R3.number()];
    call_operands.extend_from_slice(&1_u32.to_le_bytes());
    let caller = framed(&[
        Built::Plain(Opcode::Call2, call_operands),
        Built::Plain(Opcode::Ret, Vec::new()),
    ]);
    let callee = framed(&[
        packed(
            Opcode::Xadd64,
            Register::R0.number(),
            Register::R0.number(),
            Register::R1.number(),
        ),
        Built::Plain(Opcode::Ret, Vec::new()),
    ]);
    let caller_length = u32::try_from_usize(caller.bytes().len())
        .expect("the caller fits its body window");
    let callee_length = u32::try_from_usize(callee.bytes().len())
        .expect("the callee fits its body window");
    let mut code = caller.bytes().to_vec();
    code.extend_from_slice(callee.bytes());
    let bodies = [
        ::polytime_machine_verilog::machine::Body {
            offset: 0,
            length: caller_length,
            code_size: caller.code_size(),
        },
        ::polytime_machine_verilog::machine::Body {
            offset: caller_length,
            length: callee_length,
            code_size: callee.code_size(),
        },
    ];
    let mut linear = vec![0; 1 << 16];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: &code,
            bodies: &bodies,
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes both records");
    let registers = Environment::registers(&mut machine);
    registers[usize::from(Register::R2.number())] = 40;
    registers[usize::from(Register::R3.number())] = 2;
    assert_eq!(machine.enter(0).expect("the records run"), 42);
    assert_eq!(machine.retired(), 4);
}

#[test]
fn an_overflowing_add_stops_the_software_design() {
    for opcode in [Opcode::Xadd32UoverflowTrap, Opcode::Xadd64UoverflowTrap] {
        let built = [
            constant(1, u64::MAX),
            constant(2, 1),
            packed(opcode, 0, 1, 2),
            Built::Plain(Opcode::Ret, Vec::new()),
        ];
        assert_eq!(
            evaluate(&built).expect_err("the overflowing sum must stop"),
            ErrorKind::Interrupted,
            "{opcode:?} stopped for the wrong reason"
        );
    }
}

#[test]
fn the_software_design_masks_every_write_to_the_synthesised_register_width() {
    let stream = framed(&[
        constant(1, u64::MAX),
        constant(2, 2),
        packed(Opcode::Xadd64, 0, 1, 2),
        Built::Plain(Opcode::Ret, Vec::new()),
    ]);
    let code = stream.bytes().to_vec();
    let bodies = [::polytime_machine_verilog::machine::Body {
        offset: 0,
        length: u32::try_from_usize(code.len()).expect("the record fits"),
        code_size: stream.code_size(),
    }];
    let mut linear = vec![0_u8; 1 << 16];
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut configured = options();
    configured.register_bits = 32;
    let mut machine = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: &code,
            bodies: &bodies,
            linear: &mut linear,
            object: &mut object,
            options: configured,
        },
    )
    .expect("the design takes the record");
    assert_eq!(machine.enter(0).expect("the record runs"), 1);
    assert_eq!(Environment::registers(&mut machine)[0], 1);
    assert_eq!(Environment::registers(&mut machine)[1], u64::from(u32::MAX));
}

#[test]
fn a_narrow_in_place_operation_preserves_the_high_half() {
    let initial = 0xaabb_ccdd_ffff_fff0;
    let built = [
        constant(1, initial),
        accumulated(Opcode::Xacc32U32, 1, 0x20),
        accumulated(Opcode::Xand32U32, 1, 0xff),
        Built::Plain(Opcode::Xmov, vec![0, 1]),
        Built::Plain(Opcode::Ret, Vec::new()),
    ];
    let (status, registers) = evaluate(&built).expect("the in-place rows run");
    assert_eq!(status, 0x10);
    assert_eq!(registers[1], 0xaabb_ccdd_0000_0010);
}

#[test]
fn the_new_register_greater_branches_take_their_declared_relation() {
    for (opcode, left, right) in [
        (Opcode::BrIfXsgt32, u64::MAX, u64::MAX - 1),
        (Opcode::BrIfXsgteq32, u64::MAX, u64::MAX - 1),
        (Opcode::BrIfXugt32, 7, 3),
        (Opcode::BrIfXugteq32, 7, 3),
        (Opcode::BrIfXsgt64, u64::MAX, u64::MAX - 1),
        (Opcode::BrIfXsgteq64, u64::MAX, u64::MAX - 1),
        (Opcode::BrIfXugt64, 7, 3),
        (Opcode::BrIfXugteq64, 7, 3),
    ] {
        let built = [
            constant(1, left),
            constant(2, right),
            Built::Transfer(opcode, [1, 2], 4),
            Built::Plain(Opcode::Ret, Vec::new()),
            constant(0, 1),
            Built::Plain(Opcode::Ret, Vec::new()),
        ];
        let (status, _) = evaluate(&built).expect("the greater branch runs");
        assert_eq!(status, 1, "{opcode:?} did not take its true relation");
    }
}

#[test]
fn every_record_is_charged_by_the_selected_board_table() {
    let program = program();
    let board = ::polyasm_format::board::XILINX_ZYNQ_7000_AT_100_MHZ;
    let scalar = u64::from(board.cycles(InstructionClass::Integer));
    let memory = u64::from(board.cycles(InstructionClass::Memory));
    let control = u64::from(board.cycles(InstructionClass::Control));
    let call = u64::from(board.cycles(InstructionClass::Call));
    for named in program.named() {
        let (_, cycles, retired) = run(&program, named.name, options());
        let host = u64::from(named.name == "time-sleep-raw-call");
        let ordinary = retired - named.accesses - named.taken - host;
        let expected = ordinary * scalar
            + named.accesses * memory
            + named.taken * control
            + host * call;
        assert_eq!(cycles, expected, "{}", named.name);
    }
}

#[test]
fn different_board_targets_charge_their_distinct_memory_and_call_tables() {
    let program = program();
    let mut agilex = options();
    agilex.target = "intel-agilex-300mhz".into();
    for named in program.named() {
        let (_, quick, _) = run(&program, named.name, options());
        let (_, slow, _) = run(&program, named.name, agilex.clone());
        let host = u64::from(named.name == "time-sleep-raw-call");
        assert_eq!(slow - quick, named.accesses + host, "{}", named.name);
    }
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
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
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
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes the image");
    let mut answers = [u64::MAX; 4];
    assert_eq!(
        machine
            .call(Calling {
                ordinal: u32::from(Id::TimeSleepRaw.to_byte()),
                arguments: &[0; 3],
                answers: &mut answers,
            })
            .expect("the design serves its unrelated host call"),
        1
    );
    assert_eq!(answers[0], 0);
    assert_eq!(answers[1], u64::MAX);
    assert!(
        machine
            .call(Calling {
                ordinal: u32::from(Id::TimeSleepRaw.to_byte()),
                arguments: &[0; 3],
                answers: &mut [],
            })
            .is_err()
    );
    assert!(
        machine
            .call(Calling {
                ordinal: u32::MAX,
                arguments: &[],
                answers: &mut [0; 4],
            })
            .is_err()
    );
    assert!(
        machine
            .call(Calling {
                ordinal: u32::from(Id::EdmaRead.to_byte()),
                arguments: &[0; 4],
                answers: &mut [0; 4],
            })
            .is_err()
    );
}

/// Names an integer register operand without losing its bank in a byte.
fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

/// Issues representative row-specific directives as a backend does.
fn direct(machine: &mut impl Machine, record: u32) -> usize {
    Emitter::open(&mut *machine, record).expect("the record opens");
    Emitter::emit(
        &mut *machine,
        &operands::OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R1),
            immediate: 42,
        }),
    )
    .expect("a constant");
    Emitter::emit(
        &mut *machine,
        &operands::OpCode::Xmov(operands::Xmov {
            into: integer(Register::R2),
            from: integer(Register::R1),
        }),
    )
    .expect("a move");
    Emitter::emit(
        &mut *machine,
        &operands::OpCode::Xadd64(operands::Xadd64 {
            into: integer(Register::R3),
            lhs: integer(Register::R1),
            rhs: integer(Register::R2),
        }),
    )
    .expect("a sum");
    Emitter::emit(
        &mut *machine,
        &operands::OpCode::Xadd64U32(operands::Xadd64U32 {
            into: integer(Register::R3),
            from: integer(Register::R1),
            immediate: 16,
        }),
    )
    .expect("a folded sum");
    Emitter::emit(
        &mut *machine,
        &operands::OpCode::Xzero(operands::Xzero {
            into: integer(Register::R4),
        }),
    )
    .expect("a zero");
    Emitter::emit(
        &mut *machine,
        &operands::OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
            value: integer(Register::R5),
            base: integer(Register::R1),
            displacement: 0,
        }),
    )
    .expect("a load");
    Emitter::emit(
        &mut *machine,
        &operands::OpCode::XStore64LeO32(operands::XStore64LeO32 {
            value: integer(Register::R5),
            base: integer(Register::R2),
            displacement: 8,
        }),
    )
    .expect("a store");
    Emitter::emit(
        &mut *machine,
        &operands::OpCode::Xult64(operands::Xult64 {
            into: integer(Register::R6),
            lhs: integer(Register::R1),
            rhs: integer(Register::R2),
        }),
    )
    .expect("a comparison");
    Emitter::emit(
        &mut *machine,
        &operands::OpCode::BrIfXult64(operands::BrIfXult64 {
            lhs: integer(Register::R1),
            rhs: integer(Register::R2),
            target: 0,
        }),
    )
    .expect("a branch");
    Emitter::emit(
        &mut *machine,
        &operands::OpCode::Jump(operands::Jump { target: 11 }),
    )
    .expect("a jump");
    Emitter::emit(
        &mut *machine,
        &operands::OpCode::StackAlloc32(operands::StackAlloc32 { word: 64 }),
    )
    .expect("a frame opening");
    Emitter::emit(
        &mut *machine,
        &operands::OpCode::XmovFp(operands::XmovFp {
            into: integer(Register::R7),
        }),
    )
    .expect("a frame pointer");
    Emitter::emit(
        &mut *machine,
        &operands::OpCode::StackFree32(operands::StackFree32 { word: 64 }),
    )
    .expect("a frame closing");
    Emitter::emit(
        &mut *machine,
        &operands::OpCode::CallIndirectHost(operands::CallIndirectHost {
            syscall: Id::TimeSleepRaw.to_byte(),
        }),
    )
    .expect("a host call");
    Emitter::emit_trap(
        &mut *machine,
        Trapped {
            refusal: Refusal::Zero,
            site: Site {
                function: record,
                pc: 7,
            },
        },
    )
    .expect("a guard");
    Emitter::emit(&mut *machine, &operands::OpCode::Ret(operands::Ret {}))
        .expect("a return");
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
    let start = body.offset.to_usize();
    let bytes = &program.code()[start..start + body.length.to_usize()];

    let mut positions = Vec::new();
    let mut pc = 0_u32;
    let mut position = 0_u32;
    for frame in
        instructions(bytes, body.code_size).expect("the body is framed")
    {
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
    for frame in
        instructions(bytes, body.code_size).expect("the body is framed")
    {
        let fields = fields(frame, pc).expect("the operands read");
        let [first, second, _, _] = fields.regs;
        let first = integer(first);
        let second = integer(second);
        match frame.opcode() {
            Opcode::Xzero => Emitter::emit(
                &mut *machine,
                &operands::OpCode::Xzero(operands::Xzero { into: first }),
            )
            .expect("a constant"),
            Opcode::Xconst64 => Emitter::emit(
                &mut *machine,
                &operands::OpCode::Xconst64(operands::Xconst64 {
                    into: first,
                    immediate: fields.immediate,
                }),
            )
            .expect("a constant"),
            Opcode::XLoad64LeO32 => Emitter::emit(
                &mut *machine,
                &operands::OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
                    value: first,
                    base: second,
                    displacement: fields
                        .immediate
                        .try_to_i32()
                        .expect("the displacement is a word"),
                }),
            )
            .expect("a load"),
            Opcode::XStore64LeO32 => Emitter::emit(
                &mut *machine,
                &operands::OpCode::XStore64LeO32(operands::XStore64LeO32 {
                    value: first,
                    base: second,
                    displacement: fields
                        .immediate
                        .try_to_i32()
                        .expect("the displacement is a word"),
                }),
            )
            .expect("a store"),
            Opcode::Xadd64U32 => Emitter::emit(
                &mut *machine,
                &operands::OpCode::Xadd64U32(operands::Xadd64U32 {
                    into: first,
                    from: second,
                    immediate: fields.aux,
                }),
            )
            .expect("a folded sum"),
            Opcode::BrIfXult64 => Emitter::emit(
                &mut *machine,
                &operands::OpCode::BrIfXult64(operands::BrIfXult64 {
                    lhs: first,
                    rhs: second,
                    target: at(fields.target),
                }),
            )
            .expect("a branch"),
            Opcode::Ret => Emitter::emit(
                &mut *machine,
                &operands::OpCode::Ret(operands::Ret {}),
            )
            .expect("a return"),
            opcode => panic!("the walk does not direct {opcode:?}"),
        }
        pc += u32::from(frame.advance());
    }
    position.to_usize()
}

#[test]
fn one_directive_stream_reaches_the_design_and_rejects_host_owned_rows() {
    let program = program();
    let mut synthesized = vec![0; program.linear_bytes()];
    let mut synthesized_object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut synthesized,
            object: &mut synthesized_object,
            options: options(),
        },
    )
    .expect("the design takes the image");

    let record = program.record("constant-return").expect("it is there");
    let directed = direct(&mut design, record);
    let r0 = integer(Register::R0);
    let r1 = integer(Register::R1);
    let r2 = integer(Register::R2);
    let r3 = integer(Register::R3);
    assert!(
        Emitter::emit(
            &mut design,
            &operands::OpCode::EpipeRunHost(operands::EpipeRunHost {
                answer: r0,
                return_slot: r1,
                command_pointer: r2,
                command_length: r3,
            }),
        )
        .is_err(),
        "host-owned ePipe execution has its own static refusal"
    );
    assert!(
        Emitter::emit(
            &mut design,
            &operands::OpCode::RuntimeWorkRead(operands::RuntimeWorkRead {
                answer: r0
            }),
        )
        .is_err(),
        "runtime work reading has its own static refusal"
    );
    assert!(
        Emitter::emit(
            &mut design,
            &operands::OpCode::RuntimeWorkAbort(operands::RuntimeWorkAbort {
                target: r1
            }),
        )
        .is_err(),
        "runtime work abortion has its own static refusal"
    );
    assert!(
        Emitter::emit(
            &mut design,
            &operands::OpCode::RuntimeWorkWake(operands::RuntimeWorkWake {
                target: r2
            }),
        )
        .is_err(),
        "runtime work waking has its own static refusal"
    );
    assert!(
        Emitter::emit(
            &mut design,
            &operands::OpCode::RuntimeWorkWakeCurrent(
                operands::RuntimeWorkWakeCurrent {}
            ),
        )
        .is_err(),
        "current runtime work waking has its own static refusal"
    );

    Emitter::close(&mut design).expect("the record closes");
    let text =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    assert_eq!(arms(&text), directed);
}

#[test]
fn a_record_walked_from_polyasm_becomes_one_arm_for_each_directive() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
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
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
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
    assert!(text.starts_with("module polytime_top #("));
    assert_eq!(text.matches("\nendmodule").count(), 1);
    assert!(text.contains("case (current_record)"));
    assert!(text.contains("return_pc [0:CALL_DEPTH-1]"));
}

#[test]
fn a_load_drives_the_registered_port_in_two_phases() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes the image");
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit(
        &mut design,
        &operands::OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
            value: integer(Register::R4),
            base: integer(Register::R5),
            displacement: 0,
        }),
    )
    .expect("a load");
    Emitter::emit(
        &mut design,
        &operands::OpCode::XStore8O32(operands::XStore8O32 {
            value: integer(Register::R4),
            base: integer(Register::R6),
            displacement: 16,
        }),
    )
    .expect("a store");
    Emitter::close(&mut design).expect("the record closes");
    let text =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    assert!(text.contains("if (phase == 32'd0) begin"));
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
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes the image");
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit_trap(
        &mut design,
        Trapped {
            refusal: Refusal::Unsupported,
            site: Site { function: 0, pc: 4 },
        },
    )
    .expect("a guard");
    Emitter::emit(&mut design, &operands::OpCode::Ret(operands::Ret {}))
        .expect("a return");
    Emitter::close(&mut design).expect("the record closes");
    let text =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    assert!(text.contains("trapped <= 1'b1;"));
    assert!(text.contains(&format!(
        "trap_kind <= 8'd{};",
        Refusal::Unsupported.code()
    )));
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
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes the image");
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit(
        &mut design,
        &operands::OpCode::CallIndirectHost(operands::CallIndirectHost {
            syscall: Id::TimeSleepRaw.to_byte(),
        }),
    )
    .expect("a host call");
    assert!(
        Emitter::emit(
            &mut design,
            &operands::OpCode::CallIndirectHost(operands::CallIndirectHost {
                syscall: u8::MAX
            }),
        )
        .is_err()
    );
    Emitter::close(&mut design).expect("the record closes");
    let text =
        String::from_utf8(design.emitted().to_vec()).expect("it is text");
    assert!(text.contains("host_request <= 1'b1;"));
    assert!(text.contains(&format!(
        "host_ordinal <= 8'd{};",
        Id::TimeSleepRaw.to_byte()
    )));
    assert!(text.contains("if (host_ready) begin"));
    assert!(text.contains("atomic_result <= host_answer;"));
    assert!(text.contains("x[0] <= host_ready ? host_answer : atomic_result;"));
    assert!(text.contains("phase + 32'd1 >= CALL_CYCLES"));
    let answer = elaborated(&text, "host-call");
    assert!(
        answer.status.success(),
        "Icarus refused the host-call design:\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
    let answer = linted(&text, "host-call");
    assert!(
        answer.status.success(),
        "Verilator refused the host-call design:\n{}",
        String::from_utf8_lossy(&answer.stderr)
    );
}

#[test]
fn the_shape_of_the_design_is_the_shape_the_options_named() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: VerilogMachineOptions {
                address_bits: 16,
                module_prefix: "acme".into(),
                register_bits: 32,
                reset_active_high: false,
                ..options()
            },
        },
    )
    .expect("the design takes the image");
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit(
        &mut design,
        &operands::OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R1),
            immediate: 7,
        }),
    )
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
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes the image");
    Emitter::open(&mut design, 0).expect("the record opens");

    Emitter::emit(
        &mut design,
        &operands::OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R1),
            immediate: 7,
        }),
    )
    .expect("the integer constant this design does spell");
    assert!(
        Emitter::emit(
            &mut design,
            &operands::OpCode::FConst32(operands::FConst32 {
                into: Banked {
                    register: Register::R1,
                    file: FloatFile,
                },
                value: 7,
            }),
        )
        .is_err(),
        "a float constant was written into the integer file with nothing \
         said, which is the exact fault asking on the selection road exists \
         to prevent",
    );
    assert!(
        Emitter::emit(
            &mut design,
            &operands::OpCode::Vconst128(operands::Vconst128 {
                into: Banked {
                    register: Register::R1,
                    file: VectorFile,
                },
                value: 7,
            }),
        )
        .is_err(),
        "a vector constant was written into the integer file with nothing \
         said",
    );

    Emitter::emit(
        &mut design,
        &operands::OpCode::Xmov(operands::Xmov {
            into: integer(Register::R2),
            from: integer(Register::R1),
        }),
    )
    .expect("the integer move this design does spell");
    assert!(
        Emitter::emit(
            &mut design,
            &operands::OpCode::Fmov(operands::Fmov {
                into: Banked {
                    register: Register::R2,
                    file: FloatFile,
                },
                from: Banked {
                    register: Register::R1,
                    file: FloatFile,
                },
            }),
        )
        .is_err(),
        "a float move carried a rounding file's value through the integer \
         file",
    );
    assert!(
        Emitter::emit(
            &mut design,
            &operands::OpCode::Vmov(operands::Vmov {
                into: Banked {
                    register: Register::R2,
                    file: VectorFile,
                },
                from: Banked {
                    register: Register::R1,
                    file: VectorFile,
                },
            }),
        )
        .is_err(),
        "a vector move carried a packed lane layout through the integer file",
    );
}

#[test]
fn a_register_the_design_has_not_is_refused() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<4>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes the image");
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit(
        &mut design,
        &operands::OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R3),
            immediate: 1,
        }),
    )
    .expect("a register it has");
    assert!(
        Emitter::emit(
            &mut design,
            &operands::OpCode::Xconst64(operands::Xconst64 {
                into: integer(Register::R4),
                immediate: 1,
            }),
        )
        .is_err()
    );
    assert!(
        Emitter::emit(
            &mut design,
            &operands::OpCode::Xmov(operands::Xmov {
                into: integer(Register::R0),
                from: integer(Register::R9),
            }),
        )
        .is_err()
    );
    assert!(
        Emitter::emit(
            &mut design,
            &operands::OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
                value: integer(Register::R9),
                base: integer(Register::R0),
                displacement: 0,
            }),
        )
        .is_err()
    );
    assert!(
        Emitter::emit(
            &mut design,
            &operands::OpCode::XLoad64LeG32(operands::XLoad64LeG32 {
                value: integer(Register::R0),
                memory: integer(Register::R1),
                bound: integer(Register::R2),
                address: integer(Register::R3),
                displacement: 0,
            }),
        )
        .is_err()
    );
    assert!(
        Emitter::emit(
            &mut design,
            &operands::OpCode::XStore64LeO32(operands::XStore64LeO32 {
                value: integer(Register::R0),
                base: integer(Register::R4),
                displacement: 0,
            }),
        )
        .is_err()
    );
}

#[test]
fn a_buffer_that_cannot_hold_the_design_is_refused() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; 64];
    let mut design = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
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
            ::polytime_machine_verilog::machine::Creating {
                code: program.code(),
                bodies: program.bodies(),
                linear: &mut linear,
                object: &mut object,
                options: options(),
            },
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
    let machine = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: VerilogMachineOptions {
                address_bits: 24,
                register_bits: 32,
                ..options()
            },
        },
    )
    .expect("the design takes the image");
    let board = machine.board();
    let capabilities = machine.capabilities();
    assert_eq!(capabilities.ground, Ground::Bare);
    assert!(!capabilities.hosted());
    assert_eq!(capabilities.page_bytes, None);
    assert_eq!(capabilities.pointer_width, PointerWidth::Bits32);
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
        u32::from(board.cycles(InstructionClass::Integer))
    );
    assert_eq!(
        timing.load,
        u32::from(board.cycles(InstructionClass::Memory))
    );
    assert!(capabilities.checked().is_ok());
    assert!(capabilities.needs_atomics());
    assert_eq!(capabilities.vector_bytes(), None);
    assert!(!capabilities.vectorises_search());
    assert!(!capabilities.expands_copy(1));
    assert_eq!(
        capabilities.held_registers,
        ::core::num::NonZeroU32::new(
            u32::try_from_usize(REGISTERS)
                .expect("the count fits a register name"),
        )
    );
}

#[test]
fn a_branch_carries_its_own_comparator_rather_than_reading_a_predicate() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes the image");
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit(
        &mut design,
        &operands::OpCode::BrIfXult64(operands::BrIfXult64 {
            lhs: integer(Register::R1),
            rhs: integer(Register::R2),
            target: 6,
        }),
    )
    .expect("an unsigned wide branch");
    Emitter::emit(
        &mut design,
        &operands::OpCode::BrIfXslt32(operands::BrIfXslt32 {
            lhs: integer(Register::R1),
            rhs: integer(Register::R2),
            target: 6,
        }),
    )
    .expect("a signed narrow branch");
    Emitter::emit(
        &mut design,
        &operands::OpCode::BrIfXeq64I32(operands::BrIfXeq64I32 {
            lhs: integer(Register::R3),
            rhs: u32::MAX,
            target: 6,
        }),
    )
    .expect("a branch against a constant");
    Emitter::emit(
        &mut design,
        &operands::OpCode::BrIf(operands::BrIf {
            condition: integer(Register::R4),
            target: 6,
        }),
    )
    .expect("a branch on a register alone");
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
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes the image");
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit(
        &mut design,
        &operands::OpCode::Xadd64U32(operands::Xadd64U32 {
            into: integer(Register::R1),
            from: integer(Register::R1),
            immediate: 4096,
        }),
    )
    .expect("a folded sum");
    Emitter::emit(
        &mut design,
        &operands::OpCode::Xband64S32(operands::Xband64S32 {
            into: integer(Register::R2),
            from: integer(Register::R1),
            immediate: 255,
        }),
    )
    .expect("a folded mask");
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
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes the image");
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit_label(&mut design, Labeled { step: 0 })
        .expect("a landing at the first arm");
    Emitter::emit(
        &mut design,
        &operands::OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R1),
            immediate: 7,
        }),
    )
    .expect("a constant");
    assert!(
        Emitter::emit_label(&mut design, Labeled { step: 0 }).is_err(),
        "a landing that names a written arm has drifted"
    );
    Emitter::emit_label(&mut design, Labeled { step: 1 })
        .expect("a landing at the next arm");
    Emitter::emit(
        &mut design,
        &operands::OpCode::Jump(operands::Jump { target: 0 }),
    )
    .expect("a jump back to the landing");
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
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes the image");
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit(
        &mut design,
        &operands::OpCode::StackAlloc32(operands::StackAlloc32 { word: 32 }),
    )
    .expect("a frame opening");
    Emitter::emit(
        &mut design,
        &operands::OpCode::XmovFp(operands::XmovFp {
            into: integer(Register::R2),
        }),
    )
    .expect("a frame pointer");
    assert!(
        Emitter::emit(
            &mut design,
            &operands::OpCode::XmovFp(operands::XmovFp {
                into: integer(Register::R8),
            }),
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
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes the image");
    Emitter::open(&mut design, 0).expect("the record opens");
    Emitter::emit(
        &mut design,
        &operands::OpCode::XLoad8U32O32(operands::XLoad8U32O32 {
            value: integer(Register::R1),
            base: integer(Register::R0),
            displacement: 0,
        }),
    )
    .expect("an unsigned byte");
    Emitter::emit(
        &mut design,
        &operands::OpCode::XLoad8S32O32(operands::XLoad8S32O32 {
            value: integer(Register::R2),
            base: integer(Register::R0),
            displacement: 0,
        }),
    )
    .expect("a signed byte");
    Emitter::emit(
        &mut design,
        &operands::OpCode::XLoad16LeS32O32(operands::XLoad16LeS32O32 {
            value: integer(Register::R3),
            base: integer(Register::R0),
            displacement: 0,
        }),
    )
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
const ONE_EMPTY_BODY: &[::polytime_machine_verilog::machine::Body] =
    &[::polytime_machine_verilog::machine::Body {
        offset: 0,
        length: 0,
        code_size: 0,
    }];

/// The typed register slots used for a registry-wide selection census.
const CENSUS_REGISTERS: [Option<Register>; SCHEMA_SLOTS] = [
    Some(Register::R1),
    Some(Register::R2),
    Some(Register::R3),
    Some(Register::R4),
    Some(Register::R5),
    Some(Register::R6),
];

/// The valid landing carried by a census jump table.
const CENSUS_ARMS: [Option<u32>; 1] = [Some(0)];

/// Builds the row-specific operand struct the registry declares.
fn census_instruction(opcode: Opcode) -> Option<OpCode<'static>> {
    decoded(&OperandFields {
        opcode,
        registers: CENSUS_REGISTERS,
        immediate: 1,
        auxiliary: u32::from(Id::TimeSleepRaw.to_byte()),
        step: 1,
        mask: 0,
        landing: Some(0),
        address: 0,
        target_index: 0,
        target_offset: 0,
        arms: &CENSUS_ARMS,
        site: 0,
    })
    .ok()
}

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
        OpCode::Xconst64(operands::carried::Xconst64 {
            into: integer(Register::R1),
            immediate: 42,
        }),
        OpCode::Xadd64(operands::carried::Xadd64 {
            into: integer(Register::R3),
            lhs: integer(Register::R1),
            rhs: integer(Register::R2),
        }),
        OpCode::XLoad32LeO32(operands::carried::XLoad32LeO32 {
            value: integer(Register::R4),
            base: integer(Register::R2),
            displacement: 8,
        }),
        OpCode::BrIfXeq64(operands::carried::BrIfXeq64 {
            lhs: integer(Register::R3),
            rhs: integer(Register::R2),
            target: 0,
        }),
        OpCode::Xadd64(operands::carried::Xadd64 {
            into: integer(Register::R0),
            lhs: integer(Register::R3),
            rhs: integer(Register::R4),
        }),
        OpCode::Ret(operands::carried::Ret {}),
    ];

    let mut linear = vec![0_u8; 1 << 16];
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: &[],
            bodies: ONE_EMPTY_BODY,
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes the image");

    let mut emits = vec![Selected::default(); steps.len()];
    let mut written = 0;
    for held in &steps {
        written += Emitter::select(
            &design,
            Selecting {
                into: &mut emits[written..],
                opcode: held,
            },
        )
        .expect("the step is selected");
    }
    assert_eq!(written, steps.len(), "one arm names one step");
    let mut bytes = vec![0_u8; SELECTION_BYTES];
    let length = Emitter::finish(
        &design,
        Finishing {
            emits: &emits[..written],
            into: &mut bytes,
        },
    )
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
    for step in &steps {
        Emitter::emit(&mut design, step).expect("the actual instruction emits");
    }
    Emitter::close(&mut design).expect("the record closes");
    design.emit_top().expect("the whole circuit is assembled");
    String::from_utf8(design.emitted().to_vec()).expect("it is text")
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
        ::polytime_machine_verilog::machine::Creating {
            code: &[],
            bodies: ONE_EMPTY_BODY,
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes the image");
    let mut emits = [Selected::default(); 1];

    let instructions = [
        OpCode::FConst64(operands::carried::FConst64 {
            into: Banked {
                register: Register::R1,
                file: FloatFile,
            },
            immediate: 0,
        }),
        OpCode::Fmov(operands::carried::Fmov {
            into: Banked {
                register: Register::R1,
                file: FloatFile,
            },
            from: Banked {
                register: Register::R2,
                file: FloatFile,
            },
        }),
        OpCode::Vconst128(operands::carried::Vconst128 {
            into: Banked {
                register: Register::R1,
                file: VectorFile,
            },
            value: 0,
        }),
    ];
    for instruction in instructions {
        let opcode = instruction.opcode();
        let refusal = Emitter::select(
            &design,
            Selecting {
                into: &mut emits,
                opcode: &instruction,
            },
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
fn refuses_indirect_calls_and_host_owned_runtime_rows_by_their_own_contracts() {
    let mut linear = vec![0_u8; 1 << 16];
    let mut object = vec![0_u8; OBJECT_BYTES];
    let design = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: &[],
            bodies: ONE_EMPTY_BODY,
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes the image");
    let mut emits = [Selected::default(); 1];

    let refused = [
        OpCode::CallIndirect(operands::carried::CallIndirect {
            target: integer(Register::R1),
        }),
        OpCode::EpipeRunHost(operands::carried::EpipeRunHost {
            answer: integer(Register::R0),
            return_slot: integer(Register::R1),
            command_pointer: integer(Register::R2),
            command_length: integer(Register::R3),
        }),
        OpCode::RuntimeWorkRead(operands::carried::RuntimeWorkRead {
            answer: integer(Register::R0),
        }),
        OpCode::RuntimeWorkAbort(operands::carried::RuntimeWorkAbort {
            target: integer(Register::R1),
        }),
        OpCode::RuntimeWorkWake(operands::carried::RuntimeWorkWake {
            target: integer(Register::R2),
        }),
        OpCode::RuntimeWorkWakeCurrent(
            operands::carried::RuntimeWorkWakeCurrent {},
        ),
    ];
    for instruction in refused {
        let opcode = instruction.opcode();
        let refusal = Emitter::select(
            &design,
            Selecting {
                into: &mut emits,
                opcode: &instruction,
            },
        );
        assert!(
            refusal.is_err(),
            "{opcode:?} must not pass this design's static selection contract"
        );
    }
    let host = Emitter::select(
        &design,
        Selecting {
            into: &mut emits,
            opcode: &OpCode::CallIndirectHost(
                operands::carried::CallIndirectHost {
                    syscall: Id::TimeSleepRaw.to_byte(),
                },
            ),
        },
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
    let Some(hierarchy) = said.rsplit("=== polytime_top ===").next() else {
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
        said.contains("polytime_top"),
        "the execution circuit did not survive synthesis:\n{said}"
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
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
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
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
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
        let Some(asked) = census_instruction(opcode) else {
            continue;
        };
        let mut emits = [Selected::default(); 8];
        let Ok(taken) = Emitter::select(
            &machine,
            Selecting {
                into: &mut emits,
                opcode: &asked,
            },
        ) else {
            continue;
        };
        selects += 1;
        let mut bytes = vec![0_u8; SELECTION_BYTES];
        if Emitter::finish(
            &machine,
            Finishing {
                emits: &emits[..taken],
                into: &mut bytes,
            },
        )
        .is_ok()
        {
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
