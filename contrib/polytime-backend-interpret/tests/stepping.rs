//! What a run does, checked against the state it is handed.
//!
//! Every fixture here is named for the shape it steps, and every one is handed
//! the same thing: an environment and no machine. That is the point being
//! tested. The environment below implements
//! [`::polytime_core::environment::Environment`] and nothing else (it has no
//! `emit_*` to call and is not a machine), so a fixture that runs at all is
//! proof that stepping a body asks for no emission.
//!
//! Every body run here comes off disk. [`fixture`] takes the instructions a
//! fixture names, lays them out, encodes them into a `.poly` envelope, writes
//! it, reads it back and decodes it, and only what comes back is opened. A
//! hand-written table of guest bodies stood here once, inside the crate the
//! passes live in, and a mirror of the guest is a second truth; what is run
//! now is an image the format carries.

mod fixture;

use ::wasm_direct_core::primitive::BigPrimitive;

use ::polyasm_format::{
    bank::IntegerFile,
    executable::{Data, Linkage, Opcode},
    operands::{self, OpCode},
    register::{Banked, Register},
};
use ::polytime_backend_interpret::{
    Calling, Environment, InterpretBackend, Reach, Reacher,
};
use ::polytime_backend_jit::analysis::Bodies;
use ::polytime_core::{
    Result,
    backend::Extending,
    capability::{Capabilities, Windows},
    machine::Emitter,
};

use crate::fixture::{
    Body, Guest, LINEAR_BYTES as LINEAR, MAX_ACCESS_BYTES, OPERAND_OFFSET,
    STACK_BASE, STACK_BYTES,
};

/// An unrelated numeric host operation whose one-argument contract exercises
/// the generic `CallIndirectHost` path without borrowing a runtime-work role.
const CLOSED: ::polyasm_format::syscall::Id =
    ::polyasm_format::syscall::Id::PipeClose;

/// The guest register file every fixture runs against.
///
/// The format's own width, and not a smaller file that would still hold every
/// register these fixtures name. The stack pointer is a slot of this file and
/// the contract fixes which slot, so a file narrower than that slot is a file
/// no PolyASM body can be stepped against, whatever else it holds.
const REGISTERS: usize = ::polyasm_format::executable::REGISTER_SET_WIDTH;

/// The state one run is handed, and the whole of what it is handed.
#[derive(Clone, Debug)]
struct Lent {
    linear: [u8; LINEAR],
    registers: [u64; REGISTERS],
    ordinals: Vec<u32>,
    widths: Vec<usize>,
}

impl Default for Lent {
    fn default() -> Self {
        Self {
            linear: [0; LINEAR],
            registers: [0; REGISTERS],
            ordinals: Vec::new(),
            widths: Vec::new(),
        }
    }
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: u64::from_usize(LINEAR),
                stack_base: STACK_BASE,
                stack_bytes: STACK_BYTES,
                read_only_bytes: 0,
                max_access_bytes: MAX_ACCESS_BYTES,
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

    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        let Calling {
            ordinal,
            arguments,
            answers,
        } = calling;
        self.ordinals.push(ordinal);
        self.widths.push(arguments.len());
        answers[0] = arguments.first().copied().unwrap_or_default() + 1;
        Ok(1)
    }
}

/// Answers one guest built from one body, as the bytes a backend reads.
fn guest(body: Body) -> Vec<u8> {
    let mut guest = Guest::default();
    let record = guest.record("stepping/one", body);
    guest.enter(record);
    guest.build().expect("a guest that will not be written")
}

/// Answers the record a guest of one body is given.
fn only(program: &[u8]) -> u32 {
    Bodies::open(program)
        .expect("a program that will not open")
        .entry()
        .expect("a program with an entry record")
}

/// How many frames the chain a depth fixture calls through stands open.
///
/// Eight, which is deeper than the bound the fixture names and shallower than
/// anything an allocation would refuse, so the two answers it asserts differ
/// in the bound alone.
const CHAIN: usize = 8;

/// A run that calls deep reaches the end of the chain it entered.
///
/// The frames are a `Vec` this loop pushes onto and never this process's own
/// stack: entering a record is an assignment in one loop and not a call, so
/// no depth of guest recursion reaches this process's stack at all. That is
/// what this asserts, and it is why no depth is named anywhere in it. A
/// ceiling on depth is a check, so it is a plugin's and never this backend's.
#[test]
fn a_deep_run_reaches_the_end_of_the_chain_it_entered() {
    let mut guest = Guest::default();
    for frame in 0..CHAIN {
        let mut body = Body::new(OPERAND_OFFSET);
        if let Some(deeper) = frame.checked_add(1).filter(|at| *at < CHAIN) {
            Emitter::emit(
                &mut body,
                &OpCode::Call(operands::Call {
                    record: u32::try_from(deeper)
                        .expect("a record ordinal the format carries"),
                }),
            )
            .expect("a direct call");
        }
        Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");
        let at = guest.record(&format!("stepping/chain-{frame}"), body);
        assert_eq!(at, frame, "records are added in the order they call");
    }
    guest.enter(0);
    let program = guest.build().expect("a guest that will not be written");
    let bodies = Bodies::open(&program).expect("a program opened");
    let entry = bodies.entry().expect("a program with an entry record");

    let policy = ::polytime_backend_interpret::InterpretOptions {
        shape: ::polytime_backend_jit::analysis::ShapeOptions::inert(),
        ..Default::default()
    };
    let mut lent = Lent::default();
    InterpretBackend::new(policy)
        .perform::<Lent>(&bodies, Reach::Entered(entry), &mut lent)
        .expect(
            "a chain of frames is walked in one loop, so a chain this deep \
             reaches its end",
        );
}

/// Arithmetic is performed where it stands, and the answer is in the file.
#[test]
fn a_body_of_arithmetic_leaves_its_answer_in_the_file() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            immediate: 100,
        }),
    )
    .expect("an integer constant");
    Emitter::emit(
        &mut body,
        &OpCode::Xadd64U32(operands::Xadd64U32 {
            into: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            from: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            immediate: 5,
        }),
    )
    .expect("an immediate add");
    Emitter::emit(
        &mut body,
        &OpCode::Xmov(operands::Xmov {
            into: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            from: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
        }),
    )
    .expect("an integer move");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");
    let program = guest(body);
    let mut lent = Lent::default();
    let backend = InterpretBackend::default();
    let ran = backend
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect("a run that will not fail");
    assert!(ran.steps >= 4);
    assert_eq!(lent.registers[1], 100);
    assert_eq!(lent.registers[2], 105);
    assert_eq!(lent.registers[3], 105);
}

#[test]
fn prepared_instructions_reuse_code_with_independent_invocation_state() {
    let prepared = {
        let mut body = Body::new(OPERAND_OFFSET);
        let register = Banked {
            register: Register::R0,
            file: IntegerFile,
        };
        body.emit(&OpCode::Xadd64U32(operands::Xadd64U32 {
            into: register,
            from: register,
            immediate: 1,
        }))
        .unwrap();
        body.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        let bytes = guest(body);
        let bodies = Bodies::open(&bytes).unwrap();
        InterpretBackend::default().prepare(&bodies).unwrap()
    };
    let mut first = Lent::default();
    let mut second = Lent::default();
    second.registers[0] = 100;
    for expected in 1..=3 {
        let ran = prepared.perform(Reach::Loaded, &mut first).unwrap();
        assert_eq!(first.registers[0], expected);
        assert_eq!(ran.depth, 0);
        assert_eq!(ran.steps, 2);
    }
    assert!(
        prepared
            .perform(Reach::Entered(u32::MAX), &mut second)
            .is_err()
    );
    prepared.perform(Reach::Loaded, &mut second).unwrap();
    assert_eq!(second.registers[0], 101);
    assert_eq!(first.registers[0], 3);
}

#[test]
fn linked_pc_addresses_survive_portable_ir_conversion() {
    use polytime_core::portable::{container, decode, link};

    for expected in [0_u32, 2900, i32::MAX as u32] {
        let mut body = Body::new(OPERAND_OFFSET);
        body.emit(&OpCode::Xpcadd(operands::Xpcadd {
            into: Banked {
                register: Register::R5,
                file: IntegerFile,
            },
            address: expected,
        }))
        .unwrap();
        body.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        let bytes = guest(body);
        let container = container::decode(&bytes).unwrap();
        let linked = link::link(link::Linkable {
            sections: &container.sections,
            header: container.header,
            heap_end: None,
        })
        .unwrap();
        let program = decode::decode(&linked.functions).unwrap();
        let mut lent = Lent::default();
        lent.registers[usize::from(Register::R5.number())] = u64::MAX;
        InterpretBackend::default()
            .perform(&program, Reach::Entered(linked.entry.unwrap()), &mut lent)
            .unwrap();
        assert_eq!(
            lent.registers[usize::from(Register::R5.number())],
            u64::from(expected)
        );
    }
}

#[test]
fn a_data_address_places_the_linked_object_address_in_its_register() {
    for (index, offset, expected) in [(0_u32, 0_u32, 1_u32), (1, 3, 11)] {
        let mut body = Body::new(OPERAND_OFFSET);
        Emitter::emit(
            &mut body,
            &OpCode::DataAddress(operands::DataAddress {
                into: Banked {
                    register: Register::R5,
                    file: IntegerFile,
                },
                target_index: index,
                target_offset: offset,
            }),
        )
        .expect("a data address");
        Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");

        let mut guest = Guest::default();
        let first = guest.data(Data {
            alignment: Some(1),
            bytes: vec![0; 5],
            linkage: Linkage::Local,
            name: "stepping/data-first".to_owned(),
            relocations: Vec::new(),
            tls: false,
            writable: true,
        });
        let target = guest.data(Data {
            alignment: Some(8),
            bytes: vec![0; 16],
            linkage: Linkage::Local,
            name: "stepping/data-target".to_owned(),
            relocations: Vec::new(),
            tls: false,
            writable: true,
        });
        assert_eq!(first, 0);
        assert_eq!(target, 1);
        let entry = guest.record("stepping/data-address", body);
        guest.enter(entry);
        let program = guest.build().expect("a guest that will not be written");
        let bodies = Bodies::open(&program).expect("a program opened");
        let addressed = bodies
            .steps()
            .iter()
            .find(|step| step.opcode == Opcode::DataAddress)
            .expect("the data-address step");
        assert_eq!(addressed.target_index, index);
        assert_eq!(addressed.target_offset, offset);
        assert_eq!(addressed.address, expected);
        let mut lent = Lent::default();
        lent.registers[usize::from(Register::R5.number())] = u64::MAX;
        InterpretBackend::default()
            .perform::<Lent>(
                &bodies,
                Reach::Entered(bodies.entry().expect("an entry record")),
                &mut lent,
            )
            .expect("a data address that will be placed");
        assert_eq!(
            lent.registers[usize::from(Register::R5.number())],
            u64::from(expected)
        );
    }
}

#[test]
fn a_function_address_places_the_linked_body_address_in_its_register() {
    for (index, offset) in [(0_u32, 0_u32), (2, 3)] {
        let mut entry_body = Body::new(OPERAND_OFFSET);
        Emitter::emit(
            &mut entry_body,
            &OpCode::FunctionAddress(operands::FunctionAddress {
                into: Banked {
                    register: Register::R6,
                    file: IntegerFile,
                },
                target_index: index,
                target_offset: offset,
            }),
        )
        .expect("a function address");
        Emitter::emit(&mut entry_body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");

        let mut middle_body = Body::new(OPERAND_OFFSET);
        Emitter::emit(&mut middle_body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");
        let mut target_body = Body::new(OPERAND_OFFSET);
        Emitter::emit(&mut target_body, &OpCode::Nop(operands::Nop {}))
            .expect("a no-operation");
        Emitter::emit(&mut target_body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");

        let mut guest = Guest::default();
        let entry = guest.record("stepping/function-address-entry", entry_body);
        let middle =
            guest.record("stepping/function-address-middle", middle_body);
        let target =
            guest.record("stepping/function-address-target", target_body);
        assert_eq!(entry, 0);
        assert_eq!(middle, 1);
        assert_eq!(target, 2);
        guest.enter(entry);
        let program = guest.build().expect("a guest that will not be written");
        let bodies = Bodies::open(&program).expect("a program opened");
        let target_start = bodies
            .bodies()
            .iter()
            .find(|body| body.record == index)
            .map(|body| body.pc)
            .expect("the addressed body");
        let addressed = bodies
            .steps()
            .iter()
            .find(|step| step.opcode == Opcode::FunctionAddress)
            .expect("the function-address step");
        assert_eq!(addressed.target_index, index);
        assert_eq!(addressed.target_offset, offset);
        assert_eq!(addressed.address, target_start + offset);
        let mut lent = Lent::default();
        lent.registers[usize::from(Register::R6.number())] = u64::MAX;
        InterpretBackend::default()
            .perform::<Lent>(
                &bodies,
                Reach::Entered(bodies.entry().expect("an entry record")),
                &mut lent,
            )
            .expect("a function address that will be placed");
        assert_eq!(
            lent.registers[usize::from(Register::R6.number())],
            u64::from(target_start + offset),
        );
    }
}

/// The value the caller below puts in the register it names first.
const FIRST: u32 = 7;

/// The value it leaves standing in the register the first argument lands in.
///
/// Different from [`FIRST`], and it has to be: the second argument names
/// register zero, which is where the first argument is written. A run that
/// moved the arguments one at a time would pass this call `FIRST` twice and a
/// sum of fourteen, which is why the two numbers and the sum they make are
/// all distinct.
const SECOND: u32 = 9;

/// A call that carries its arguments places them before the callee reads them.
///
/// `Call1` through `Call4` are a call *and* the moves before it: the format
/// spells `call2 arg1, arg2` as "the first argument is in `arg1`, the second
/// in `arg2`, now enter". A run that entered without moving them hands the
/// callee whatever the argument registers last held, which is what a caller
/// that placed its own arguments would have left there and what one of these
/// calls deliberately did not.
///
/// The second argument names register zero on purpose. That is the case a
/// sequential move gets wrong: the first argument is written into register
/// zero, so reading the second afterwards reads the first again. Both sources
/// have to be read before either destination is written, and the sum is what
/// says whether they are.
#[test]
fn a_call_that_carries_its_arguments_places_them_before_it_enters() {
    let mut callee = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut callee,
        &OpCode::Xmov(operands::Xmov {
            into: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            from: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
        }),
    )
    .expect("the first argument move");
    Emitter::emit(
        &mut callee,
        &OpCode::Xmov(operands::Xmov {
            into: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            from: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
        }),
    )
    .expect("the second argument move");
    Emitter::emit(&mut callee, &OpCode::Ret(operands::Ret {}))
        .expect("a return");

    let mut caller = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut caller,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R5,
                file: IntegerFile,
            },
            immediate: i64::from(FIRST),
        }),
    )
    .expect("the first argument constant");
    Emitter::emit(
        &mut caller,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            immediate: i64::from(SECOND),
        }),
    )
    .expect("the second argument constant");
    Emitter::emit(
        &mut caller,
        &OpCode::Call2(operands::Call2 {
            argument0: Banked {
                register: Register::R5,
                file: IntegerFile,
            },
            argument1: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            record: 1,
        }),
    )
    .expect("a two-argument call");
    Emitter::emit(&mut caller, &OpCode::Ret(operands::Ret {}))
        .expect("a return");

    let mut guest = Guest::default();
    let entry = guest.record("stepping/caller", caller);
    let entered = guest.record("stepping/z-callee", callee);
    assert_eq!(entered, 1, "the callee is the record the call names");
    guest.enter(entry);
    let program = guest.build().expect("a guest that will not be written");

    let mut lent = Lent::default();
    let backend = InterpretBackend::default();
    backend
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect("a run that will not fail");

    assert_eq!(
        lent.registers[0],
        u64::from(FIRST),
        "the first argument never reached the register the callee reads it \
         from, so the callee takes whatever the caller leaves there",
    );
    assert_eq!(
        lent.registers[1],
        u64::from(SECOND),
        "the second argument never reached its register, or it read the \
         first argument's destination after a write landed there",
    );
    assert_eq!(
        (lent.registers[2], lent.registers[3]),
        (u64::from(FIRST), u64::from(SECOND)),
        "the callee read something other than the two values the call \
         carried; the two assertions above say what the registers hold when \
         the run ends and this one says what the callee saw while it ran",
    );
}

/// A body that stores and loads reaches the memory it is lent.
#[test]
fn a_body_that_stores_reaches_the_memory_it_was_lent() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            immediate: 0,
        }),
    )
    .expect("an address constant");
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            immediate: 0x0102_0304,
        }),
    )
    .expect("a stored constant");
    Emitter::emit(
        &mut body,
        &OpCode::XStore64LeO32(operands::XStore64LeO32 {
            value: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            base: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            displacement: 64,
        }),
    )
    .expect("a whole-word store");
    Emitter::emit(
        &mut body,
        &OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
            value: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            base: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            displacement: 64,
        }),
    )
    .expect("a whole-word load");
    Emitter::emit(
        &mut body,
        &OpCode::XLoad8U32O32(operands::XLoad8U32O32 {
            value: Banked {
                register: Register::R4,
                file: IntegerFile,
            },
            base: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            displacement: 64,
        }),
    )
    .expect("a byte load");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");
    let program = guest(body);
    let mut lent = Lent::default();
    let backend = InterpretBackend::default();
    backend
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect("a run that will not fail");
    assert_eq!(lent.linear[64], 0x04);
    assert_eq!(lent.registers[3], 0x0102_0304);
    assert_eq!(lent.registers[4], 0x04);
}

/// A loop runs until its branch stops taking, and no further.
#[test]
fn a_loop_runs_until_its_branch_stops_taking() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            immediate: 0,
        }),
    )
    .expect("a loop counter constant");
    let top = body.label();
    body.bind(top).expect("the loop landing");
    Emitter::emit(
        &mut body,
        &OpCode::Xadd64U32(operands::Xadd64U32 {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            from: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            immediate: 1,
        }),
    )
    .expect("a loop increment");
    Emitter::emit(
        &mut body,
        &OpCode::BrIfXult64U32(operands::BrIfXult64U32 {
            lhs: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            rhs: 10,
            target: u32::try_from(top).expect("a label the format carries"),
        }),
    )
    .expect("the loop branch");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");
    let program = guest(body);
    let mut lent = Lent::default();
    let backend = InterpretBackend::default();
    let ran = backend
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect("a run that will not fail");
    assert_eq!(lent.registers[1], 10);
    assert!(ran.steps > 10);
}

/// A host call is handed the registers the convention passes in.
#[test]
fn a_host_call_is_handed_the_registers_the_convention_passes_in() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            immediate: 41,
        }),
    )
    .expect("a host argument constant");
    Emitter::emit(
        &mut body,
        &OpCode::CallIndirectHost(operands::CallIndirectHost {
            syscall: CLOSED.to_byte(),
        }),
    )
    .expect("a host call");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");
    let program = guest(body);
    let mut lent = Lent::default();
    let backend = InterpretBackend::default();
    backend
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect("a run that will not fail");
    assert_eq!(lent.ordinals, vec![u32::from(CLOSED.to_byte())]);
    assert_eq!(lent.registers[0], 42);
}

/// The operation whose signature is three registers wide, so that two calls
/// stepped in one body cannot both be handed the same number of them.
const SENT: ::polyasm_format::syscall::Id =
    ::polyasm_format::syscall::Id::EpipeSend;

/// A host call is handed the registers its own operation declares, and never
/// a width chosen here.
///
/// Two operations of different arity are stepped in one body, so a run that
/// handed both the same number of registers fails whatever that number is:
/// there is no single constant this passes under. The expected widths are read
/// out of the same table the host reads before it accepts a call, which is
/// what makes the two sides one contract rather than two that happen to agree.
#[test]
fn a_host_call_is_handed_the_arity_its_own_operation_declares() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::CallIndirectHost(operands::CallIndirectHost {
            syscall: CLOSED.to_byte(),
        }),
    )
    .expect("the first host call");
    Emitter::emit(
        &mut body,
        &OpCode::CallIndirectHost(operands::CallIndirectHost {
            syscall: SENT.to_byte(),
        }),
    )
    .expect("the second host call");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");
    let program = guest(body);
    let mut lent = Lent::default();
    let backend = InterpretBackend::default();
    backend
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect("a run that will not fail");
    let closed = ::polyasm_format::syscall::arity(CLOSED.to_byte())
        .expect("an operation the table names");
    let sent = ::polyasm_format::syscall::arity(SENT.to_byte())
        .expect("an operation the table names");
    assert_ne!(closed, sent, "two arities that would prove nothing apart");
    assert_eq!(lent.widths, vec![closed, sent]);
}

/// An ePipe host run is not recast as a numeric host call by this backend.
#[test]
fn an_epipe_host_run_is_refused_without_an_epipe_host_contract() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::EpipeRunHost(operands::EpipeRunHost {
            answer: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            return_slot: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            command_pointer: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            command_length: Banked {
                register: Register::R4,
                file: IntegerFile,
            },
        }),
    )
    .expect("an ePipe host-run row");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");
    let program = guest(body);
    let mut lent = Lent::default();
    let refusal = InterpretBackend::default()
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect_err("an interpreter has no ePipe host contract");

    assert_eq!(
        *refusal.kind(),
        ::wasm_direct_core::error::ErrorKind::Unsupported,
        "an ePipe host run was not refused as an unsupported role: {refusal}",
    );
    assert!(
        lent.ordinals.is_empty(),
        "an ePipe host run borrowed the numeric host-call path",
    );
}

/// A runtime work read is not recast as a numeric host call by this backend.
#[test]
fn a_runtime_work_read_is_refused_without_a_work_read_contract() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::RuntimeWorkRead(operands::RuntimeWorkRead {
            answer: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
        }),
    )
    .expect("a runtime work-read row");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");
    let program = guest(body);
    let mut lent = Lent::default();
    let refusal = InterpretBackend::default()
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect_err("an interpreter has no runtime work-read contract");

    assert_eq!(
        *refusal.kind(),
        ::wasm_direct_core::error::ErrorKind::Unsupported,
        "a runtime work read was not refused as an unsupported role: \
         {refusal}",
    );
    assert!(
        lent.ordinals.is_empty(),
        "a runtime work read borrowed the numeric host-call path",
    );
}

/// A runtime work abort is not recast as a numeric host call by this backend.
#[test]
fn a_runtime_work_abort_is_refused_without_a_work_abort_contract() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::RuntimeWorkAbort(operands::RuntimeWorkAbort {
            target: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
        }),
    )
    .expect("a runtime work-abort row");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");
    let program = guest(body);
    let mut lent = Lent::default();
    let refusal = InterpretBackend::default()
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect_err("an interpreter has no runtime work-abort contract");

    assert_eq!(
        *refusal.kind(),
        ::wasm_direct_core::error::ErrorKind::Unsupported,
        "a runtime work abort was not refused as an unsupported role: \
         {refusal}",
    );
    assert!(
        lent.ordinals.is_empty(),
        "a runtime work abort borrowed the numeric host-call path",
    );
}

/// A runtime work wake is not recast as a numeric host call by this backend.
#[test]
fn a_runtime_work_wake_is_refused_without_a_work_wake_contract() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::RuntimeWorkWake(operands::RuntimeWorkWake {
            target: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
        }),
    )
    .expect("a runtime work-wake row");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");
    let program = guest(body);
    let mut lent = Lent::default();
    let refusal = InterpretBackend::default()
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect_err("an interpreter has no runtime work-wake contract");

    assert_eq!(
        *refusal.kind(),
        ::wasm_direct_core::error::ErrorKind::Unsupported,
        "a runtime work wake was not refused as an unsupported role: \
         {refusal}",
    );
    assert!(
        lent.ordinals.is_empty(),
        "a runtime work wake borrowed the numeric host-call path",
    );
}

/// A current-work wake is not recast as a numeric host call by this backend.
#[test]
fn a_current_work_wake_is_refused_without_a_current_work_contract() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::RuntimeWorkWakeCurrent(operands::RuntimeWorkWakeCurrent {}),
    )
    .expect("a current-work wake row");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");
    let program = guest(body);
    let mut lent = Lent::default();
    let refusal = InterpretBackend::default()
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect_err("an interpreter has no current-work wake contract");

    assert_eq!(
        *refusal.kind(),
        ::wasm_direct_core::error::ErrorKind::Unsupported,
        "a current-work wake was not refused as an unsupported role: \
         {refusal}",
    );
    assert!(
        lent.ordinals.is_empty(),
        "a current-work wake borrowed the numeric host-call path",
    );
}

/// Every branch is spelled in a schema that carries the operands it compares.
///
/// The reading that says the second operand of a comparing branch is never
/// absent. [`::polyasm_format::transfer::branches_by_schema`] names the four
/// schemas a branch takes, and only one of them carries a single register;
/// the two opcodes written in it compare against nothing. So the walk's
/// refusal for a comparing branch whose schema names no second operand stands
/// for a body no decoder produces, and this is what says so rather than a
/// fixture pretending to build one.
#[test]
fn no_branch_compares_an_operand_its_schema_leaves_out() {
    let comparing = [
        ::polyasm_format::executable::Opcode::BrIfXeq32,
        ::polyasm_format::executable::Opcode::BrIfXult64,
        ::polyasm_format::executable::Opcode::BrIfXeq32I8,
        ::polyasm_format::executable::Opcode::BrIfXeq64I32,
    ];
    for opcode in comparing {
        assert!(
            ::polyasm_format::transfer::branches(opcode),
            "{opcode:?} is not read as a branch",
        );
        assert!(
            !matches!(
                opcode.operand_layout(),
                ::polyasm_format::executable::OperandLayout::RegisterTarget
            ),
            "{opcode:?} compares against a schema that carries one register",
        );
    }
    let conditional = [
        ::polyasm_format::executable::Opcode::BrIf,
        ::polyasm_format::executable::Opcode::BrIfNot,
    ];
    for opcode in conditional {
        assert!(
            matches!(
                opcode.operand_layout(),
                ::polyasm_format::executable::OperandLayout::RegisterTarget
            ),
            "{opcode:?} is not the schema that carries one register",
        );
    }
}

/// A frame opens, is read, and closes, without leaving the stack moved.
#[test]
fn a_frame_leaves_the_stack_where_it_found_it() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(&mut body, &OpCode::PushFrame(operands::PushFrame {}))
        .expect("a frame opening");
    Emitter::emit(
        &mut body,
        &OpCode::StackAlloc32(operands::StackAlloc32 { word: 64 }),
    )
    .expect("a stack reservation");
    Emitter::emit(
        &mut body,
        &OpCode::XmovFp(operands::XmovFp {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
        }),
    )
    .expect("a frame-pointer read");
    Emitter::emit(
        &mut body,
        &OpCode::StackFree32(operands::StackFree32 { word: 64 }),
    )
    .expect("a stack release");
    Emitter::emit(&mut body, &OpCode::PopFrame(operands::PopFrame {}))
        .expect("a frame closing");
    Emitter::emit(
        &mut body,
        &OpCode::XmovFp(operands::XmovFp {
            into: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
        }),
    )
    .expect("a frame-pointer read");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");
    let program = guest(body);
    let mut lent = Lent::default();
    let backend = InterpretBackend::default();
    backend
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect("a run that will not fail");
    assert_eq!(lent.registers[2], STACK_BASE + STACK_BYTES);
    assert!(lent.registers[1] < lent.registers[2]);
}

/// Which slot of the integer file the guest stack pointer is.
const POINTER: Register = ::polyasm_format::executable::STACK_POINTER;

/// Answers that slot as the operand byte a step names it with.
fn pointer() -> Register {
    POINTER
}

/// The pointer a reservation moves is the register the contract names.
///
/// A run that kept the stack pointer beside the file instead of in it would
/// pass every fixture that reads the frame through `XmovFp` and fail nothing,
/// because `XmovFp` would be reading the same private word the reservation
/// moved. What separates the two readings is naming the slot directly, which
/// is what a lowering that addresses a local does, so that is what is asked
/// here.
#[test]
fn the_stack_pointer_a_reservation_moves_is_the_slot_the_contract_names() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(&mut body, &OpCode::PushFrame(operands::PushFrame {}))
        .expect("a frame opening");
    Emitter::emit(
        &mut body,
        &OpCode::StackAlloc32(operands::StackAlloc32 { word: 64 }),
    )
    .expect("a stack reservation");
    Emitter::emit(
        &mut body,
        &OpCode::XmovFp(operands::XmovFp {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
        }),
    )
    .expect("a frame-pointer read");
    Emitter::emit(
        &mut body,
        &OpCode::Xmov(operands::Xmov {
            into: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            from: Banked {
                register: pointer(),
                file: IntegerFile,
            },
        }),
    )
    .expect("a stack-pointer read");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");
    let program = guest(body);
    let mut lent = Lent::default();
    let backend = InterpretBackend::default();
    backend
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect("a run that will not fail");
    let reserved = STACK_BASE + STACK_BYTES - 64;
    assert_eq!(lent.registers[usize::from(POINTER.number())], reserved);
    assert_eq!(lent.registers[1], reserved);
    assert_eq!(lent.registers[2], reserved);
}

/// Every register a frame save promises comes back holding what it held.
///
/// The one thing a callee-saved bank is for, asked of the whole bank at once.
/// Which registers the bank holds is [`::polyasm_format::saved::named`]'s
/// answer and where each of them is written is
/// [`::polyasm_format::saved::slot`]'s, and neither is restated here: the
/// body writes a marker into every register the format names, promises them
/// all, writes a different value over each, and the restore has to put the
/// markers back.
///
/// A reading that named one register too few loses the last marker; one that
/// named a register the bank does not hold puts a marker into a register the
/// body never promised; one whose slots ran the other way hands each register
/// its neighbour's marker. All three are the same failure here.
#[test]
fn every_register_a_frame_save_promises_comes_back_holding_what_it_held() {
    let bank: Vec<Register> = (0..u32::BITS)
        .filter(|bit| ::polyasm_format::saved::every() & (1 << bit) != 0)
        .filter_map(::polyasm_format::saved::named)
        .collect();
    assert!(!bank.is_empty(), "the bank a frame save promises is empty");

    let marker =
        |register: Register| -> i64 { i64::from(register.number()) + 0x100 };
    let mut body = Body::new(OPERAND_OFFSET);
    for register in &bank {
        Emitter::emit(
            &mut body,
            &OpCode::Xconst64(operands::Xconst64 {
                into: Banked {
                    register: *register,
                    file: IntegerFile,
                },
                immediate: marker(*register),
            }),
        )
        .expect("a saved-register marker");
    }
    Emitter::emit(
        &mut body,
        &OpCode::PushFrameSave(operands::PushFrameSave {
            extent: ::core::num::NonZeroU32::new(128),
            preserved: ::polyasm_format::saved::every(),
        }),
    )
    .expect("a frame the format packs");
    for register in &bank {
        Emitter::emit(
            &mut body,
            &OpCode::Xconst64(operands::Xconst64 {
                into: Banked {
                    register: *register,
                    file: IntegerFile,
                },
                immediate: 0,
            }),
        )
        .expect("a saved-register overwrite");
    }
    Emitter::emit(
        &mut body,
        &OpCode::PopFrameRestore(operands::PopFrameRestore {
            extent: ::core::num::NonZeroU32::new(128),
            preserved: ::polyasm_format::saved::every(),
        }),
    )
    .expect("a frame the format packs");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");

    let program = guest(body);
    let mut lent = Lent::default();
    let backend = InterpretBackend::default();
    backend
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect("a run that will not fail");

    for register in &bank {
        assert_eq!(
            lent.registers.get(usize::from(register.number())).copied(),
            u64::try_from(marker(*register)).ok(),
            "register {register:?} did not come back holding what it held",
        );
    }
    assert_eq!(
        lent.registers[usize::from(POINTER.number())],
        STACK_BASE + STACK_BYTES,
        "a frame that saved and restored a bank left the stack moved",
    );
}

/// A frame promising a register no body may keep a value in is refused.
///
/// The bank has one hole in it, the stack pointer, because a body that
/// preserved it would restore the frame's own base out from under the release
/// that follows. A run that walked that bit would save the pointer and hand it
/// back, and every local the caller addressed off it would then be addressed
/// off this body's frame instead. So the word is refused and the run answers
/// an error rather than a wrong address.
#[test]
fn a_frame_promising_the_stack_pointer_is_refused() {
    let hole = (0..u32::BITS)
        .find(|bit| {
            ::polyasm_format::saved::named(*bit).is_none()
                && (bit + 1..u32::BITS).any(|above| {
                    ::polyasm_format::saved::named(above).is_some()
                })
        })
        .expect("the bank's one hole");
    assert_eq!(
        ::polyasm_format::saved::named(hole.wrapping_add(1)),
        POINTER.number().checked_add(1).and_then(Register::named),
        "the hole in the bank does not fall on the stack pointer",
    );

    let mut body = Body::new(OPERAND_OFFSET);
    let answer = Emitter::emit(
        &mut body,
        &OpCode::PushFrameSave(operands::PushFrameSave {
            extent: ::core::num::NonZeroU32::new(128),
            preserved: 1 << hole,
        }),
    );
    assert!(
        answer.is_err(),
        "a frame promising the stack pointer was emitted rather than refused",
    );
}

/// A local addressed off the stack pointer lands in the frame reserved for it.
///
/// This is how a body takes the address of one of its own locals: the
/// selection adds the slot's offset to the register the contract fixes the
/// stack in, and stores through the sum. A run holding the pointer anywhere
/// but that slot reads whatever the slot happens to carry, which is zero in a
/// file nothing wrote, and the store then lands at the bottom of linear memory
/// with nothing refusing it and the run still answering success.
#[test]
fn a_local_addressed_off_the_stack_pointer_lands_in_the_frame() {
    let written = 0x5a5a_5a5a_i64;
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(&mut body, &OpCode::PushFrame(operands::PushFrame {}))
        .expect("a frame opening");
    Emitter::emit(
        &mut body,
        &OpCode::StackAlloc32(operands::StackAlloc32 { word: 64 }),
    )
    .expect("a stack reservation");
    Emitter::emit(
        &mut body,
        &OpCode::Xadd64U32(operands::Xadd64U32 {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            from: Banked {
                register: pointer(),
                file: IntegerFile,
            },
            immediate: 8,
        }),
    )
    .expect("a local address");
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            immediate: written,
        }),
    )
    .expect("a local value");
    Emitter::emit(
        &mut body,
        &OpCode::XStore64LeO32(operands::XStore64LeO32 {
            value: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            base: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            displacement: 0,
        }),
    )
    .expect("a local store");
    Emitter::emit(
        &mut body,
        &OpCode::StackFree32(operands::StackFree32 { word: 64 }),
    )
    .expect("a stack release");
    Emitter::emit(&mut body, &OpCode::PopFrame(operands::PopFrame {}))
        .expect("a frame closing");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");
    let program = guest(body);
    let mut lent = Lent::default();
    let backend = InterpretBackend::default();
    backend
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect("a run that will not fail");
    let reached = STACK_BASE + STACK_BYTES - 64 + 8;
    assert_eq!(lent.registers[1], reached);
    let at = usize::try_from(reached).expect("an address inside the memory");
    let word = u64::try_from(written).expect("a word the guest wrote");
    assert_eq!(
        lent.linear.get(at..at + 8),
        Some(word.to_le_bytes().as_slice()),
        "the local is written where the frame reserved it",
    );
    assert_eq!(
        lent.linear.get(8..16),
        Some([0_u8; 8].as_slice()),
        "and nothing is written at the bottom of linear memory, which is \
         where a stack pointer read out of an unwritten slot would put it",
    );
}

/// Answers whether one body runs to its end under one policy.
///
/// Every refusal below asks this twice, once of a body that must run and once
/// of the body it is about, and asserts on both answers. Asserting only that
/// the second is refused is an assertion any refusal at all satisfies: a body
/// this backend could not have run for some reason of its own would answer
/// the same `Err`, and the fixture would be green while measuring nothing.
fn ran(
    body: Body,
    options: ::polytime_backend_interpret::InterpretOptions,
) -> bool {
    let program = guest(body);
    let mut lent = Lent::default();
    InterpretBackend::new(options)
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .is_ok()
}

/// Answers a body that reaches its own end and asks nothing of the run.
fn returns() -> Body {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");
    body
}

/// A refusal the guest placed is a refusal the run answers.
#[test]
fn a_refusal_the_guest_placed_stops_the_run() {
    let policy = ::polytime_backend_interpret::InterpretOptions::default();
    assert!(
        ran(returns(), policy.clone()),
        "a body that only returns is refused, so what follows holds over \
         nothing",
    );
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(&mut body, &OpCode::Trap(operands::Trap { site: 0 }))
        .expect("a trap");
    assert!(
        !ran(body, policy),
        "a refusal the guest placed is stepped past",
    );
}

/// Where every atomic fixture below puts the cell it folds.
///
/// Sixty-four, which is inside the linear window and naturally aligned for
/// every width the family spells, so no fixture here is asserting anything
/// about an access the alignment rule would have refused.
const CELL: usize = 64;

/// How far the cell is reached through the displacement rather than the base.
///
/// Half of it, so the base register carries the other half and a walk that
/// dropped either one reaches a cell nothing was put in. An atomic forms its
/// address one way only, and this is that one way exercised.
const REACH: i32 = 32;

/// The register every atomic fixture puts the base of its address in.
const BASE: Register = Register::R1;

/// The register every atomic fixture is answered its observed value in.
const OBSERVED: Register = Register::R2;

/// The register every atomic fixture puts the value it folds in.
const SOURCE: Register = Register::R3;

/// A value carrying something above the four bytes an `I32` access names.
///
/// Its low four bytes are seven, which is small, and the whole of it is not,
/// so an operation asked to order it against a hundred answers one way at the
/// access's width and the other at the register's, and one asked to compare
/// it against seven answers equal at the first width and unequal at the
/// second. A register holding rubbish in the half a narrow step does not read
/// is what `polyasm_format::width::Width::narrowed` exists for, so it is a
/// state a guest reaches and not one invented here.
const ABOVE: i64 = 0x0001_0000_0007;

/// Steps one body against the state it is handed, answering whether it ran.
///
/// Apart from [`ran`] because these fixtures assert on the memory and the
/// registers a run leaves and not on whether it finished, so the state has to
/// be theirs to seed and theirs to read afterwards.
fn walked(body: Body, lent: &mut Lent) -> bool {
    let program = guest(body);
    InterpretBackend::default()
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            lent,
        )
        .is_ok()
}

/// Answers what one run refused with, or nothing where it ran.
///
/// Apart from [`walked`], which answers whether a run finished and drops the
/// reason it did not. A refusal that is *correct* and a refusal that is
/// correct *for the wrong reason* are the same `false` to that helper, and
/// this crate has already shipped one of the second kind: `XJump` was refused
/// by the arithmetic path, which blamed the register-file count for a row
/// whose trouble is that it transfers to a counter the guest computed.
fn refusal(body: Body) -> Option<::wasm_direct_core::error::Error> {
    let program = guest(body);
    let mut lent = Lent::default();
    InterpretBackend::default()
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .err()
}

/// Reading the link register is refused, and refused for what it is.
///
/// The sibling of `XmovFp`, which this lane performs, and the one row of the
/// registry that no judge in this crate reached: it is named nowhere here,
/// declares no memory access, and is not among the floating rows
/// `tests/precision.rs` counts or the vector rows `tests/vector.rs` lists as
/// unwalked. A run reaching it therefore answered whatever the arithmetic
/// path answered last.
///
/// **The refusal is structural and not an omission.** A machine keeps the
/// return address where its own convention puts it; this lane keeps it in a
/// stack of frames of its own, which holds the record and the step to come
/// back to and never a counter a guest register could carry. There is no
/// number to hand over, so the row is refused by name and this says so.
///
/// **This holds the kind and not the reason, and that is a limit of the error
/// type and not a choice.** `wasm_direct_core::error::Error` renders only its
/// kind through `Display` and exposes no accessor for the sentence a refusal
/// carries, so the refusal this row met before it was named — the arithmetic
/// path answering that this backend holds one register file where PolyASM
/// names two — is `Unsupported` exactly as this one is. No fixture in this
/// crate can tell the two apart. What holds the reason is the arm itself,
/// which the compiler keeps.
#[test]
fn reading_the_link_register_is_refused_for_what_it_is() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::XmovLr(operands::XmovLr {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
        }),
    )
    .expect("a link-register read");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");

    let Some(refused) = refusal(body) else {
        assert!(false, "reading the link register is refused by this lane");
        return;
    };

    assert_eq!(
        *refused.kind(),
        ::wasm_direct_core::error::ErrorKind::Unsupported,
        "a row this lane cannot spell is refused as one it does not support, \
         and not as a malformed program or a permission the environment \
         withheld: {refused}",
    );
}

/// Answers the four bytes standing at [`CELL`], read little end first.
fn cell_word(lent: &Lent) -> u32 {
    let mut bytes = [0_u8; 4];
    bytes.copy_from_slice(&lent.linear[CELL..CELL + 4]);
    u32::from_le_bytes(bytes)
}

/// Seeds the base register and returns the body that reaches [`CELL`].
fn addressed() -> Body {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: BASE,
                file: IntegerFile,
            },
            immediate: i64::from(REACH),
        }),
    )
    .expect("an atomic base");
    body
}

/// A read-modify-write answers what it observed and leaves what it folded.
///
/// This is the row `regex-stage-2` was stopped on, and it was stopped for a
/// reason worth writing down: the shape pass this backend asked answers
/// nothing for an atomic on purpose, because a pass that forwards values
/// between accesses must not fold one another thread may be racing. Reading
/// that as "no access" sent every atomic down the arithmetic path, where the
/// refusal at the end names a two-file register set the step never asked
/// about.
///
/// Both halves are asserted because either alone passes a walk that got the
/// other wrong: a walk answering the sum rather than the value it observed,
/// and a walk storing the value it observed rather than the sum, each leave
/// one of these two right.
#[test]
fn an_atomic_add_answers_what_it_observed_and_leaves_the_sum() {
    let mut body = addressed();
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: SOURCE,
                file: IntegerFile,
            },
            immediate: 5,
        }),
    )
    .expect("an atomic operand");
    Emitter::emit(
        &mut body,
        &OpCode::AtomicAddI32Little(operands::AtomicAddI32Little {
            into: Banked {
                register: OBSERVED,
                file: IntegerFile,
            },
            base: Banked {
                register: BASE,
                file: IntegerFile,
            },
            displacement: REACH,
            operand: Banked {
                register: SOURCE,
                file: IntegerFile,
            },
        }),
    )
    .expect("an atomic add");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");

    let mut lent = Lent::default();
    lent.linear[CELL..CELL + 4].copy_from_slice(&100_u32.to_le_bytes());
    assert!(
        walked(body, &mut lent),
        "an atomic add is a step this performs"
    );
    assert_eq!(lent.registers[usize::from(OBSERVED.number())], 100);
    assert_eq!(cell_word(&lent), 105);
}

/// A fold reads the bytes its width names out of the register, and no more.
///
/// A register is sixty-four bits and an `I32` access is four bytes, so a
/// guest holding anything in the high half is holding something this
/// operation must not see. An ordering is where that shows: the maximum of a
/// hundred and five is a hundred, and the maximum of a hundred and
/// [`ABOVE`] is `ABOVE`, whose low four bytes are five. So a walk that
/// ordered the whole register leaves five in the cell, and the write that
/// truncates it to the access width hides nothing.
///
/// This is the one narrowing that cannot be spelled by the write instead:
/// which operand wins is decided before a byte is stored.
#[test]
fn an_atomic_folds_the_bytes_its_width_names() {
    let mut body = addressed();
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: SOURCE,
                file: IntegerFile,
            },
            immediate: ABOVE,
        }),
    )
    .expect("an atomic operand");
    Emitter::emit(
        &mut body,
        &OpCode::AtomicUnsignedMaxI32Little(
            operands::AtomicUnsignedMaxI32Little {
                into: Banked {
                    register: OBSERVED,
                    file: IntegerFile,
                },
                base: Banked {
                    register: BASE,
                    file: IntegerFile,
                },
                displacement: REACH,
                operand: Banked {
                    register: SOURCE,
                    file: IntegerFile,
                },
            },
        ),
    )
    .expect("an atomic unsigned maximum");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");

    let mut lent = Lent::default();
    lent.linear[CELL..CELL + 4].copy_from_slice(&100_u32.to_le_bytes());
    assert!(
        walked(body, &mut lent),
        "an ordering is a step this performs"
    );
    assert_eq!(lent.registers[usize::from(OBSERVED.number())], 100);
    assert_eq!(cell_word(&lent), 100, "the high half is not ordered");
}

/// A fold writes the bytes its width names, and leaves the byte beside them.
///
/// The neighbour is seeded with a value nothing in the fixture computes, so
/// an access a byte wider than its opcode names is read off the cell beside
/// the one the guest addressed rather than off the answer, which the
/// truncation the write already performs would otherwise hide.
#[test]
fn an_atomic_writes_the_bytes_its_width_names() {
    let mut body = addressed();
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: SOURCE,
                file: IntegerFile,
            },
            immediate: 0x20,
        }),
    )
    .expect("an atomic operand");
    Emitter::emit(
        &mut body,
        &OpCode::AtomicAddI8(operands::AtomicAddI8 {
            into: Banked {
                register: OBSERVED,
                file: IntegerFile,
            },
            base: Banked {
                register: BASE,
                file: IntegerFile,
            },
            displacement: REACH,
            operand: Banked {
                register: SOURCE,
                file: IntegerFile,
            },
        }),
    )
    .expect("an atomic byte add");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");

    let mut lent = Lent::default();
    lent.linear[CELL] = 0xf0;
    lent.linear[CELL + 1] = 0x5a;
    assert!(
        walked(body, &mut lent),
        "a byte-wide add is a step this performs"
    );
    assert_eq!(lent.registers[usize::from(OBSERVED.number())], 0xf0);
    assert_eq!(lent.linear[CELL], 0x10, "the carry is past the width");
    assert_eq!(lent.linear[CELL + 1], 0x5a, "the neighbour is not written");
}

/// A compare-and-swap exchanges only where it observed what it expected.
///
/// The expected value rides in the destination register and the observed one
/// is answered into that same register, which is the only meaning three
/// register slots leave for an operation naming four things and is what
/// `polytime-machine-host` spells with `cmpxchg`. So both runs answer the
/// value that stood in memory, and only the memory tells the two apart.
///
/// The taking run expects [`ABOVE`] and not seven, so the comparison is held
/// to the four bytes the opcode names as well: a walk comparing the whole
/// register finds them unequal and takes nothing.
#[test]
fn a_compare_and_swap_takes_only_what_it_expected() {
    let taken = |expected: i64| {
        let mut body = addressed();
        Emitter::emit(
            &mut body,
            &OpCode::Xconst64(operands::Xconst64 {
                into: Banked {
                    register: OBSERVED,
                    file: IntegerFile,
                },
                immediate: expected,
            }),
        )
        .expect("an expected value");
        Emitter::emit(
            &mut body,
            &OpCode::Xconst64(operands::Xconst64 {
                into: Banked {
                    register: SOURCE,
                    file: IntegerFile,
                },
                immediate: 9,
            }),
        )
        .expect("a replacement value");
        Emitter::emit(
            &mut body,
            &OpCode::AtomicCompareAndSwapI32Little(
                operands::AtomicCompareAndSwapI32Little {
                    into: Banked {
                        register: OBSERVED,
                        file: IntegerFile,
                    },
                    base: Banked {
                        register: BASE,
                        file: IntegerFile,
                    },
                    displacement: REACH,
                    operand: Banked {
                        register: SOURCE,
                        file: IntegerFile,
                    },
                },
            ),
        )
        .expect("a compare-and-swap");
        Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");
        let mut lent = Lent::default();
        lent.linear[CELL..CELL + 4].copy_from_slice(&7_u32.to_le_bytes());
        assert!(walked(body, &mut lent), "a compare-and-swap is performed");
        (
            lent.registers[usize::from(OBSERVED.number())],
            cell_word(&lent),
        )
    };

    assert_eq!(
        taken(ABOVE),
        (7, 9),
        "what it expected stood there at the width it names, so it took",
    );
    assert_eq!(taken(8), (7, 7), "what it expected did not, so it did not");
}

/// A big-endian atomic reads the bytes the order its opcode names.
///
/// The two spellings are the same width, the same family and the same
/// direction, and the byte order is the whole of the difference. A walk that
/// answered the little-endian value for both would answer this fixture
/// `0x2a00_0000`, which is a number nothing at run time tells from the one
/// the guest meant.
#[test]
fn a_big_endian_atomic_reads_the_order_its_opcode_names() {
    let mut body = addressed();
    Emitter::emit(
        &mut body,
        &OpCode::AtomicLoadI32Big(operands::AtomicLoadI32Big {
            into: Banked {
                register: OBSERVED,
                file: IntegerFile,
            },
            base: Banked {
                register: BASE,
                file: IntegerFile,
            },
            displacement: REACH,
        }),
    )
    .expect("a big-endian atomic load");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");

    let mut lent = Lent::default();
    lent.linear[CELL..CELL + 4].copy_from_slice(&42_u32.to_be_bytes());
    assert!(walked(body, &mut lent), "a big-endian load is performed");
    assert_eq!(lent.registers[usize::from(OBSERVED.number())], 42);
}

/// An atomic store names no destination and is still a step this performs.
///
/// Its first slot is the one hole the registry leaves in any row, and a walk
/// reading the value out of slot zero the way every plain store does would
/// store whatever register the decoder never filled. The source is seeded
/// with a value the untouched register cannot be holding, so the memory says
/// which slot was read.
#[test]
fn an_atomic_store_reads_the_slot_its_operation_names() {
    let mut body = addressed();
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: SOURCE,
                file: IntegerFile,
            },
            immediate: 0x1234,
        }),
    )
    .expect("an atomic store operand");
    Emitter::emit(
        &mut body,
        &OpCode::AtomicStoreI32Little(operands::AtomicStoreI32Little {
            base: Banked {
                register: BASE,
                file: IntegerFile,
            },
            displacement: REACH,
            operand: Banked {
                register: SOURCE,
                file: IntegerFile,
            },
        }),
    )
    .expect("an atomic store");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");

    let mut lent = Lent::default();
    assert!(walked(body, &mut lent), "an atomic store is performed");
    assert_eq!(cell_word(&lent), 0x1234);
}

/// A fence carries no address and is stepped past.
///
/// It is the one row of the family that performs no access, which is why
/// `polyasm_format::access::access` answers nothing for it and why a walk
/// keyed on that answer alone would refuse it. What it orders, one stepping
/// thread already has: no step of this run falls between the two it stands
/// between.
#[test]
fn a_fence_orders_what_the_run_already_ordered() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: BASE,
                file: IntegerFile,
            },
            immediate: 3,
        }),
    )
    .expect("a base constant");
    Emitter::emit(&mut body, &OpCode::AtomicFence(operands::AtomicFence {}))
        .expect("an atomic fence");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");

    let mut lent = Lent::default();
    assert!(walked(body, &mut lent), "a fence is a step this performs");
    assert_eq!(lent.registers[usize::from(BASE.number())], 3);
}

/// Where the counted-run fixtures below put the run they read.
///
/// Well inside the linear window and far enough above the run they write for
/// the two to be told apart, so a copy that walked the wrong way or read the
/// wrong operand lands somewhere this file can see.
const RUN_READ_AT: usize = 256;

/// Where the counted-run fixtures below put the run they write.
const RUN_WRITE_AT: usize = 320;

/// How many bytes every counted-run fixture below moves.
///
/// Longer than any word this machine loads, so a walk that moved one word and
/// called the run done is not the same answer as one that moved the run.
const RUN_BYTES: usize = 24;

/// The register a counted-run fixture forms the run it writes in.
const RUN_DESTINATION: Register = Register::R1;

/// The register a counted-run fixture forms the run it reads in.
const RUN_SOURCE: Register = Register::R2;

/// The register a counted-run fixture counts its run in.
const RUN_COUNT: Register = Register::R3;

/// The register a comparison answers into.
const RUN_ANSWER: Register = Register::R4;

/// The byte a fill fixture writes throughout its run.
///
/// Not zero, because the window this runs in starts zeroed and a fill of zero
/// would answer the same as a fill that never happened.
const FILLED: i64 = 0xa5;

/// Seeds one distinct byte per position of the run this reads.
///
/// Every byte differs from the one before it, so a run that landed short,
/// reversed or shifted answers differently from one that landed whole.
fn seeded(lent: &mut Lent, at: usize) {
    for offset in 0..RUN_BYTES {
        let Some(cell) = lent.linear.get_mut(at.saturating_add(offset)) else {
            continue;
        };
        *cell = u8::try_from(offset.saturating_add(1)).unwrap_or_default();
    }
}

/// Answers the run standing at one address.
fn run_at(lent: &Lent, at: usize) -> &[u8] {
    lent.linear
        .get(at..at.saturating_add(RUN_BYTES))
        .expect("a window wider than one run")
}

/// Seeds the three registers every counted-run row reads and answers the body.
fn counted_run() -> Body {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: RUN_DESTINATION,
                file: IntegerFile,
            },
            immediate: i64::try_from(RUN_WRITE_AT).unwrap_or_default(),
        }),
    )
    .expect("a destination address");
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: RUN_SOURCE,
                file: IntegerFile,
            },
            immediate: i64::try_from(RUN_READ_AT).unwrap_or_default(),
        }),
    )
    .expect("a source address");
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: RUN_COUNT,
                file: IntegerFile,
            },
            immediate: i64::try_from(RUN_BYTES).unwrap_or_default(),
        }),
    )
    .expect("a run extent");
    body
}

#[test]
fn memory_copy8_moves_exactly_eight_disjoint_bytes() {
    const SOURCE_AT: usize = 256;
    const DESTINATION_AT: usize = 512;
    const COPIED_BYTES: usize = 8;

    let mut lent = Lent::default();
    for offset in 0..COPIED_BYTES {
        lent.linear[SOURCE_AT + offset] =
            u8::try_from(offset + 1).expect("an eight-byte pattern");
    }
    lent.linear[DESTINATION_AT - 1] = 0xa5;
    lent.linear[DESTINATION_AT + COPIED_BYTES] = 0x5a;
    lent.registers[usize::from(RUN_DESTINATION.number())] =
        u64::try_from(DESTINATION_AT).expect("a destination address");
    lent.registers[usize::from(RUN_SOURCE.number())] =
        u64::try_from(SOURCE_AT).expect("a source address");

    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::MemoryCopy8(operands::MemoryCopy8 {
            destination: Banked {
                register: RUN_DESTINATION,
                file: IntegerFile,
            },
            source: Banked {
                register: RUN_SOURCE,
                file: IntegerFile,
            },
        }),
    )
    .expect("an eight-byte copy");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");

    assert!(walked(body, &mut lent), "an eight-byte copy is performed");
    assert_eq!(
        &lent.linear[DESTINATION_AT..DESTINATION_AT + COPIED_BYTES],
        &lent.linear[SOURCE_AT..SOURCE_AT + COPIED_BYTES],
    );
    assert_eq!(lent.linear[DESTINATION_AT - 1], 0xa5);
    assert_eq!(lent.linear[DESTINATION_AT + COPIED_BYTES], 0x5a);
}

#[test]
fn memory_copy64_moves_exactly_sixty_four_disjoint_bytes() {
    const SOURCE_AT: usize = 256;
    const DESTINATION_AT: usize = 512;
    const COPIED_BYTES: usize = 64;

    let mut lent = Lent::default();
    for offset in 0..COPIED_BYTES {
        lent.linear[SOURCE_AT + offset] =
            u8::try_from(offset + 1).expect("a sixty-four-byte pattern");
    }
    lent.linear[DESTINATION_AT - 1] = 0xa5;
    lent.linear[DESTINATION_AT + COPIED_BYTES] = 0x5a;
    lent.registers[usize::from(RUN_DESTINATION.number())] =
        u64::try_from(DESTINATION_AT).expect("a destination address");
    lent.registers[usize::from(RUN_SOURCE.number())] =
        u64::try_from(SOURCE_AT).expect("a source address");

    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::MemoryCopy64(operands::MemoryCopy64 {
            destination: Banked {
                register: RUN_DESTINATION,
                file: IntegerFile,
            },
            source: Banked {
                register: RUN_SOURCE,
                file: IntegerFile,
            },
        }),
    )
    .expect("a sixty-four-byte copy");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");

    assert!(
        walked(body, &mut lent),
        "a sixty-four-byte copy is performed"
    );
    assert_eq!(
        &lent.linear[DESTINATION_AT..DESTINATION_AT + COPIED_BYTES],
        &lent.linear[SOURCE_AT..SOURCE_AT + COPIED_BYTES],
    );
    assert_eq!(lent.linear[DESTINATION_AT - 1], 0xa5);
    assert_eq!(lent.linear[DESTINATION_AT + COPIED_BYTES], 0x5a);
}

#[test]
fn memory_copy8_refuses_a_source_past_linear_memory() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: RUN_DESTINATION,
                file: IntegerFile,
            },
            immediate: i64::try_from(RUN_WRITE_AT)
                .expect("a destination address"),
        }),
    )
    .expect("a destination address");
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: RUN_SOURCE,
                file: IntegerFile,
            },
            immediate: i64::try_from(LINEAR - 7).expect("a source address"),
        }),
    )
    .expect("a source address");
    Emitter::emit(
        &mut body,
        &OpCode::MemoryCopy8(operands::MemoryCopy8 {
            destination: Banked {
                register: RUN_DESTINATION,
                file: IntegerFile,
            },
            source: Banked {
                register: RUN_SOURCE,
                file: IntegerFile,
            },
        }),
    )
    .expect("an eight-byte copy");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");

    let refused = refusal(body).expect("an out-of-bounds source is refused");
    assert_eq!(
        *refused.kind(),
        ::wasm_direct_core::error::ErrorKind::InvalidInput,
    );
}

#[test]
fn memory_copy64_refuses_a_destination_past_linear_memory() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: RUN_DESTINATION,
                file: IntegerFile,
            },
            immediate: i64::try_from(LINEAR - 63)
                .expect("a destination address"),
        }),
    )
    .expect("a destination address");
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: RUN_SOURCE,
                file: IntegerFile,
            },
            immediate: i64::try_from(RUN_READ_AT).expect("a source address"),
        }),
    )
    .expect("a source address");
    Emitter::emit(
        &mut body,
        &OpCode::MemoryCopy64(operands::MemoryCopy64 {
            destination: Banked {
                register: RUN_DESTINATION,
                file: IntegerFile,
            },
            source: Banked {
                register: RUN_SOURCE,
                file: IntegerFile,
            },
        }),
    )
    .expect("a sixty-four-byte copy");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");

    let refused =
        refusal(body).expect("an out-of-bounds destination is refused");
    assert_eq!(
        *refused.kind(),
        ::wasm_direct_core::error::ErrorKind::InvalidInput,
    );
}

/// A copy moves the whole run it counts, and moves no byte beside it.
///
/// The row and not a helper. Nothing in this fixture names a slot number: the
/// registers are handed over in the order the row's own operand schema names
/// them, and what makes the second of them a source rather than a byte to
/// fill with is the row saying so. That is why the lane walking it has four
/// functions and not one — `MemorySet` reads the same slot as a byte, and no
/// table beside the schema can tell the two apart.
#[test]
fn a_counted_copy_moves_the_run_it_counts() {
    let mut lent = Lent::default();
    seeded(&mut lent, RUN_READ_AT);
    let mut body = counted_run();
    Emitter::emit(
        &mut body,
        &OpCode::MemoryCopy(operands::MemoryCopy {
            destination: Banked {
                register: RUN_DESTINATION,
                file: IntegerFile,
            },
            source: Banked {
                register: RUN_SOURCE,
                file: IntegerFile,
            },
            count: Banked {
                register: RUN_COUNT,
                file: IntegerFile,
            },
        }),
    )
    .expect("a counted copy");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");

    assert!(walked(body, &mut lent), "a counted copy is performed");

    assert_eq!(run_at(&lent, RUN_WRITE_AT), run_at(&lent, RUN_READ_AT));
    assert_eq!(
        lent.linear.get(RUN_WRITE_AT.saturating_add(RUN_BYTES)),
        Some(&0),
        "a copy wrote one byte past the run it counted",
    );
}

/// A move whose destination is above its source keeps every byte it overwrote.
///
/// The one row whose answer depends on the direction it walks, and the reason
/// two rows spell the same operands. The runs are placed to overlap and the
/// destination above the source, which is the half a forward walk gets wrong:
/// it would read bytes it had already written and leave the run repeating its
/// own head.
#[test]
fn a_counted_move_of_overlapping_runs_keeps_what_it_overwrote() {
    /// How far the destination stands above the source it overlaps.
    const APART: usize = 8;

    let mut lent = Lent::default();
    seeded(&mut lent, RUN_READ_AT);
    let before: Vec<u8> = run_at(&lent, RUN_READ_AT).to_vec();
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: RUN_DESTINATION,
                file: IntegerFile,
            },
            immediate: i64::try_from(RUN_READ_AT.saturating_add(APART))
                .unwrap_or_default(),
        }),
    )
    .expect("an overlapping destination");
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: RUN_SOURCE,
                file: IntegerFile,
            },
            immediate: i64::try_from(RUN_READ_AT).unwrap_or_default(),
        }),
    )
    .expect("an overlapping source");
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: RUN_COUNT,
                file: IntegerFile,
            },
            immediate: i64::try_from(RUN_BYTES).unwrap_or_default(),
        }),
    )
    .expect("an overlapping extent");
    Emitter::emit(
        &mut body,
        &OpCode::MemoryMove(operands::MemoryMove {
            destination: Banked {
                register: RUN_DESTINATION,
                file: IntegerFile,
            },
            source: Banked {
                register: RUN_SOURCE,
                file: IntegerFile,
            },
            count: Banked {
                register: RUN_COUNT,
                file: IntegerFile,
            },
        }),
    )
    .expect("a counted move");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");

    assert!(walked(body, &mut lent), "a counted move is performed");

    assert_eq!(run_at(&lent, RUN_READ_AT.saturating_add(APART)), before);
}

/// A fill writes its byte throughout the run it counts.
#[test]
fn a_counted_fill_writes_its_byte_throughout() {
    let mut lent = Lent::default();
    let mut body = counted_run();
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: RUN_SOURCE,
                file: IntegerFile,
            },
            immediate: FILLED,
        }),
    )
    .expect("a fill byte");
    Emitter::emit(
        &mut body,
        &OpCode::MemorySet(operands::MemorySet {
            destination: Banked {
                register: RUN_DESTINATION,
                file: IntegerFile,
            },
            fill: Banked {
                register: RUN_SOURCE,
                file: IntegerFile,
            },
            count: Banked {
                register: RUN_COUNT,
                file: IntegerFile,
            },
        }),
    )
    .expect("a counted fill");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");

    assert!(walked(body, &mut lent), "a counted fill is performed");

    let filled = u8::try_from(FILLED).unwrap_or_default();
    assert_eq!(run_at(&lent, RUN_WRITE_AT), [filled; RUN_BYTES]);
    assert_eq!(
        lent.linear.get(RUN_WRITE_AT.saturating_add(RUN_BYTES)),
        Some(&0),
        "a fill wrote one byte past the run it counted",
    );
}

/// A comparison answers the sign and answers it into the register its row
/// names.
///
/// Three runs and three answers off one body shape, because a comparison that
/// answered the same sign for every pair would pass a fixture that only ever
/// compared equal runs. The register the answer lands in is the row's first
/// operand and no other, which is what separates this row from the three
/// beside it.
#[test]
fn a_counted_comparison_answers_the_sign_of_the_first_run() {
    for (raised, expected) in [
        (None, 0_i64),
        (Some(RUN_READ_AT), -1),
        (Some(RUN_WRITE_AT), 1),
    ] {
        let mut lent = Lent::default();
        seeded(&mut lent, RUN_READ_AT);
        seeded(&mut lent, RUN_WRITE_AT);
        if let Some(at) = raised {
            let last = at.saturating_add(RUN_BYTES).saturating_sub(1);
            if let Some(cell) = lent.linear.get_mut(last) {
                *cell = u8::MAX;
            }
        }
        let mut body = counted_run();
        Emitter::emit(
            &mut body,
            &OpCode::MemoryCompare(operands::MemoryCompare {
                answer: Banked {
                    register: RUN_ANSWER,
                    file: IntegerFile,
                },
                lhs: Banked {
                    register: RUN_DESTINATION,
                    file: IntegerFile,
                },
                rhs: Banked {
                    register: RUN_SOURCE,
                    file: IntegerFile,
                },
                count: Banked {
                    register: RUN_COUNT,
                    file: IntegerFile,
                },
            }),
        )
        .expect("a counted comparison");
        Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");

        assert!(walked(body, &mut lent), "a comparison is performed");

        assert_eq!(
            lent.registers[usize::from(RUN_ANSWER.number())].cast_signed(),
            expected,
            "a comparison of runs differing at {raised:?} answered wrong",
        );
    }
}

/// This backend asks a machine for nothing at all.
///
/// The extent is what a caller sizes an arena by, and this one answers zero
/// records and zero directives for a program that has both. That is the
/// asymmetry stated as a number the test reads.
#[test]
fn this_backend_asks_a_machine_for_nothing() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            immediate: 100,
        }),
    )
    .expect("an integer constant");
    Emitter::emit(
        &mut body,
        &OpCode::Xadd64U32(operands::Xadd64U32 {
            into: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            from: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            immediate: 5,
        }),
    )
    .expect("an immediate add");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");
    let program = guest(body);
    let backend = InterpretBackend::default();
    let capabilities = Capabilities::default();
    let extent = Reacher::extent(
        &backend,
        Extending {
            program: &program,
            reach: Reach::Loaded,
            plugin: &(),
            capabilities: &capabilities,
        },
    )
    .expect("an extent that will not fail");
    assert_eq!(extent.records, 0);
    assert_eq!(extent.directives, 0);
    assert_eq!(extent.widest, 0);
}
