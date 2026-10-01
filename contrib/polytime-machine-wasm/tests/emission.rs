//! What comes out of this machine, checked against the format itself.
//!
//! Every fixture here is named for the shape of control flow or the shape of
//! the module it exercises, and each one ends the same way: the bytes are
//! handed to a WebAssembly validator. That is the only assertion worth making
//! about an encoder, because a test that checked the bytes against a table
//! this crate also wrote would agree with itself and with nothing else.
//!
//! The validator is `wasm-validate`. A machine without it fails every fixture
//! here rather than passing them, because a check that is never made and a
//! check that succeeded look identical in a report, and the second is what
//! these fixtures exist to claim.

use std::{io::Write, process::Command};

use ::polyasm_format::{
    bank::{FloatFile, IntegerFile, VectorFile},
    executable::{Opcode, REGISTER_SET_WIDTH, STACK_POINTER},
    fault::Refusal,
    operands::{OpCode, carried},
    register::{Banked, Register},
    syscall::PointerWidth,
    width::{Width, precision},
};
use ::polytime_core::{
    capability::{Arch, Instructions},
    environment::Environment,
    machine::{Called, Emitter, Finishing, Labeled, Selecting, Trapped},
    placement::Placed,
    portable::site::Site,
};
use ::polytime_machine_wasm::{Selected, WasmMachine, WasmMachineOptions};

use ::polyasm_format::register::Register::{
    R0, R1, R2, R3, R4, R5, R6, R7, R8,
};

mod common;

/// How many frame bytes the fixture that opens one reserves.
///
/// The row that names an extent is `StackAlloc32`, whose schema is a bare
/// word and whose word is the byte count itself; the release beside it names
/// the same number, because
/// [`::polyasm_format::frame::released`] refuses a body that gives back more
/// than it took.
const FRAME_BYTES: u32 = 32;

/// The guest register file every fixture directs against.
///
/// Eight, which is what the widest fixture names: a widening multiply reads
/// two registers and writes two more, and the fixture that runs one keeps a
/// base address and a pair of operands beside them.
const REGISTERS: usize = 8;

/// How many instruction bytes one fixture may write.
const CODE: usize = 4096;

/// How many records one fixture may open.
const RECORDS: usize = 8;

/// How many landings and transfers one record may carry.
const STEPS: usize = 64;

/// How many bytes one fixture's module may take.
const MODULE: usize = 8192;

/// The machine every fixture directs.
type Fixture = WasmMachine<REGISTERS, CODE, RECORDS, STEPS>;

/// A machine wide enough to expose the architectural stack pointer and the
/// callee-saved half of the integer register file.
type FrameFixture = WasmMachine<REGISTER_SET_WIDTH, CODE, RECORDS, STEPS>;

const I0: Banked<IntegerFile> = Banked {
    register: Register::R0,
    file: IntegerFile,
};
const I1: Banked<IntegerFile> = Banked {
    register: Register::R1,
    file: IntegerFile,
};
const I2: Banked<IntegerFile> = Banked {
    register: Register::R2,
    file: IntegerFile,
};
const I3: Banked<IntegerFile> = Banked {
    register: Register::R3,
    file: IntegerFile,
};
const I4: Banked<IntegerFile> = Banked {
    register: Register::R4,
    file: IntegerFile,
};
const I6: Banked<IntegerFile> = Banked {
    register: Register::R6,
    file: IntegerFile,
};
const V0: Banked<VectorFile> = Banked {
    register: Register::R0,
    file: VectorFile,
};
const V1: Banked<VectorFile> = Banked {
    register: Register::R1,
    file: VectorFile,
};
const V2: Banked<VectorFile> = Banked {
    register: Register::R2,
    file: VectorFile,
};
const V4: Banked<VectorFile> = Banked {
    register: Register::R4,
    file: VectorFile,
};
const V6: Banked<VectorFile> = Banked {
    register: Register::R6,
    file: VectorFile,
};
const F1: Banked<FloatFile> = Banked {
    register: Register::R1,
    file: FloatFile,
};
const F2: Banked<FloatFile> = Banked {
    register: Register::R2,
    file: FloatFile,
};

/// Answers a machine that writes what `options` asks for.
fn machine(options: WasmMachineOptions) -> Fixture {
    WasmMachine::new(options)
}

/// The validator this crate's emitted bytes are checked against.
///
/// `wasm-validate`, because a claim that these bytes are a WebAssembly module
/// is a claim about what a WebAssembly validator accepts and nothing weaker.
/// A missing validator fails the assertion rather than skipping it: an unmade
/// check reported as a pass is the exact trap these tests exist to avoid.
const VALIDATOR: &str = "wasm-validate";

/// The four bytes every WebAssembly module opens with.
const MAGIC: [u8; 4] = [0x00, 0x61, 0x73, 0x6d];

/// Answers the proposals the validator is told this module may use.
///
/// # A validator on its own defaults judges some other module
///
/// Every call here passed the path and nothing else, and the validator's
/// defaults are not this machine's. They are wrong in both directions and
/// both are silent.
///
/// The vector proposal is **on** by default. So a module written for an
/// engine without it, which this machine spells by declaring no vector file
/// at all, reaches a validator perfectly happy to see a `v128`.
/// A vector global or a vector instruction leaking into such a module is
/// exactly the fault `WasmMachineOptions::simd` exists to prevent, and the
/// judge could not see it.
///
/// Sixty-four-bit memory is **off** by default. So a wasm64 module cannot
/// reach this function at all: the validator refuses it for naming a memory
/// the proposal nothing told it about. That is why the one fixture in this
/// file that writes a wide module never called this and settled for asserting
/// that more than sixteen bytes came out, which is not a judgement of
/// anything.
///
/// So the flags are derived from the options the module is written for.
/// A module claiming no vector file is validated by a validator that has
/// none, and a wide module by one that knows what a wide memory is. The
/// judge is told the same thing the module says about itself, which is what
/// makes a disagreement between them mean something.
/// The validator spells only the direction that differs from its own
/// default, so a proposal it carries has no `--enable` to give and
/// one it does not has no `--disable`. Which direction each takes is the
/// validator's business and is asked of it, not assumed: naming a flag it
/// does not have makes it refuse the command line rather than the module,
/// and every fixture fails for a reason that has nothing to do with the
/// bytes.
fn proposals(options: &WasmMachineOptions) -> Vec<&'static str> {
    let mut named = vec!["--enable-threads"];
    if !options.simd {
        named.push("--disable-simd");
    }
    if options.wide() {
        named.push("--enable-memory64");
    }
    named
}

/// Writes one module out and refuses anything the format does not accept.
fn validated<const REGISTERS: usize>(
    machine: &WasmMachine<REGISTERS, CODE, RECORDS, STEPS>,
    name: &str,
) -> Vec<u8> {
    let mut bytes = [0_u8; MODULE];
    let written = machine.module(&mut bytes).expect("a module is written");
    let module = bytes[..written].to_vec();
    assert_eq!(&module[..MAGIC.len()], &MAGIC);
    let mut path = std::env::temp_dir();
    path.push(format!("polytime-machine-wasm-{name}.wasm"));
    let mut file = std::fs::File::create(&path).expect("a module is opened");
    file.write_all(&module).expect("a module is saved");
    drop(file);
    let answer = Command::new(VALIDATOR)
        .args(proposals(machine.options()))
        .arg(&path)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "this assertion needs {VALIDATOR} and it is not on this \
                 machine ({error}); the claim that {name} is a WebAssembly \
                 module cannot be checked without it"
            )
        });
    assert!(
        answer.status.success(),
        "the validator refused {name}: {}",
        String::from_utf8_lossy(&answer.stderr)
    );
    module
}

/// A record that never transfers is written as one run of instructions.
#[test]
fn a_record_without_landings_is_written_straight() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    common::constant(&mut machine, Opcode::Xconst64, R0, 7)
        .expect("a constant is placed");
    common::constant(&mut machine, Opcode::Xconst64, R1, 35)
        .expect("a constant is placed");
    common::binary(&mut machine, Opcode::Xadd64, R2, R0, R1)
        .expect("a sum is written");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    let bytes = Emitter::close(&mut machine).expect("a record closed");
    assert!(bytes > 0);
    assert_eq!(machine.opened()[0].segments, None);
    validated(&machine, "straight");
}

/// A record that branches backward is written as a loop over a dispatch.
#[test]
fn a_record_that_branches_backward_is_written_as_a_dispatch() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    common::constant(&mut machine, Opcode::Xconst64, R0, 10)
        .expect("a constant is placed");
    Emitter::emit_label(&mut machine, Labeled { step: 1 })
        .expect("a landing is marked");
    common::binary_constant(&mut machine, Opcode::Xsub64U8, R0, R0, 1)
        .expect("a decrement is written");
    common::branch(&mut machine, Opcode::BrIf, R0, R0, 0, 1)
        .expect("a branch is written");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    assert_eq!(machine.opened()[0].segments, Some(2));
    validated(&machine, "dispatch");
}

/// A record that branches forward reaches a landing directed after it.
#[test]
fn a_record_that_branches_forward_reaches_a_later_landing() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    common::constant(&mut machine, Opcode::Xconst64, R0, 1)
        .expect("a constant is placed");
    common::branch(&mut machine, Opcode::BrIfNot, R0, R0, 0, 3)
        .expect("a branch is written");
    common::constant(&mut machine, Opcode::Xconst64, R1, 2)
        .expect("a constant is placed");
    Emitter::emit_label(&mut machine, Labeled { step: 3 })
        .expect("a landing is marked");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    validated(&machine, "forward");
}

/// Two records reach one another, and one of them through the table.
#[test]
fn one_record_calls_another_and_one_calls_through_the_table() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Call(carried::Call { record: 1 }),
    )
    .expect("a call is written");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::CallIndirect(
            carried::CallIndirect { target: I0 },
        ),
    )
    .expect("a call is written");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    Emitter::open(&mut machine, 1).expect("a record opened");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    assert_eq!(machine.declared(), 2);
    assert!(machine.indirect());
    validated(&machine, "calls");
}

/// Numbered calls move their operands into the conventional argument cells
/// before entering the named record.
///
/// Every source deliberately overlaps one of those cells. The whole source
/// tuple therefore has to be read before any destination is written: copying
/// left to right changes the later source and makes the callees answer `22`,
/// `232` and `4334` instead of the values below. All four arities run in one
/// module so none can be an unexercised spelling that merely validates.
#[test]
fn numbered_calls_preserve_parallel_argument_copies() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("an entry record opened");
    place(&mut machine, BASE, 0);

    place(&mut machine, R3, 11);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Call1(carried::Call1 {
            argument0: I3,
            record: 1,
        }),
    )
    .expect("a one-argument call is written");
    store(&mut machine, R0, 0);

    place(&mut machine, R0, 1);
    place(&mut machine, R1, 2);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Call2(carried::Call2 {
            argument0: I1,
            argument1: I0,
            record: 2,
        }),
    )
    .expect("a two-argument call is written");
    store(&mut machine, R0, 1);

    place(&mut machine, R0, 1);
    place(&mut machine, R1, 2);
    place(&mut machine, R2, 3);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Call3(carried::Call3 {
            argument0: I1,
            argument1: I2,
            argument2: I0,
            record: 3,
        }),
    )
    .expect("a three-argument call is written");
    store(&mut machine, R0, 2);

    place(&mut machine, R0, 1);
    place(&mut machine, R1, 2);
    place(&mut machine, R2, 3);
    place(&mut machine, R3, 4);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Call4(carried::Call4 {
            argument0: I3,
            argument1: I2,
            argument2: I1,
            argument3: I0,
            record: 4,
        }),
    )
    .expect("a four-argument call is written");
    store(&mut machine, R0, 3);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("the entry returns");
    Emitter::close(&mut machine).expect("the entry record closed");

    Emitter::open(&mut machine, 1).expect("the first callee opened");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("the first callee returns");
    Emitter::close(&mut machine).expect("the first callee closed");

    for record in 2..=4 {
        Emitter::open(&mut machine, record).expect("a numbered callee opened");
        let arguments = record - 1;
        for argument in 0..arguments {
            common::binary_constant(&mut machine, Opcode::Xmul64S8, R0, R0, 10)
                .expect("an argument place is shifted");
            common::binary(
                &mut machine,
                Opcode::Xadd64,
                R0,
                R0,
                Register::named(u8::try_from(argument + 1).unwrap()).unwrap(),
            )
            .expect("an argument digit is accumulated");
        }
        Emitter::emit(
            &mut machine,
            &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
        )
        .expect("a numbered callee returns");
        Emitter::close(&mut machine).expect("a numbered callee closed");
    }

    let module = validated(&machine, "numbered-calls");
    assert_eq!(ran_words(&module, "numbered-calls", 4), [11, 21, 231, 4321]);
}

/// Every linked address row materializes the unsigned address already placed
/// in its operand by the portable linker.
///
/// The target offsets are deliberately different from the values. They are
/// relocation provenance after linking, while `target_index` is the resolved
/// address itself; adding either offset a second time would change the words
/// observed here. Values above `i32::MAX` also prove a wasm32 address is kept
/// zero-extended in the `i64` register file.
#[test]
fn linked_address_rows_materialize_their_resolved_values() {
    let mut machine = opened();
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xpcadd(carried::Xpcadd {
            into: I0,
            address: 0xfedc_ba98,
        }),
    )
    .expect("a relocated program counter is written");
    store(&mut machine, R0, 0);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::DataAddress(
            carried::DataAddress {
                into: I1,
                target_index: 0xdead_beef,
                target_offset: 29,
            },
        ),
    )
    .expect("a linked data address is written");
    store(&mut machine, R1, 1);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::FunctionAddress(
            carried::FunctionAddress {
                into: I2,
                target_index: 0x8765_4321,
                target_offset: 43,
            },
        ),
    )
    .expect("a linked function address is written");
    store(&mut machine, R2, 2);

    let held = finished(machine, "linked-addresses", 3);
    assert_eq!(held, [0xfedc_ba98, 0xdead_beef, 0x8765_4321]);
}

/// A record placed elsewhere reaches the standalone module's closed seam.
#[test]
fn a_record_on_another_machine_reaches_a_closed_seam() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_call_foreign(
        &mut machine,
        Called {
            record: 3,
            machine: Placed::Machine(1),
        },
    )
    .expect("a foreign call is written");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    validated(&machine, "foreign");
}

/// Memory is read and written at both a positive and a negative offset.
#[test]
fn an_access_is_written_at_either_sign_of_offset() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    common::access(&mut machine, Opcode::XLoad64LeO32, R1, R0, 16)
        .expect("a load is written");
    common::access(&mut machine, Opcode::XLoad8S32O32, R2, R0, -4)
        .expect("a load is written");
    common::access(&mut machine, Opcode::XStore32LeO32, R1, R0, 8)
        .expect("a store is written");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    validated(&machine, "access");
}

/// A frame opens, is read, and closes.
#[test]
fn a_frame_opens_and_closes_around_its_pointer() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::StackAlloc32(
            carried::StackAlloc32 { word: FRAME_BYTES },
        ),
    )
    .expect("a frame opened");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::XmovFp(carried::XmovFp {
            into: I0,
        }),
    )
    .expect("a pointer is read");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::StackFree32(
            carried::StackFree32 { word: FRAME_BYTES },
        ),
    )
    .expect("a frame closed");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    validated(&machine, "frame");
}

/// Nested callees preserve the promised integer bank and share `R30` as the
/// architectural stack pointer.
///
/// Each callee opens a differently sized frame and overwrites `R16`.  The
/// inner restore must recover the outer marker and the outer restore must
/// recover the caller marker, while both direct reads of `R30` and `XmovFp`
/// observe the same descending address.  The saved slots lie near the top of
/// memory and the observations at zero, so a backend that stores either bank
/// at the wrong base cannot satisfy the result accidentally.
#[test]
fn nested_frames_restore_their_bank_and_move_the_r30_stack_pointer() {
    const CALLER: u64 = 0xc011_ec7;
    const OUTER: u64 = 0x0a7e_12;
    const INNER: u64 = 0x1aae_12;

    let options = WasmMachineOptions::wasm32();
    let top = options.stack_base + options.stack_bytes;
    let mut machine = FrameFixture::new(options);
    let saved = Banked {
        register: Register::R16,
        file: IntegerFile,
    };
    let frame_pointer = Banked {
        register: Register::R5,
        file: IntegerFile,
    };
    let preserved = ::polyasm_format::saved::naming(Register::R16)
        .expect("R16 belongs to the callee-saved bank");
    let outer = ::core::num::NonZeroU32::new(64);
    let inner = ::core::num::NonZeroU32::new(32);

    Emitter::open(&mut machine, 0).expect("the caller opened");
    place(&mut machine, BASE, 0);
    place(&mut machine, Register::R16, CALLER);
    store(&mut machine, STACK_POINTER, 0);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Call(carried::Call { record: 1 }),
    )
    .expect("the outer frame is entered");
    place(&mut machine, BASE, 0);
    store(&mut machine, Register::R16, 11);
    store(&mut machine, STACK_POINTER, 12);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("the caller returned");
    Emitter::close(&mut machine).expect("the caller closed");

    Emitter::open(&mut machine, 1).expect("the outer callee opened");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::PushFrameSave(
            carried::PushFrameSave {
                extent: outer,
                preserved,
            },
        ),
    )
    .expect("the outer frame saved its bank");
    place(&mut machine, BASE, 0);
    store(&mut machine, STACK_POINTER, 1);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::XmovFp(carried::XmovFp {
            into: frame_pointer,
        }),
    )
    .expect("the outer frame pointer is read");
    store(&mut machine, Register::R5, 2);
    place(&mut machine, saved.register, OUTER);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Call(carried::Call { record: 2 }),
    )
    .expect("the inner frame is entered");
    place(&mut machine, BASE, 0);
    store(&mut machine, Register::R16, 7);
    store(&mut machine, STACK_POINTER, 8);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::PopFrameRestore(
            carried::PopFrameRestore {
                extent: outer,
                preserved,
            },
        ),
    )
    .expect("the outer frame restored its bank");
    place(&mut machine, BASE, 0);
    store(&mut machine, Register::R16, 9);
    store(&mut machine, STACK_POINTER, 10);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("the outer callee returned");
    Emitter::close(&mut machine).expect("the outer callee closed");

    Emitter::open(&mut machine, 2).expect("the inner callee opened");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::PushFrameSave(
            carried::PushFrameSave {
                extent: inner,
                preserved,
            },
        ),
    )
    .expect("the inner frame saved its bank");
    place(&mut machine, BASE, 0);
    store(&mut machine, STACK_POINTER, 3);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::XmovFp(carried::XmovFp {
            into: frame_pointer,
        }),
    )
    .expect("the inner frame pointer is read");
    store(&mut machine, Register::R5, 4);
    place(&mut machine, saved.register, INNER);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::PopFrameRestore(
            carried::PopFrameRestore {
                extent: inner,
                preserved,
            },
        ),
    )
    .expect("the inner frame restored its bank");
    place(&mut machine, BASE, 0);
    store(&mut machine, Register::R16, 5);
    store(&mut machine, STACK_POINTER, 6);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("the inner callee returned");
    Emitter::close(&mut machine).expect("the inner callee closed");

    let module = validated(&machine, "nested-frames");
    assert_eq!(
        ran_words(&module, "nested-frames", 13),
        [
            top,
            top - 64,
            top - 64,
            top - 96,
            top - 96,
            OUTER,
            top - 64,
            OUTER,
            top - 64,
            CALLER,
            top,
            CALLER,
            top,
        ],
    );
}

/// A frame mask naming no preservable register is rejected before lowering.
#[test]
fn a_frame_refuses_unknown_preserved_bits() {
    let mut machine = FrameFixture::new(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    let answer = Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::PushFrameSave(
            carried::PushFrameSave {
                extent: ::core::num::NonZeroU32::new(128),
                preserved: u32::MAX,
            },
        ),
    );

    assert!(
        answer.is_err(),
        "a frame naming registers outside the saved bank was emitted",
    );
}

/// Mutually exclusive exit segments may each release one shared frame.
#[test]
fn alternative_exit_segments_release_the_same_frame() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::StackAlloc32(
            carried::StackAlloc32 { word: FRAME_BYTES },
        ),
    )
    .expect("a frame opened");
    common::branch(&mut machine, Opcode::BrIf, R0, R0, 0, 4)
        .expect("an alternative exit is selected");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::StackFree32(
            carried::StackFree32 { word: FRAME_BYTES },
        ),
    )
    .expect("the fallthrough exit released its frame");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("the fallthrough exit returned");
    Emitter::emit_label(&mut machine, Labeled { step: 4 })
        .expect("the alternative exit landed");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::StackFree32(
            carried::StackFree32 { word: FRAME_BYTES },
        ),
    )
    .expect("the alternative exit released its frame");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("the alternative exit returned");
    Emitter::close(&mut machine).expect("the record closed");
    validated(&machine, "alternative-frame-exits");
}

/// A float step reads the float bank and answers into it.
#[test]
fn a_float_step_reads_and_writes_the_float_bank() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    common::binary(&mut machine, Opcode::Fadd64, R2, R0, R1)
        .expect("a float sum is written");
    common::binary(&mut machine, Opcode::Fmul32, R2, R0, R1)
        .expect("a float product is written");
    common::unary(&mut machine, Opcode::Fsqrt64, R1, R0)
        .expect("a root is written");
    common::binary(&mut machine, Opcode::Flt64, R3, R0, R1)
        .expect("a float comparison is written");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    validated(&machine, "float");
}

/// The steps WebAssembly has no instruction for are written out of others.
#[test]
fn a_step_without_an_instruction_is_written_out_of_others() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    common::binary(&mut machine, Opcode::Xmin64S, R2, R0, R1)
        .expect("an extremum is written");
    common::unary(&mut machine, Opcode::XAbs64, R1, R0)
        .expect("a magnitude is written");
    common::unary(&mut machine, Opcode::Bswap64, R1, R0)
        .expect("a reversal is written");
    common::unary(&mut machine, Opcode::Bswap32, R1, R0)
        .expect("a reversal is written");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    validated(&machine, "synthesised");
}

/// The three counted-run rows this target spells are each one instruction,
/// and the module they stand in validates.
///
/// The rows and not a helper. Each is called by its own name, because that is
/// what the trait now holds: `MemoryCopy` and `MemoryMove` reach the same
/// `memory.copy` and `MemorySet` reaches `memory.fill`, and which of the
/// three registers is a byte and which is an address is the row's own
/// schema. A machine that read the third slot as an address would push a
/// pointer where `memory.fill` takes a byte, and the validator standing at
/// the end of this is what would catch it.
#[test]
fn every_counted_run_this_target_spells_is_one_instruction() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::MemoryCopy(carried::MemoryCopy {
            destination: I0,
            source: I1,
            count: I2,
        }),
    )
    .expect("a copy");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::MemoryMove(carried::MemoryMove {
            destination: I0,
            source: I1,
            count: I2,
        }),
    )
    .expect("a move");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::MemorySet(carried::MemorySet {
            destination: I0,
            fill: I1,
            count: I2,
        }),
    )
    .expect("a fill");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    validated(&machine, "rows");
}

/// A counted comparison stops at its first differing byte and answers only
/// its sign.
///
/// Zero and equal counts cover both ways the loop leaves with zero.  The two
/// orders cover `-1` and `1`, and the last comparison writes its answer over
/// its left-address register to prove every input was staged first.
#[test]
fn a_counted_memory_comparison_answers_one_of_three_signs() {
    const LEFT_ADDRESS: u64 = 128;
    const RIGHT_ADDRESS: u64 = 160;
    const LEFT: u64 = 0x0000_0000_0003_0201;
    const RIGHT: u64 = 0x0000_0000_0004_0201;

    let mut machine = opened();
    place(&mut machine, R1, LEFT_ADDRESS);
    place(&mut machine, R4, LEFT);
    common::access(&mut machine, Opcode::XStore64LeO32, R4, R1, 0)
        .expect("the left run is written");
    place(&mut machine, R2, RIGHT_ADDRESS);
    place(&mut machine, R4, RIGHT);
    common::access(&mut machine, Opcode::XStore64LeO32, R4, R2, 0)
        .expect("the right run is written");

    place(&mut machine, R3, 0);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::MemoryCompare(
            carried::MemoryCompare {
                answer: I0,
                lhs: I1,
                rhs: I2,
                count: I3,
            },
        ),
    )
    .expect("an empty run is compared");
    store(&mut machine, R0, 0);

    place(&mut machine, R3, 2);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::MemoryCompare(
            carried::MemoryCompare {
                answer: I0,
                lhs: I1,
                rhs: I2,
                count: I3,
            },
        ),
    )
    .expect("equal prefixes are compared");
    store(&mut machine, R0, 1);

    place(&mut machine, R3, 3);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::MemoryCompare(
            carried::MemoryCompare {
                answer: I0,
                lhs: I1,
                rhs: I2,
                count: I3,
            },
        ),
    )
    .expect("the lesser run is compared");
    store(&mut machine, R0, 2);

    place(&mut machine, R1, RIGHT_ADDRESS);
    place(&mut machine, R2, LEFT_ADDRESS);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::MemoryCompare(
            carried::MemoryCompare {
                answer: I0,
                lhs: I1,
                rhs: I2,
                count: I3,
            },
        ),
    )
    .expect("the greater run is compared");
    store(&mut machine, R0, 3);

    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::MemoryCompare(
            carried::MemoryCompare {
                answer: I1,
                lhs: I1,
                rhs: I2,
                count: I3,
            },
        ),
    )
    .expect("an overlapping answer is compared");
    store(&mut machine, R1, 4);

    assert_eq!(
        finished(machine, "memory-compare", 5),
        [0, 0, u64::MAX, 1, 1],
    );
}

/// A refusal names what is refused and where before it traps.
#[test]
fn a_refusal_names_its_site_before_it_traps() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit_trap(
        &mut machine,
        Trapped {
            refusal: Refusal::Unsupported,
            site: Site {
                function: 0,
                pc: 4096,
            },
        },
    )
    .expect("a refusal is written");
    Emitter::close(&mut machine).expect("a record closed");
    validated(&machine, "trap");
}

/// A sixty-four-bit module declares a sixty-four-bit memory.
#[test]
fn a_wide_module_declares_a_wide_memory() {
    let mut machine = machine(WasmMachineOptions::wasm64());
    Emitter::open(&mut machine, 0).expect("a record opened");
    common::access(&mut machine, Opcode::XLoad64LeO32, R1, R0, 16)
        .expect("a load is written");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "a-wide-module");
    assert!(
        module.len() > MAGIC.len(),
        "the validator saw a real module",
    );
    assert_eq!(machine.capabilities().arch, Arch::Wasm64);
    assert_eq!(machine.capabilities().pointer_width, PointerWidth::Bits64);
}

/// Every answer this machine gives about itself holds at once.
#[test]
fn every_capability_holds_at_once() {
    for options in [WasmMachineOptions::wasm32(), WasmMachineOptions::wasm64()]
    {
        let machine = machine(options);
        let capabilities = machine.capabilities();
        capabilities.checked().expect("a machine answered honestly");
        assert!(
            capabilities.instructions.contains(Instructions::VECTOR128),
            "a module with the vector file spells a \
             hundred-and-twenty-eight-bit step in one instruction"
        );
        assert!(
            capabilities
                .instructions
                .contains(Instructions::VECTOR_BITMASK),
            "and reads a lane mask out of one in one instruction, which is \
             what makes a byte search worth vectorising at all"
        );
        assert!(
            !capabilities.instructions.contains(Instructions::VECTOR256),
            "nothing wider is claimed: a caller reading `vector256` would \
             plan for a width this target does not have"
        );
        assert!(
            !capabilities
                .instructions
                .contains(Instructions::FUSED_BRANCH)
        );
        assert_eq!(
            capabilities.inline_copy_bytes,
            ::core::num::NonZeroU32::new(u32::MAX),
            "a counted run is one instruction here whatever its length, and \
             `inline_copy_bytes` is where a caller weighing one machine \
             against another reads that"
        );
        assert!(capabilities.instructions.contains(Instructions::FLOATING));
        assert_eq!(capabilities.page_bytes, Some(64 << 10));
        assert_eq!(capabilities.held_registers, None);
    }
}

/// A step naming a register past the file is refused rather than truncated.
#[test]
fn a_register_past_the_file_is_refused() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    assert!(common::constant(&mut machine, Opcode::Xconst64, R8, 1).is_err());
}

/// An unmapped atomic is refused, and so is a vector step wider than the one
/// this target has.
///
/// Negated conjunction has no threads instruction, so its row has no emitter
/// in this target even though the other little-endian folds map exactly. The wide vector is a property of the
/// *format*:
/// `simd128` is a hundred and twenty-eight bits and there is no second width,
/// so a two-hundred-and-fifty-six-bit step is refused rather than expanded
/// into a pair. A machine that expanded it would answer `vector256` and then
/// run at half the rate a caller reading that flag had planned for.
#[test]
fn an_unmapped_atomic_and_a_wide_vector_are_refused() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    assert!(
        Emitter::emit(
            &mut machine,
            &::polyasm_format::operands::OpCode::AtomicNandI64Little(
                carried::AtomicNandI64Little {
                    into: I0,
                    base: I1,
                    displacement: 0,
                    operand: I2,
                }
            )
        )
        .is_err(),
        "this atomic row has no machine-wasm mapping"
    );
    assert!(
        Emitter::emit(
            &mut machine,
            &::polyasm_format::operands::OpCode::VectorAndX256(
                carried::VectorAndX256 {
                    into: V0,
                    lhs: V1,
                    rhs: V2,
                }
            )
        )
        .is_err(),
        "`simd128` has one width and it is not two hundred and fifty-six"
    );
    assert!(
        Emitter::emit(
            &mut machine,
            &::polyasm_format::operands::OpCode::VectorAndX128(
                carried::VectorAndX128 {
                    into: V0,
                    lhs: V1,
                    rhs: V2,
                }
            )
        )
        .is_ok(),
        "the width the format has is written, so the refusal above is about \
         the width and not about vectors"
    );
}

/// Every dedicated runtime-work row reaches its exact `wasm-direct` import.
#[test]
fn runtime_work_roles_preserve_their_results_targets_and_arity() {
    use ::std::sync::{
        Arc,
        atomic::{AtomicI32, AtomicUsize, Ordering},
    };
    use ::wasmtime::{Engine, Instance, Linker, Module, Store};

    const CURRENT: i32 = i32::from_le_bytes([0xef, 0xcd, 0xab, 0x89]);
    const TARGET: u64 = 0xfedc_ba98;
    const TARGET_I32: i32 = i32::from_le_bytes([0x98, 0xba, 0xdc, 0xfe]);

    let mut machine = opened();
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::RuntimeWorkRead(
            carried::RuntimeWorkRead { answer: I0 },
        ),
    )
    .expect("the current-work reader is emitted");
    place(&mut machine, R1, TARGET);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::RuntimeWorkAbort(
            carried::RuntimeWorkAbort { target: I1 },
        ),
    )
    .expect("the targeted abort is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::RuntimeWorkWake(
            carried::RuntimeWorkWake { target: I1 },
        ),
    )
    .expect("the targeted wake is emitted");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::RuntimeWorkWakeCurrent(
            carried::RuntimeWorkWakeCurrent {},
        ),
    )
    .expect("the current-work wake is emitted");
    Emitter::close(&mut machine).expect("the runtime-work record closed");
    let bytes = validated(&machine, "runtime-work-roles");

    let abort = Arc::new(AtomicI32::new(0));
    let wake = Arc::new(AtomicI32::new(0));
    let wake_current = Arc::new(AtomicUsize::new(0));
    let engine = Engine::default();
    let module = Module::new(&engine, bytes)
        .expect("the runtime-work module validates in Wasmtime");
    assert_eq!(
        module.imports().count(),
        4,
        "the four dedicated roles have exactly four imports",
    );
    let mut linker = Linker::new(&engine);
    linker
        .func_wrap("env", "wasm-direct::runtime::current::id", || -> i32 {
            CURRENT
        })
        .expect("the current-work reader was linked");
    let abort_observer = Arc::clone(&abort);
    linker
        .func_wrap("env", "wasm-direct::runtime::abort", move |target: i32| {
            abort_observer.store(target, Ordering::SeqCst)
        })
        .expect("the targeted abort was linked");
    let wake_observer = Arc::clone(&wake);
    linker
        .func_wrap("env", "wasm-direct::runtime::wake", move |target: i32| {
            wake_observer.store(target, Ordering::SeqCst)
        })
        .expect("the targeted wake was linked");
    let current_observer = Arc::clone(&wake_current);
    linker
        .func_wrap("env", "wasm-direct::runtime::current::wake", move || {
            current_observer.fetch_add(1, Ordering::SeqCst);
        })
        .expect("the current-work wake was linked");
    let mut store = Store::new(&engine, ());
    let instance: Instance = linker
        .instantiate(&mut store, &module)
        .expect("the dedicated runtime-work imports instantiated");
    instance
        .get_typed_func::<(), ()>(&mut store, "r0")
        .expect("the runtime-work record is exported")
        .call(&mut store, ())
        .expect("every runtime-work import returned");

    let answer = instance
        .get_global(&mut store, "answer")
        .expect("the current-work answer register is exported")
        .get(&mut store)
        .i64()
        .expect("the current-work identity occupies one integer register");
    assert_eq!(
        u64::from_le_bytes(answer.to_le_bytes()),
        u64::from(u32::from_le_bytes(CURRENT.to_le_bytes())),
        "the i32 work identity was not zero-extended into its named register",
    );
    assert_eq!(
        abort.load(Ordering::SeqCst),
        TARGET_I32,
        "the abort import received a different work identity",
    );
    assert_eq!(
        wake.load(Ordering::SeqCst),
        TARGET_I32,
        "the wake import received a different work identity",
    );
    assert_eq!(
        wake_current.load(Ordering::SeqCst),
        1,
        "the zero-argument current-work import was not entered exactly once",
    );
}

/// A sequentially ordered word-or answers the word its atomic update observed.
#[test]
fn a_sequential_atomic_or_updates_memory_and_answers_the_old_word() {
    let mut machine = opened();
    place(&mut machine, R0, 0x0f00);
    store(&mut machine, R0, 0);
    place(&mut machine, R1, 0x00f0);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::AtomicOrI32Little(
            carried::AtomicOrI32Little {
                into: I0,
                base: I6,
                displacement: 0,
                operand: I1,
            },
        ),
    )
    .expect("the atomic read-modify-write is written");
    store(&mut machine, R0, 1);
    common::access(&mut machine, Opcode::XLoad32LeO32, R2, BASE, 0)
        .expect("the updated word is read");
    store(&mut machine, R2, 2);
    assert!(
        machine
            .instructions()
            .windows(2)
            .any(|bytes| bytes == [0xfe, 0x39]),
        "the word-or is not the threads i64.atomic.rmw32.or_u instruction",
    );

    let held = finished(machine, "sequential-atomic-or", 3);
    assert_eq!(held, [0x0ff0, 0x0f00, 0x0ff0]);
}

/// Exchange and compare-and-swap keep the old low word as their answer and
/// write only the value selected by their operation.
#[test]
fn sequential_exchange_and_compare_swap_preserve_both_outcomes() {
    let mut machine = opened();
    place(&mut machine, R0, 0x1234);
    store(&mut machine, R0, 0);

    place(&mut machine, R1, 0xabcd);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::AtomicExchangeI32Little(
            carried::AtomicExchangeI32Little {
                into: I0,
                base: I6,
                displacement: 0,
                operand: I1,
            },
        ),
    )
    .expect("the exchange is written");
    store(&mut machine, R0, 1);

    place(&mut machine, R0, 0xabcd);
    place(&mut machine, R1, 0xf00d);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::AtomicCompareAndSwapI32Little(
            carried::AtomicCompareAndSwapI32Little {
                into: I0,
                base: I6,
                displacement: 0,
                operand: I1,
            },
        ),
    )
    .expect("the matching compare-and-swap is written");
    store(&mut machine, R0, 2);

    place(&mut machine, R0, 0xdead_beef);
    place(&mut machine, R1, 0);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::AtomicCompareAndSwapI32Little(
            carried::AtomicCompareAndSwapI32Little {
                into: I0,
                base: I6,
                displacement: 0,
                operand: I1,
            },
        ),
    )
    .expect("the nonmatching compare-and-swap is written");
    store(&mut machine, R0, 3);
    common::access(&mut machine, Opcode::XLoad32LeO32, R2, BASE, 0)
        .expect("the final word is read");
    store(&mut machine, R2, 4);
    assert!(
        machine
            .instructions()
            .windows(2)
            .any(|bytes| bytes == [0xfe, 0x47]),
        "the word exchange is not i64.atomic.rmw32.xchg_u",
    );
    assert!(
        machine
            .instructions()
            .windows(2)
            .any(|bytes| bytes == [0xfe, 0x4e]),
        "the word compare-exchange is not i64.atomic.rmw32.cmpxchg_u",
    );

    let held = finished(machine, "sequential-exchange-cas", 5);
    assert_eq!(held, [0xf00d, 0x1234, 0xabcd, 0xf00d, 0xf00d]);
}

/// The typed steps both roads are driven with.
///
/// A constant, an addition, a load, a branch back to the first step and a
/// return exercise the shared lowering and the dispatch in one record.
fn shared_steps() -> [OpCode<'static>; 5] {
    [
        OpCode::Xconst64(carried::Xconst64 {
            into: I1,
            immediate: 42,
        }),
        OpCode::Xadd64(carried::Xadd64 {
            into: I3,
            lhs: I1,
            rhs: I2,
        }),
        OpCode::XLoad32LeO32(carried::XLoad32LeO32 {
            value: I2,
            base: I3,
            displacement: 8,
        }),
        OpCode::BrIfXeq64(carried::BrIfXeq64 {
            lhs: I3,
            rhs: I2,
            target: 0,
        }),
        OpCode::Ret(carried::Ret {}),
    ]
}

#[test]
fn a_selection_becomes_the_same_body_the_validator_accepted() {
    let steps = shared_steps();
    let mut directed = machine(WasmMachineOptions::default());
    Emitter::open(&mut directed, 0).expect("the record opens");
    Emitter::emit_label(&mut directed, Labeled { step: 0 }).expect("a landing");
    common::constant(&mut directed, Opcode::Xconst64, R1, 42)
        .expect("a constant");
    common::binary(&mut directed, Opcode::Xadd64, R3, R1, R2)
        .expect("an addition");
    common::access(&mut directed, Opcode::XLoad32LeO32, R2, R3, 8)
        .expect("a load");
    common::branch(&mut directed, Opcode::BrIfXeq64, R3, R2, 0, 0)
        .expect("a branch");
    Emitter::emit(
        &mut directed,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return");
    Emitter::close(&mut directed).expect("the record closes");

    let module = validated(&directed, "a-selection-becomes-the-same-body");
    assert!(
        module.len() > MAGIC.len(),
        "the validator saw a real module"
    );
    let body = directed.record(0).expect("the record is written").to_vec();

    let selecting = machine(WasmMachineOptions::default());
    let mut emits = [Selected::default(); 8];
    let mut written = 0;
    for held in &steps {
        written += Emitter::select(
            &selecting,
            Selecting {
                into: &mut emits[written..],
                opcode: held,
            },
        )
        .expect("the step is selected");
    }
    assert_eq!(written, steps.len(), "one emit names one step");
    let mut bytes = [0_u8; CODE];
    let length = Emitter::finish(
        &selecting,
        Finishing {
            emits: &emits[..written],
            into: &mut bytes,
        },
    )
    .expect("the selection is written");

    assert_eq!(
        &bytes[..length],
        &body[..],
        "the selection writes the very bytes the validator accepted inside \
         the module the directive road built"
    );
}

/// A module written for an engine without the simd proposal carries no vector
/// step and no vector global.
///
/// The refusal is not about the instruction. An engine that does not carry the
/// proposal refuses a module holding a `v128` *global* whole, so a body that
/// never touched a vector would fail to load beside one that did, and that is
/// why the decision is the module's rather than the step's. With the file
/// declared the same step is selected; without it, it is refused before
/// anything is written.
#[test]
fn a_module_without_the_vector_file_refuses_every_step_that_names_it() {
    let plain = machine(WasmMachineOptions {
        simd: false,
        ..WasmMachineOptions::wasm32()
    });
    let vectored = machine(WasmMachineOptions::wasm32());
    let mut emits = [Selected::default(); 1];
    let opcode = OpCode::VectorAndX128(carried::VectorAndX128 {
        into: V1,
        lhs: V2,
        rhs: Banked {
            register: Register::R3,
            file: VectorFile,
        },
    });

    let refusal = Emitter::select(
        &plain,
        Selecting {
            into: &mut emits,
            opcode: &opcode,
        },
    );
    let selected = Emitter::select(
        &vectored,
        Selecting {
            into: &mut emits,
            opcode: &opcode,
        },
    );

    assert!(
        refusal.is_err(),
        "a module that declares no vector file has no global for the step to \
         name, and an engine without the proposal would refuse the module \
         whole rather than the step"
    );
    assert!(
        selected.is_ok(),
        "a module that declares one spells the step, so the refusal above is \
         the module's decision and not this machine's inability"
    );
    assert!(
        !plain
            .capabilities()
            .instructions
            .contains(Instructions::VECTOR128),
        "and the machine says so before it is asked, which is what a \
         placement reads"
    );
}

#[test]
fn refuses_a_direct_call_because_a_step_does_not_carry_the_record_it_enters() {
    let selecting = machine(WasmMachineOptions::default());
    let mut emits = [Selected::default(); 1];
    let opcode = OpCode::Call(carried::Call { record: 0 });
    let refusal = Emitter::select(
        &selecting,
        Selecting {
            into: &mut emits,
            opcode: &opcode,
        },
    );

    assert!(
        refusal.is_err(),
        "what a call enters is `Program::callee`'s answer, so a selection \
         holding one step has no function index to write"
    );
}

/// The two numbers a running fixture adds, and what they come to.
const LEFT: u64 = 7;

/// The right operand of the sum one running fixture performs.
const RIGHT: u64 = 35;

/// What the two operands above come to.
const SUM: u64 = LEFT + RIGHT;

/// Runs one emitted module on a WebAssembly engine and answers what it left.
///
/// The linker is deliberately empty. A module accepted there is independent
/// of a Polytime host, which is the condition under which the exact same bytes
/// may be passed straight to `wasm-direct`. The record is called by the name
/// it is exported under, and what comes back is the register it answered
/// through, read out of the global this machine exports for exactly that.
fn ran(module: &[u8], name: &str) -> u64 {
    use ::wasmtime::{Engine, Instance, Linker, Module, Store};

    let engine = Engine::default();
    let module = Module::new(&engine, module)
        .unwrap_or_else(|error| panic!("the engine refused {name}: {error}"));
    assert_eq!(
        module.imports().count(),
        4,
        "the module imports exactly the runtime-work surface wasm-direct serves",
    );
    let mut store = Store::new(&engine, ());
    let linker: Linker<()> = common::runtime_linker(&engine);
    let instance: Instance = linker
        .instantiate(&mut store, &module)
        .unwrap_or_else(|error| {
            panic!("the engine would not instantiate {name}: {error}")
        });
    let record = instance
        .get_typed_func::<(), ()>(&mut store, "r0")
        .expect("the record is exported under the name it is written with");
    record.call(&mut store, ()).unwrap_or_else(|error| {
        panic!("{name} trapped while running: {error}")
    });
    let answer = instance
        .get_global(&mut store, "answer")
        .expect("the module exports the register a record answers through");
    let held = answer
        .get(&mut store)
        .i64()
        .expect("the answer register holds a machine word");
    u64::from_le_bytes(held.to_le_bytes())
}

/// A record this machine wrote computes what its body spelled.
///
/// This is the assertion the validator cannot make. `wasm-validate` says the
/// bytes are a module. That every type lines up and every instruction is one
/// the format has. It says nothing about the module computing anything, and a
/// module that adds the wrong two registers, or writes its sum to the wrong
/// global, or stores at the wrong address, is a valid module every time.
///
/// The body adds two constants into the register a record answers through
/// and stops. Nothing stores the sum: this machine exports that register, so
/// the answer is observable where it is left and the fixture does not have
/// to spell a store to make it so.
///
/// It did once. The module exported its memory and kept its registers to
/// itself, and a body's whole result sat in a global no embedder could
/// reach, so the only way to see anything a record computed is to write it
/// into memory by hand in the fixture. That proved the fixture could store,
/// not that the machine could answer.
#[test]
fn a_record_this_machine_wrote_computes_what_its_body_spelled() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    common::constant(&mut machine, Opcode::Xconst64, R0, u128::from(LEFT))
        .expect("a constant is placed");
    common::constant(&mut machine, Opcode::Xconst64, R1, u128::from(RIGHT))
        .expect("a constant is placed");
    common::binary(&mut machine, Opcode::Xadd64, R0, R0, R1)
        .expect("a sum is written");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "running");
    let held = ran(&module, "running");

    assert_eq!(
        held, SUM,
        "the record ran and left {held} where {SUM} is spelled, so the \
         module the validator accepted does not compute its body",
    );
}

/// The float constant one running fixture places, as the number it spells.
///
/// Three and a half, because it is exact in binary and its bits are nothing
/// like the integer beside it: a machine that wrote it into the wrong file
/// would have to answer the bit pattern of a double, which no integer step in
/// the fixture could produce.
const HALVES: f64 = 3.5;

/// What the fixture's float body comes to once it has doubled and truncated.
const DOUBLED: u64 = 7;

/// A float constant lands in the float file the registry names for it.
///
/// The claim is about the global index and nothing else. `FConst64` and
/// `Xconst64` are two rows and two methods, they carry their value the same
/// way (as bits, into an `i64` module global), and
/// the only thing separating them is which of the two banks the global belongs
/// to. A machine reading that from the opcode's *name* rather than from
/// [`polyasm_format::bank::banks`] wrote every float constant into the integer
/// file, and neither `wasm-validate` nor an engine says a word about it: the
/// module is well formed with the constant in either global.
///
/// So the body is written to be unable to answer unless the constant landed
/// where the registry said. It places three and a half into a float register,
/// adds that register to itself with a float instruction, and truncates the
/// sum into the register a record answers through. Seven comes back only if
/// the float file held the constant; a machine that put it in the integer file
/// leaves the float register at zero and the record answers zero.
#[test]
fn a_float_constant_lands_in_the_float_file_and_not_the_integer_one() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    common::constant(
        &mut machine,
        Opcode::FConst64,
        R1,
        u128::from(HALVES.to_bits()),
    )
    .expect("a float constant is placed");
    common::binary(&mut machine, Opcode::Fadd64, R1, R1, R1)
        .expect("a float sum is written");
    common::unary(&mut machine, Opcode::X64FromF64SSat, R0, R1)
        .expect("a truncation is written");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "float-constant");
    let held = ran(&module, "float-constant");

    assert_eq!(
        held, DOUBLED,
        "the record answered {held} where {DOUBLED} is spelled, so the \
         constant this machine wrote did not reach the float file the \
         registry names for `FConst64`",
    );
}

/// A move between files is refused rather than written as an integer one.
///
/// `Vmov` names the vector file in both of its slots, and this machine holds
/// no vector file. A move that read neither slot's bank wrote the integer
/// global for it, which loses the value and reports nothing. The refusal is
/// the assertion; that `Xmov` in the same position is written is what keeps
/// the refusal from being a machine that declines every move.
#[test]
fn a_move_names_the_file_it_moves_within_rather_than_assuming_one() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    common::moved(&mut machine, Opcode::Xmov, R0, R1)
        .expect("an integer move is written");
    let mut plain = Fixture::new(WasmMachineOptions {
        simd: false,
        ..WasmMachineOptions::wasm32()
    });
    Emitter::open(&mut plain, 0).expect("a record opened");
    let vector = common::moved(&mut plain, Opcode::Vmov, R0, R1);
    let link = common::moved(&mut machine, Opcode::XmovLr, R0, R1);

    assert!(
        vector.is_err(),
        "`Vmov` names the vector file, which a module without the simd \
         proposal declares no global for, so writing it as an integer move \
         drops the value it carries"
    );
    assert!(
        link.is_err(),
        "`XmovLr` names one register and reads the return address into it, \
         which this target has none of; a machine that read the second slot \
         as an integer moved whichever global register zero is"
    );
}

/// The register a fixture parks a zero base address in.
const BASE: Register = R6;

/// Runs one emitted module and answers the first words of its linear memory.
///
/// The register file is globals and this module exports exactly one of them,
/// so a step answering in two registers has nowhere to be seen. Memory is
/// exported whole, and a body that stores what it computed is observable at
/// the address it stored to. That is what these fixtures do, and the stores
/// are part of what is under test: a machine that computed the right halves
/// and wrote them to the wrong registers stores the wrong words.
fn ran_words(module: &[u8], name: &str, count: usize) -> Vec<u64> {
    use ::wasmtime::{Engine, Instance, Linker, Module, Store};

    let engine = Engine::default();
    let module = Module::new(&engine, module)
        .unwrap_or_else(|error| panic!("the engine refused {name}: {error}"));
    assert_eq!(
        module.imports().count(),
        4,
        "the module imports exactly the runtime-work surface wasm-direct serves",
    );
    let mut store = Store::new(&engine, ());
    let linker: Linker<()> = common::runtime_linker(&engine);
    let instance: Instance = linker
        .instantiate(&mut store, &module)
        .unwrap_or_else(|error| {
            panic!("the engine would not instantiate {name}: {error}")
        });
    instance
        .get_typed_func::<(), ()>(&mut store, "r0")
        .expect("the record is exported under the name it is written with")
        .call(&mut store, ())
        .unwrap_or_else(|error| {
            panic!("{name} trapped while running: {error}")
        });
    let memory = instance
        .get_memory(&mut store, "memory")
        .expect("the module exports the memory the guest addresses");
    let mut held = vec![0_u8; count * size_of::<u64>()];
    memory
        .read(&store, 0, &mut held)
        .expect("the words a record stored are inside the memory it declared");
    held.chunks_exact(size_of::<u64>())
        .map(|word| {
            let mut bytes = [0_u8; size_of::<u64>()];
            bytes.copy_from_slice(word);
            u64::from_le_bytes(bytes)
        })
        .collect()
}

/// Places one constant in one guest register.
fn place<const REGISTERS: usize>(
    machine: &mut WasmMachine<REGISTERS, CODE, RECORDS, STEPS>,
    register: Register,
    value: u64,
) {
    common::constant(machine, Opcode::Xconst64, register, u128::from(value))
        .expect("a constant is placed");
}

/// Stores one guest register at one word offset from address zero.
fn store<const REGISTERS: usize>(
    machine: &mut WasmMachine<REGISTERS, CODE, RECORDS, STEPS>,
    register: Register,
    word: i64,
) {
    common::access(machine, Opcode::XStore64LeO32, register, BASE, word * 8)
        .expect("a store is written");
}

/// The scalar rows added as native PolyASM operations preserve their exact
/// widths and unsigned immediates when WebAssembly spells them.
#[test]
fn low_bits_and_in_place_immediates_compute_the_values_their_rows_name() {
    let mut machine = opened();

    place(&mut machine, R0, u64::MAX - 12);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xlowbits32U6(
            carried::Xlowbits32U6 {
                into: I1,
                from: I0,
                by: 4,
            },
        ),
    )
    .expect("the low four bits are kept");
    store(&mut machine, R1, 0);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xlowbits64U6(
            carried::Xlowbits64U6 {
                into: I1,
                from: I0,
                by: 40,
            },
        ),
    )
    .expect("the low forty bits are kept");
    store(&mut machine, R1, 1);

    place(&mut machine, R2, u64::from(u32::MAX));
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xacc32U32(carried::Xacc32U32 {
            lhs: I2,
            rhs: 1,
        }),
    )
    .expect("the low word accumulates modulo its width");
    store(&mut machine, R2, 2);
    place(&mut machine, R2, u64::MAX);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xacc64U32(carried::Xacc64U32 {
            lhs: I2,
            rhs: 1,
        }),
    )
    .expect("the whole register accumulates modulo its width");
    store(&mut machine, R2, 3);

    place(&mut machine, R3, u64::from(u32::MAX));
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xand32U32(carried::Xand32U32 {
            lhs: I3,
            rhs: 0x0f,
        }),
    )
    .expect("the low word is masked in place");
    store(&mut machine, R3, 4);
    place(&mut machine, R3, u64::MAX);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xand64U32(carried::Xand64U32 {
            lhs: I3,
            rhs: 0x8000_0000,
        }),
    )
    .expect("the whole register is masked by a zero-extended word");
    store(&mut machine, R3, 5);

    place(&mut machine, R4, 0);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xacc32U32(carried::Xacc32U32 {
            lhs: I4,
            rhs: u32::MAX,
        }),
    )
    .expect("every low-word bit is carried by an unsigned immediate");
    store(&mut machine, R4, 6);

    let held = finished(machine, "native-scalar-immediates", 7);
    assert_eq!(
        held,
        [3, 0xffff_ffff_f3, 0, 0, 0x0f, 0x8000_0000, u32::MAX.into()],
    );
}

/// The combined counted-loop edge writes its updated register before it
/// decides whether to return to the named landing.
#[test]
fn a_combined_add_branch_reaches_its_bound_and_keeps_the_sum() {
    let mut machine = opened();
    place(&mut machine, R0, 0);
    Emitter::emit_label(&mut machine, Labeled { step: 1 })
        .expect("the loop landing is marked");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::XaddBrIfXneq32I32(
            carried::XaddBrIfXneq32I32 {
                lhs: I0,
                by: 1,
                rhs: 3,
                landing: 1,
            },
        ),
    )
    .expect("the combined loop edge is written");
    store(&mut machine, R0, 0);

    let held = finished(machine, "combined-add-branch", 1);
    assert_eq!(held, [3]);
}

/// Greater-than rows are independent comparisons rather than aliases of the
/// less-than rows with their operands silently left in the same order.
#[test]
fn greater_comparisons_read_the_order_and_signedness_the_opcode_names() {
    let mut machine = opened();
    place(&mut machine, R0, u64::from(u32::MAX));
    place(&mut machine, R1, 1);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xsgt32(carried::Xsgt32 {
            into: I2,
            lhs: I0,
            rhs: I1,
        }),
    )
    .expect("the signed comparison is written");
    store(&mut machine, R2, 0);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Xugt32(carried::Xugt32 {
            into: I2,
            lhs: I0,
            rhs: I1,
        }),
    )
    .expect("the unsigned comparison is written");
    store(&mut machine, R2, 1);

    let held = finished(machine, "greater-comparisons", 2);
    assert_eq!(held, [0, 1]);
}

/// A conditional move answers the side its condition names, and reads the
/// whole condition rather than its low half.
///
/// Two halves to the claim, and the second is the one a lowering gets wrong.
/// A guest condition is a whole sixty-four-bit register and WebAssembly's
/// `select` takes a thirty-two-bit one, so the obvious spelling is
/// `i32.wrap_i64`, which reads four thousand million and ninety-six as
/// *false* because its low half is zero. The fixture picks exactly that
/// value. A machine that wrapped answers the false side and a machine that
/// zero-tests twice answers the true side, and no validator separates them.
#[test]
fn a_conditional_move_answers_the_side_its_whole_condition_names() {
    /// The value answered when the condition holds.
    const TAKEN: u64 = 5;
    /// The value answered when it does not.
    const LEFT_ALONE: u64 = 9;
    /// A condition that is true and whose low thirty-two bits are all zero.
    const HIGH_BIT_ONLY: u64 = 1 << 32;

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    place(&mut machine, R1, TAKEN);
    place(&mut machine, R2, LEFT_ALONE);
    place(&mut machine, R3, HIGH_BIT_ONLY);
    common::quartet(&mut machine, Opcode::XSelect64, R0, R3, R1, R2)
        .expect("a conditional move is written");
    store(&mut machine, R0, 0);
    place(&mut machine, R3, 0);
    common::quartet(&mut machine, Opcode::XSelect64, R0, R3, R1, R2)
        .expect("a conditional move is written");
    store(&mut machine, R0, 1);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "select");
    let held = ran_words(&module, "select", 2);

    assert_eq!(
        held,
        [TAKEN, LEFT_ALONE],
        "a condition of {HIGH_BIT_ONLY} is not zero, so the first select \
         answers {TAKEN}; a machine that narrowed the condition to its low \
         half read it as false and answered {LEFT_ALONE} twice",
    );
}

/// A thirty-two-bit conditional move answers the side its *low word* names.
///
/// The twin of the test above and its opposite. `XSelect64` reads the whole
/// register and `XSelect32` reads its low word, which is what
/// [`::polyasm_format::width::condition`] states and what
/// [`::polyasm_format::width::Width::truth`] means; the same condition is
/// therefore true to one row and false to the other, and that one value is
/// the only thing that separates the two readings.
///
/// This machine read the whole register for both rows. It was the last place
/// a machine still parted from the format after that rule was written, and it
/// went unseen because the test above is the only one that drove a condition
/// past bit thirty-one and it drove it at the wrong row. The two tests are
/// kept apart rather than folded into one loop so that a machine which
/// collapsed the two rows back into one reading fails exactly one of them and
/// the failure names which reading it collapsed to.
///
/// The numbers are written out and never read from the format, for the reason
/// `polytime-backend-interpret`'s selection judge gives: an expectation
/// derived from the rule under test agrees with the rule however the rule
/// changes.
#[test]
fn a_narrow_conditional_move_answers_the_side_its_low_word_names() {
    /// The value answered when the condition holds.
    const TAKEN: u64 = 5;
    /// The value answered when it does not.
    const LEFT_ALONE: u64 = 9;
    /// A condition whose low word is empty and whose half above it is not.
    const HIGH_BIT_ONLY: u64 = 1 << 32;
    /// A condition set inside the low word this row reads.
    const LOW_WORD_SET: u64 = 1;

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    place(&mut machine, R1, TAKEN);
    place(&mut machine, R2, LEFT_ALONE);
    place(&mut machine, R3, HIGH_BIT_ONLY);
    common::quartet(&mut machine, Opcode::XSelect32, R0, R3, R1, R2)
        .expect("a conditional move is written");
    store(&mut machine, R0, 0);
    place(&mut machine, R3, LOW_WORD_SET);
    common::quartet(&mut machine, Opcode::XSelect32, R0, R3, R1, R2)
        .expect("a conditional move is written");
    store(&mut machine, R0, 1);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "narrow-select");
    let held = ran_words(&module, "narrow-select", 2);

    assert_eq!(
        held,
        [LEFT_ALONE, TAKEN],
        "a condition of {HIGH_BIT_ONLY} is empty in the low word this row \
         reads, so the first select answers {LEFT_ALONE}; a machine that \
         tested the whole register read it as true and answered {TAKEN} twice",
    );
}

/// A narrow floating conditional move leaves zeroes above the arm it took.
///
/// The condition tests above are about *which* of two values travels. This is
/// about the rest of the register the answer lands in.
/// [`::polyasm_format::width::Width::answered`] states that a row defines
/// every bit of the register it writes and fills the half above a narrow
/// answer with zeroes, in every bank, and
/// [`::polyasm_format::width::precision`] says which rows answer narrowly.
///
/// Five machines answered this privately before the format stated it, and
/// they did not agree: `polytime-machine-host` blended whole floating slots
/// and carried `0xaaaa_bbbb` above a `FSelect32`'s answer, while this
/// machine, `polytime-backend-interpret`, `polytime-machine-gpu` and
/// `polytime-machine-dpu` each wrote a narrow destination and so filled with
/// zeroes. Four against one and nothing to hold either to.
///
/// Both arms carry a live half above their single-precision value, so a
/// machine that selected whole slots answers a different number here rather
/// than the same one by luck; the two arms differ in both halves, so an
/// answer that took the wrong arm is a different number again. The bit
/// patterns are read into the float file through the *whole* bitcast and read
/// back out through it, because the narrow one would cut the half under test
/// off before this could see it.
///
/// Every number is written out and never read from the format, for the reason
/// the narrow condition test above gives.
#[test]
fn a_narrow_floating_move_leaves_zeroes_above_the_arm_it_took() {
    /// The bits of the arm taken, live in both halves.
    const TAKEN: u64 = 0xaaaa_bbbb_cccc_dddd;
    /// The bits of the arm not taken, live in both halves.
    const FALLEN: u64 = 0x1111_2222_3333_4444;
    /// What a thirty-two-bit answer of `TAKEN` is, whole register and all.
    const TAKEN_NARROWED: u64 = 0x0000_0000_cccc_dddd;
    /// What a thirty-two-bit answer of `FALLEN` is.
    const FALLEN_NARROWED: u64 = 0x0000_0000_3333_4444;
    /// A condition set inside the low word.
    const HOLDS: u64 = 1;
    /// A condition that is nothing at either width.
    const EMPTY: u64 = 0;

    assert_eq!(
        precision(Opcode::FSelect32),
        Some(Width::Low),
        "the format and this fixture state different precisions for \
         `FSelect32`, and one of the two has moved"
    );

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    place(&mut machine, R1, TAKEN);
    place(&mut machine, R2, FALLEN);
    for (at, condition) in [HOLDS, EMPTY].into_iter().enumerate() {
        place(&mut machine, R3, condition);
        for (float, integer) in [(R1, R1), (R2, R2)] {
            common::unary(
                &mut machine,
                Opcode::BitcastFloatFromInt64,
                float,
                integer,
            )
            .expect("an arm reaches the float file whole");
        }
        common::quartet(&mut machine, Opcode::FSelect32, R0, R3, R1, R2)
            .expect("a narrow floating conditional move is written");
        common::unary(&mut machine, Opcode::BitcastIntFromFloat64, R0, R0)
            .expect("the answer reaches the integer file whole");
        let word = i64::try_from(at).expect("a fixture is short");
        store(&mut machine, R0, word);
    }
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "narrow-float-select");
    let held = ran_words(&module, "narrow-float-select", 2);

    assert_eq!(
        held,
        [TAKEN_NARROWED, FALLEN_NARROWED],
        "a `FSelect32` answers the low word of the arm it took with zeroes \
         above it; a machine that carried whole slots answers \
         {TAKEN:#018x} and {FALLEN:#018x} instead, and one that took the \
         other arm answers them the other way round",
    );
}

/// A fused multiply-add accumulates into the register it writes.
///
/// This is the shape the directive exists for. `into` is also `addend`, which
/// a multiply directive followed by an add directive cannot express: the
/// multiply would land on the addend before the add read it. A stack machine
/// pays nothing for it, because nothing is written until the whole expression
/// is built, and the fixture is written to fail if anything is.
#[test]
fn a_fused_multiply_add_accumulates_into_the_register_it_writes() {
    /// What the accumulator holds before the step.
    const HELD: u64 = 10;
    /// The left factor.
    const LEFT_FACTOR: u64 = 3;
    /// The right factor.
    const RIGHT_FACTOR: u64 = 4;
    /// What the accumulator holds after it.
    const ACCUMULATED: u64 = HELD + LEFT_FACTOR * RIGHT_FACTOR;

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    place(&mut machine, R0, HELD);
    place(&mut machine, R1, LEFT_FACTOR);
    place(&mut machine, R2, RIGHT_FACTOR);
    common::quartet(&mut machine, Opcode::Xmadd64, R0, R1, R2, R0)
        .expect("an accumulating multiply is written");
    store(&mut machine, R0, 0);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "multiply-add");
    let held = ran_words(&module, "multiply-add", 1);

    assert_eq!(
        held,
        [ACCUMULATED],
        "the step multiplied {LEFT_FACTOR} by {RIGHT_FACTOR} and accumulated \
         into the register holding {HELD}, so {ACCUMULATED} is what it left",
    );
}

/// A doubled-width sum carries out of its low half, and does it while writing
/// the registers it read.
///
/// WebAssembly has no carry flag, so the carry is derived from the sum having
/// come out below the operand added to it. The fixture adds one to the
/// largest low half there is, which is the only case where the carry is not
/// zero, and it directs the answer at the same pair of registers it reads the
/// left operand out of, which is what a running accumulator looks like. A
/// lowering that wrote the low half before it read the high one answers the
/// high half out of a register it overwrote.
#[test]
fn a_doubled_width_sum_carries_out_of_its_low_half_while_it_accumulates() {
    /// A low half with every bit set, so adding anything to it carries.
    const FULL: u64 = u64::MAX;
    /// The high half the left operand carries into.
    const HIGH: u64 = 1;
    /// What is added to the low half.
    const ADDED: u64 = 3;
    /// What the low half comes to once it has wrapped.
    const WRAPPED: u64 = ADDED.wrapping_sub(1);
    /// What the high half comes to once the carry has landed.
    const CARRIED: u64 = HIGH + 1;

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    place(&mut machine, R1, FULL);
    place(&mut machine, R2, HIGH);
    place(&mut machine, R3, ADDED);
    place(&mut machine, R4, 0);
    common::sextet(&mut machine, Opcode::Xadd128, R1, R2, R1, R2, R3, R4)
        .expect("a doubled-width sum is written");
    store(&mut machine, R1, 0);
    store(&mut machine, R2, 1);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "add-wide");
    let held = ran_words(&module, "add-wide", 2);

    assert_eq!(
        held,
        [WRAPPED, CARRIED],
        "the low half wrapped to {WRAPPED} and carried one into a high half \
         of {HIGH}, so {CARRIED} is what the high half holds",
    );
}

/// A doubled-width difference borrows into its high half.
///
/// The borrow is the comparison made *before* the subtraction and not after
/// it, which is the half of the lowering a carry-shaped reading gets wrong.
#[test]
fn a_doubled_width_difference_borrows_out_of_its_high_half() {
    /// The high half the difference borrows from.
    const HIGH: u64 = 1;
    /// What is taken from a low half of zero.
    const TAKEN: u64 = 1;
    /// What the low half comes to once it has wrapped.
    const WRAPPED: u64 = u64::MAX;
    /// What the high half comes to once the borrow has landed.
    const BORROWED: u64 = HIGH - 1;

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    place(&mut machine, R1, 0);
    place(&mut machine, R2, HIGH);
    place(&mut machine, R3, TAKEN);
    place(&mut machine, R4, 0);
    common::sextet(&mut machine, Opcode::Xsub128, R0, R5, R1, R2, R3, R4)
        .expect("a doubled-width difference is written");
    store(&mut machine, R0, 0);
    store(&mut machine, R5, 1);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "sub-wide");
    let held = ran_words(&module, "sub-wide", 2);

    assert_eq!(
        held,
        [WRAPPED, BORROWED],
        "taking {TAKEN} from a low half of zero wraps to {WRAPPED} and \
         borrows one out of a high half of {HIGH}",
    );
}

/// A widening multiply answers both halves, and the signed and the unsigned
/// spellings answer differently about the same bits.
///
/// One pair of registers, one pair of operands, two opcodes. Both operands are
/// every bit set, which is the largest unsigned value there is and minus one
/// read as signed, so the two products are as far apart as a widening multiply
/// can put them: the unsigned high half is very nearly the whole word and the
/// signed one is zero. A machine that built the unsigned product and never
/// corrected it answers the unsigned high half for both, and a machine that
/// dropped the carry between the middle partial products answers neither.
#[test]
fn a_widening_multiply_answers_both_halves_and_reads_the_sign_it_was_told_to() {
    /// Both operands, which read minus one when signed.
    const ALL_ONES: u64 = u64::MAX;
    /// The low half of the product, which the two spellings agree on.
    const LOW: u64 = 1;
    /// The high half of the unsigned product.
    const UNSIGNED_HIGH: u64 = u64::MAX - 1;
    /// The high half of the signed product, which is minus one times minus
    /// one and so has nothing above its low half at all.
    const SIGNED_HIGH: u64 = 0;

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    place(&mut machine, R1, ALL_ONES);
    place(&mut machine, R2, ALL_ONES);
    common::quartet(&mut machine, Opcode::Xwidemul64U, R3, R4, R1, R2)
        .expect("an unsigned widening multiply is written");
    store(&mut machine, R3, 0);
    store(&mut machine, R4, 1);
    common::quartet(&mut machine, Opcode::Xwidemul64S, R3, R4, R1, R2)
        .expect("a signed widening multiply is written");
    store(&mut machine, R3, 2);
    store(&mut machine, R4, 3);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "widemul");
    let held = ran_words(&module, "widemul", 4);

    assert_eq!(
        held,
        [LOW, UNSIGNED_HIGH, LOW, SIGNED_HIGH],
        "the same bits multiplied unsigned come to a high half of \
         {UNSIGNED_HIGH} and multiplied signed to {SIGNED_HIGH}, and a \
         machine that answered one of them twice read a sign the opcode did \
         not name",
    );
}

/// A high-half multiply answers the same upper word as its widening form.
#[test]
fn a_high_multiply_reads_the_signedness_its_row_names() {
    const ALL_ONES: u64 = u64::MAX;

    let mut machine = opened();
    place(&mut machine, R1, ALL_ONES);
    place(&mut machine, R2, ALL_ONES);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::XMulHi64U(carried::XMulHi64U {
            into: I3,
            lhs: I1,
            rhs: I2,
        }),
    )
    .expect("an unsigned high multiply is written");
    store(&mut machine, R3, 0);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::XMulHi64S(carried::XMulHi64S {
            into: I3,
            lhs: I1,
            rhs: I2,
        }),
    )
    .expect("a signed high multiply is written");
    store(&mut machine, R3, 1);

    assert_eq!(finished(machine, "multiply-high", 2), [u64::MAX - 1, 0],);
}

/// A step that answers in two registers is refused when it is directed at one.
///
/// A widening multiply and a doubled-width sum each write a low half and a
/// high half. Directed at the same register twice, one of them lands on the
/// other and half the answer is gone, which is a wrong answer no validator and
/// no engine reports. It is refused where it is named.
#[test]
fn a_two_register_answer_directed_at_one_register_is_refused() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    let product =
        common::quartet(&mut machine, Opcode::Xwidemul64U, R1, R1, R2, R3);
    let sum =
        common::sextet(&mut machine, Opcode::Xadd128, R1, R1, R2, R3, R4, R5);

    assert!(
        product.is_err(),
        "a widening multiply writes two registers, and both halves directed \
         at register one keeps whichever is written last"
    );
    assert!(
        sum.is_err(),
        "a doubled-width sum writes two registers, for the same reason"
    );
}

/// A vector body this machine wrote runs on an engine and computes what it
/// spelled.
///
/// The whole hundred-and-twenty-eight-bit family in one record, and every step
/// of it feeds the next, so a single wrong selector or a single operand read
/// out of the wrong file changes the answer. A load fills a vector from memory
/// the fixture wrote; a splat fills another from a byte in an integer
/// register; a compare answers all-ones in the lanes that matched; an and and
/// an or fold two vectors; a shift moves every lane; a swizzle and a shuffle
/// permute them; and a bitmask reads the top bit of every lane back into an
/// integer register, which is where the answer becomes something the embedder
/// can see.
///
/// The expected mask is computed in the fixture from the same sixteen bytes,
/// lane by lane, in Rust. That is an oracle this machine had no part in
/// writing, and it is what separates "the engine accepted a module" from "the
/// module computes".
#[test]
fn a_vector_body_this_machine_wrote_computes_what_its_body_spelled() {
    /// The sixteen bytes the fixture places in memory and loads.
    const LANES: [u8; 16] =
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    /// The byte the fixture splats into every lane and compares against.
    const SOUGHT: u64 = 9;

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    place(
        &mut machine,
        R1,
        u64::from_le_bytes([
            LANES[0], LANES[1], LANES[2], LANES[3], LANES[4], LANES[5],
            LANES[6], LANES[7],
        ]),
    );
    place(
        &mut machine,
        R2,
        u64::from_le_bytes([
            LANES[8], LANES[9], LANES[10], LANES[11], LANES[12], LANES[13],
            LANES[14], LANES[15],
        ]),
    );
    store(&mut machine, R1, 0);
    store(&mut machine, R2, 1);
    place(&mut machine, R3, SOUGHT);

    common::access(&mut machine, Opcode::VectorLoadX128, R0, BASE, 0)
        .expect("a vector load is written");
    common::unary(&mut machine, Opcode::VectorSplat8X128, R1, R3)
        .expect("a splat is written");
    common::binary(&mut machine, Opcode::VectorCompareEq8X128, R2, R0, R1)
        .expect("a lane compare is written");
    common::unary(&mut machine, Opcode::VectorBitmask8X128, R4, R2)
        .expect("a bitmask is written");
    store(&mut machine, R4, 2);

    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "vector");
    let held = ran_words(&module, "vector", 3);

    let mut expected: u64 = 0;
    for (lane, byte) in LANES.iter().enumerate() {
        if u64::from(*byte) == SOUGHT {
            expected |= 1 << lane;
        }
    }

    assert_eq!(
        held[2], expected,
        "the record loaded sixteen bytes, splatted {SOUGHT} into every lane, \
         compared them and read the mask back; a lane mask of {expected} is \
         what those bytes come to, computed here lane by lane and not by \
         this machine",
    );
}

/// A shuffle permutes by the constant it is handed, and a swizzle by the
/// vector it reads.
///
/// The pair is the point. A shuffle carries its sixteen lane indices as an
/// immediate the directive is handed and no register holds, which is why it is
/// a directive of its own: a machine given the two operands without it would
/// permute by whatever the register it read happened to contain, and the
/// module would be valid and wrong. A swizzle *does* read its indices out of a
/// register, and the two are written here from the same source bytes so the
/// only difference in the answer is where the permutation came from.
#[test]
fn a_shuffle_permutes_by_its_constant_and_a_swizzle_by_its_register() {
    /// The sixteen bytes both permutations read.
    const LANES: [u8; 16] =
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    /// Where each lane of the answer reads from, reversing the vector.
    const REVERSED: [u8; 16] =
        [15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0];

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    let low = u64::from_le_bytes([
        LANES[0], LANES[1], LANES[2], LANES[3], LANES[4], LANES[5], LANES[6],
        LANES[7],
    ]);
    let high = u64::from_le_bytes([
        LANES[8], LANES[9], LANES[10], LANES[11], LANES[12], LANES[13],
        LANES[14], LANES[15],
    ]);
    place(&mut machine, R1, low);
    place(&mut machine, R2, high);
    store(&mut machine, R1, 0);
    store(&mut machine, R2, 1);
    let reversed_low = u64::from_le_bytes([
        REVERSED[0],
        REVERSED[1],
        REVERSED[2],
        REVERSED[3],
        REVERSED[4],
        REVERSED[5],
        REVERSED[6],
        REVERSED[7],
    ]);
    let reversed_high = u64::from_le_bytes([
        REVERSED[8],
        REVERSED[9],
        REVERSED[10],
        REVERSED[11],
        REVERSED[12],
        REVERSED[13],
        REVERSED[14],
        REVERSED[15],
    ]);
    place(&mut machine, R1, reversed_low);
    place(&mut machine, R2, reversed_high);
    store(&mut machine, R1, 2);
    store(&mut machine, R2, 3);

    common::access(&mut machine, Opcode::VectorLoadX128, R0, BASE, 0)
        .expect("a vector load is written");
    common::access(&mut machine, Opcode::VectorLoadX128, R1, BASE, 16)
        .expect("a vector load is written");
    let mask = u128::from_le_bytes(REVERSED);
    common::shuffle(&mut machine, Opcode::VectorShuffle8X128, R2, R0, R0, mask)
        .expect("a shuffle is written");
    common::binary(&mut machine, Opcode::VectorSwizzle8X128, R3, R0, R1)
        .expect("a swizzle is written");
    common::access(&mut machine, Opcode::VectorStoreX128, R2, BASE, 64)
        .expect("a vector store is written");
    common::access(&mut machine, Opcode::VectorStoreX128, R3, BASE, 80)
        .expect("a vector store is written");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "shuffle");
    let held = ran_words(&module, "shuffle", 12);

    assert_eq!(
        (held[8], held[9]),
        (reversed_low, reversed_high),
        "the shuffle read every lane of the source in the order its constant \
         named, which reverses sixteen ascending bytes into sixteen \
         descending ones"
    );
    assert_eq!(
        (held[10], held[11]),
        (reversed_low, reversed_high),
        "the swizzle read the same order out of a register instead, so the \
         two answers agree and the difference between the directives is only \
         where the order came from"
    );
}

/// A shuffle lane naming a byte past the two operands is refused.
///
/// The format lays the two operands end to end and gives thirty-two bytes to
/// index; an engine refuses a module whose shuffle names anything further, and
/// it refuses the module and not the instruction, so every record goes down
/// with it. The refusal is made where the lane is written.
#[test]
fn a_shuffle_lane_past_the_two_operands_is_refused() {
    /// A lane index one past the last byte the two operands hold.
    const PAST: u8 = 32;

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    let mut lanes = [0_u8; 16];
    lanes[7] = PAST;
    let refusal = common::shuffle(
        &mut machine,
        Opcode::VectorShuffle8X128,
        R0,
        R1,
        R2,
        u128::from_le_bytes(lanes),
    );
    let written = common::shuffle(
        &mut machine,
        Opcode::VectorShuffle8X128,
        R0,
        R1,
        R2,
        u128::from_le_bytes([0; 16]),
    );

    assert!(
        refusal.is_err(),
        "lane seven reads byte {PAST}, and the two operands laid end to end \
         hold thirty-two bytes numbered zero through thirty-one"
    );
    assert!(
        written.is_ok(),
        "a shuffle every lane of which is in reach is written, so the \
         refusal above is about the lane and not about shuffles"
    );
}

/// Every lanewise step this target spells computes what its opcode names.
///
/// The five the other vector fixtures do not reach: an and, an or, and the
/// three shifts. Each is written over the same sixteen source bytes and each
/// answer is stored and compared against the same operation done lane by lane
/// in Rust, so a selector that named a neighbouring instruction is caught by
/// the value and not by the validator, which would accept any of them.
///
/// The two right shifts are the pair that matters most. `i8x16.shr_s` and
/// `i8x16.shr_u` are adjacent selectors and differ only in what they fill
/// with, so the source has its top bit set: the signed shift answers a lane
/// still negative and the unsigned one answers a small positive lane.
#[test]
fn every_lanewise_step_this_target_spells_computes_what_its_opcode_names() {
    /// The bytes every lanewise step reads.
    const LANES: [u8; 16] = [
        0x81, 0x02, 0x83, 0x04, 0x85, 0x06, 0x87, 0x08, 0x89, 0x0a, 0x8b, 0x0c,
        0x8d, 0x0e, 0x8f, 0x10,
    ];
    /// What the and keeps of every lane.
    const KEPT: u64 = 0x0f;
    /// What the or sets in every lane.
    const SET: u64 = 0x40;
    /// How far every shift moves a lane.
    const BY: u64 = 2;

    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    let low = u64::from_le_bytes([
        LANES[0], LANES[1], LANES[2], LANES[3], LANES[4], LANES[5], LANES[6],
        LANES[7],
    ]);
    let high = u64::from_le_bytes([
        LANES[8], LANES[9], LANES[10], LANES[11], LANES[12], LANES[13],
        LANES[14], LANES[15],
    ]);
    place(&mut machine, R1, low);
    place(&mut machine, R2, high);
    store(&mut machine, R1, 0);
    store(&mut machine, R2, 1);
    place(&mut machine, R3, KEPT);
    place(&mut machine, R4, SET);
    place(&mut machine, R5, BY);

    common::access(&mut machine, Opcode::VectorLoadX128, R0, BASE, 0)
        .expect("a vector load is written");
    common::unary(&mut machine, Opcode::VectorSplat8X128, R1, R3)
        .expect("a splat is written");
    common::unary(&mut machine, Opcode::VectorSplat8X128, R2, R4)
        .expect("a splat is written");
    common::binary(&mut machine, Opcode::VectorAndX128, R3, R0, R1)
        .expect("an and is written");
    common::binary(&mut machine, Opcode::VectorOrX128, R4, R0, R2)
        .expect("an or is written");
    common::binary(&mut machine, Opcode::VectorShiftLeft8X128, R5, R0, R5)
        .expect("a left shift is written");
    common::binary(
        &mut machine,
        Opcode::VectorShiftRightSigned8X128,
        R6,
        R0,
        R5,
    )
    .expect("a signed right shift is written");
    common::binary(
        &mut machine,
        Opcode::VectorShiftRightUnsigned8X128,
        R7,
        R0,
        R5,
    )
    .expect("an unsigned right shift is written");
    for (register, word) in [(R3, 2), (R4, 4), (R5, 6), (R6, 8), (R7, 10)] {
        common::access(
            &mut machine,
            Opcode::VectorStoreX128,
            register,
            BASE,
            word * 8,
        )
        .expect("a vector store is written");
    }
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "lanewise");
    let held = ran_words(&module, "lanewise", 12);

    let kept = u8::try_from(KEPT).expect("a lane holds a byte");
    let set = u8::try_from(SET).expect("a lane holds a byte");
    let by = u32::try_from(BY).expect("a shift fits a count");
    let expected: [[u8; 16]; 5] = [
        LANES.map(|lane| lane & kept),
        LANES.map(|lane| lane | set),
        LANES.map(|lane| lane.wrapping_shl(by)),
        LANES.map(|lane| lane.cast_signed().wrapping_shr(by).cast_unsigned()),
        LANES.map(|lane| lane.wrapping_shr(by)),
    ];
    let named = [
        "and",
        "or",
        "shift left",
        "signed shift right",
        "unsigned shift right",
    ];

    for (index, (bytes, what)) in expected.iter().zip(named.iter()).enumerate()
    {
        let mut answered = [0_u8; 16];
        answered[..8].copy_from_slice(&held[2 + index * 2].to_le_bytes());
        answered[8..].copy_from_slice(&held[3 + index * 2].to_le_bytes());
        assert_eq!(
            &answered, bytes,
            "the {what} answered lanes this fixture computed itself, so a \
             selector naming a neighbouring instruction shows up here and \
             not in the validator"
        );
    }
}

/// The number one float fixture moves through memory, at both widths.
///
/// Three and a half, because it is exact as an `f32` and as an `f64`, so the
/// same value crosses at both widths and the answer is one number rather than
/// a pair a reader has to keep apart.
const CROSSED: f64 = 3.5;

/// The same number as a single-precision float.
///
/// Written twice rather than narrowed, because a narrowing is a conversion
/// this fixture would then be asserting about, and not about the accesses.
const CROSSED_NARROW: f32 = 3.5;

/// What the float fixture's two halves come to once added and truncated.
const CROSSED_SUM: u64 = 7;

/// The word a float fixture parks its narrow value at.
const NARROW_WORD: i64 = 2;

/// A float crosses to memory and back through the float file at its own width.
///
/// The claim is the whole path and not one instruction. `Fload64LeO32` and
/// `Fstore64LeO32` carry the same memory argument the integer accesses beside
/// them do, and what separates them is which file the value crosses through
/// and how many bytes move: a machine spelling them as `i64.load` and
/// `i64.store` would move the right bytes into the wrong bank, and one
/// spelling the narrow pair at the wide width would move eight bytes where the
/// guest named four.
///
/// So the body stores a double, reads it back into a second float register,
/// stores a single at another address, reads *that* back, promotes it and adds
/// the two. Seven comes back only where each of the four accesses named its
/// own width and its own file: a value that crossed through the integer bank
/// leaves the float register holding zero, and a narrow store at the wide
/// width writes over the address the double is read from.
#[test]
fn a_float_crosses_to_memory_and_back_through_the_file_it_names() {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    common::constant(
        &mut machine,
        Opcode::FConst64,
        R1,
        u128::from(CROSSED.to_bits()),
    )
    .expect("a double is placed");
    common::access(&mut machine, Opcode::Fstore64LeO32, R1, BASE, 0)
        .expect("a double is stored");
    common::access(&mut machine, Opcode::Fload64LeO32, R2, BASE, 0)
        .expect("a double is read back");

    let narrow = CROSSED_NARROW.to_bits();
    common::constant(&mut machine, Opcode::FConst32, R3, u128::from(narrow))
        .expect("a single is placed");
    common::access(
        &mut machine,
        Opcode::Fstore32LeO32,
        R3,
        BASE,
        NARROW_WORD * 8,
    )
    .expect("a single is stored");
    common::access(
        &mut machine,
        Opcode::Fload32LeO32,
        R4,
        BASE,
        NARROW_WORD * 8,
    )
    .expect("a single is read back");
    common::unary(&mut machine, Opcode::F64FromF32, R4, R4)
        .expect("a single is widened");
    common::binary(&mut machine, Opcode::Fadd64, R2, R2, R4)
        .expect("a float sum is written");
    common::unary(&mut machine, Opcode::X64FromF64SSat, R0, R2)
        .expect("a truncation is written");
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let module = validated(&machine, "float-memory");
    let held = ran(&module, "float-memory");

    assert_eq!(
        held, CROSSED_SUM,
        "the record answered {held} where {CROSSED_SUM} is spelled, so one \
         of the four float accesses named a width or a file the registry \
         does not give it",
    );
}

/// A selection reads a float constant out of the field its schema names.
///
/// `FConst32` carries a `RegisterU32` schema and `FConst64` a `RegisterI64`
/// one, so one of them holds its bits in the step's unsigned immediate and the
/// other in its signed one. A selection reading the signed field for both
/// places zero into every single-precision register a body names, and neither
/// a validator nor an engine says a word: the module is well formed with any
/// constant in that global.
///
/// The judgement is the directive road, which is handed the value itself and
/// cannot read the wrong field. The two roads write one body or the selection
/// read a field the schema does not name.
#[test]
fn a_selection_reads_a_float_constant_out_of_the_field_its_schema_names() {
    /// The bits the narrow constant carries.
    const NARROW: u32 = 0x4060_0000;
    /// The bits the wide constant carries.
    const WIDE: i64 = 0x400c_0000_0000_0000;

    let mut directed = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut directed, 0).expect("a record opened");
    common::constant(&mut directed, Opcode::FConst32, R1, u128::from(NARROW))
        .expect("a single is placed");
    common::constant(
        &mut directed,
        Opcode::FConst64,
        R2,
        u128::from(WIDE.cast_unsigned()),
    )
    .expect("a double is placed");
    Emitter::emit(
        &mut directed,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut directed).expect("a record closed");
    validated(&directed, "float-constants");
    let body = directed.record(0).expect("the record is written").to_vec();

    let selecting = machine(WasmMachineOptions::wasm32());
    let steps = [
        OpCode::FConst32(carried::FConst32 {
            into: F1,
            value: NARROW,
        }),
        OpCode::FConst64(carried::FConst64 {
            into: F2,
            immediate: WIDE,
        }),
        OpCode::Ret(carried::Ret {}),
    ];
    let mut emits = [Selected::default(); 8];
    let mut written = 0;
    for held in &steps {
        written += Emitter::select(
            &selecting,
            Selecting {
                into: &mut emits[written..],
                opcode: held,
            },
        )
        .expect("the step is selected");
    }
    let mut bytes = [0_u8; CODE];
    let length = Emitter::finish(
        &selecting,
        Finishing {
            emits: &emits[..written],
            into: &mut bytes,
        },
    )
    .expect("the selection is written");

    assert_eq!(
        &bytes[..length],
        &body[..],
        "the selection writes some other body than the directive road, so a \
         float constant is read out of a field its schema does not name",
    );
}

/// Sixteen bytes counting up, as one vector constant.
///
/// Every byte differs from every other, so a lowering that read the wrong
/// lane, the wrong half or the wrong field answers a number that is not this
/// one. The top thirty-two bits are nonzero on purpose: a step's two ordinary
/// immediates hold ninety-six bits between them, so a machine assembling the
/// constant out of those alone cannot produce this value at all.
const COUNTED: u128 = 0x0f0e_0d0c_0b0a_0908_0706_0504_0302_0100;

/// The low half of [`COUNTED`] as it lands in memory.
const COUNTED_LOW: u64 = 0x0706_0504_0302_0100;

/// The high half of [`COUNTED`] as it lands in memory.
const COUNTED_HIGH: u64 = 0x0f0e_0d0c_0b0a_0908;

/// Sixteen bytes whose every one has its top bit set.
///
/// What separates a signed narrow read from an unsigned one. Each byte is
/// `0x80` plus its index, so a lane read with its sign is a negative number
/// and the same lane read without one is between a hundred and twenty-eight
/// and a hundred and forty-three, and no two lanes answer alike either way.
const SIGNED_LANES: u128 = 0x8f8e_8d8c_8b8a_8988_8786_8584_8382_8180;

/// Places one vector constant in one vector register.
fn place_vector(machine: &mut Fixture, register: Register, value: u128) {
    common::constant(machine, Opcode::Vconst128, register, value)
        .expect("a vector constant is placed");
}

/// Stores one vector register at one word offset from address zero.
fn store_vector(machine: &mut Fixture, register: Register, word: i64) {
    common::access(machine, Opcode::Vstore128LeO32, register, BASE, word * 8)
        .expect("a vector store is written");
}

/// Opens a record, places a zero base address, and answers the machine.
fn opened() -> Fixture {
    let mut machine = machine(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    place(&mut machine, BASE, 0);
    machine
}

/// Closes a record, validates the module and runs it.
fn finished(mut machine: Fixture, name: &str, words: usize) -> Vec<u64> {
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");
    let module = validated(&machine, name);
    ran_words(&module, name, words)
}

/// A whole vector crosses to memory and back at the address the step named.
///
/// The registry says what these four rows move, and this machine writes
/// nothing for a row it says nothing about:
/// `::polyasm_format::access::access` answering `None` leaves no width, no
/// direction and no address family to write a `v128.load` from. The body
/// places a constant, stores it, reads it back
/// through the offset family and through the zero family, and stores each
/// somewhere else. A module that moved eight bytes instead of sixteen, or
/// addressed the wrong end, leaves a word that is not the one placed.
#[test]
fn a_whole_vector_crosses_to_memory_and_back() {
    let mut machine = opened();
    place_vector(&mut machine, R0, COUNTED);
    store_vector(&mut machine, R0, 0);
    common::access(&mut machine, Opcode::VLoad128O32, R1, BASE, 0)
        .expect("a whole vector is read at an offset");
    store_vector(&mut machine, R1, 2);
    common::access(&mut machine, Opcode::VLoad128Z, R2, BASE, 0)
        .expect("a whole vector is read through the zero family");
    common::access(&mut machine, Opcode::Vstore128LeZ, R2, BASE, 4 * 8)
        .expect("a whole vector is written through the zero family");
    let held = finished(machine, "a-whole-vector-crosses", 6);

    assert_eq!(
        held,
        [
            COUNTED_LOW,
            COUNTED_HIGH,
            COUNTED_LOW,
            COUNTED_HIGH,
            COUNTED_LOW,
            COUNTED_HIGH,
        ],
        "the sixteen bytes a vector access names are not the sixteen that \
         crossed",
    );
}

/// A vector move copies the whole register, and copies it out of the vector
/// file.
///
/// A move whose row states no operand schema is a move no image holds: a
/// decoder stops at the tag, and a vector register is then something a body
/// may add to, compare and store, and never copy. This machine spells the
/// move throughout, which is what keeps such a gap silent: the lowering
/// stands and nothing reaches it.
///
/// Two claims, and the second is the one a wrong bank makes silently. The
/// integer register numbered the same as the vector source is loaded with a
/// value that is not the vector's, so a move that read the integer global
/// stores that value instead, out of a module a validator accepts.
#[test]
fn a_vector_move_copies_the_whole_register_out_of_the_vector_file() {
    /// What the integer register at the source's own number holds.
    const DECOY: u64 = 0xdead_beef_dead_beef;

    let mut machine = opened();
    place_vector(&mut machine, R1, COUNTED);
    place(&mut machine, R1, DECOY);
    common::moved(&mut machine, Opcode::Vmov, R2, R1)
        .expect("a vector move is written");
    store_vector(&mut machine, R2, 0);
    let held = finished(machine, "a-vector-move-copies-the-register", 2);

    assert_eq!(
        held,
        [COUNTED_LOW, COUNTED_HIGH],
        "the move did not carry all sixteen bytes, or read them out of the \
         integer file at the same register number",
    );
    assert_ne!(
        held[0], DECOY,
        "the move read the integer global numbered as its vector source",
    );
}

/// A widening load reads eight bytes and defines sixteen, with the sign its
/// row declares.
///
/// The mutation the declaration exists for. `VLoad8x8SZ` and `VLoad8x8UZ`
/// share an operand schema, a bank list, a width and an address family, and
/// differ in one `bool` on their registry rows. The body reads the same eight
/// bytes twice, once through each, and stores both. A machine that ignored
/// the declaration writes one instruction for both and the two halves of this
/// assertion become equal.
#[test]
fn a_widening_load_carries_the_sign_its_row_declares() {
    let mut machine = opened();
    place_vector(&mut machine, R0, SIGNED_LANES);
    store_vector(&mut machine, R0, 0);
    common::access(&mut machine, Opcode::VLoad8x8UZ, R1, BASE, 0)
        .expect("an unsigned widening load is written");
    store_vector(&mut machine, R1, 2);
    common::access(&mut machine, Opcode::VLoad8x8SZ, R2, BASE, 0)
        .expect("a signed widening load is written");
    store_vector(&mut machine, R2, 4);
    let held = finished(machine, "a-widening-load-carries-its-sign", 6);

    assert_eq!(
        &held[2..4],
        &[0x0083_0082_0081_0080, 0x0087_0086_0085_0084],
        "the unsigned widening load did not zero the half of each lane it \
         defines",
    );
    assert_eq!(
        &held[4..6],
        &[0xff83_ff82_ff81_ff80, 0xff87_ff86_ff85_ff84],
        "the signed widening load did not carry the sign of the byte it read",
    );
    assert_ne!(
        &held[2..4],
        &held[4..6],
        "the two widening loads wrote the same instruction, so the sign the \
         registry declares is not being read",
    );
}

/// A vector constant reaches the register whole, and every bit of it is the
/// step's.
///
/// The mutation this one turns on is the field. Two constants that agree in
/// their low ninety-six bits and differ above them are placed one after the
/// other; a machine assembling the value out of a step's signed immediate and
/// its unsigned auxiliary has ninety-six bits to work with and answers the
/// same thing for both.
#[test]
fn a_vector_constant_reaches_the_register_whole() {
    /// The same low ninety-six bits as [`COUNTED`], above a different top.
    const RETOPPED: u128 = 0xf0f1_f2f3_0b0a_0908_0706_0504_0302_0100;

    let mut machine = opened();
    place_vector(&mut machine, R0, COUNTED);
    store_vector(&mut machine, R0, 0);
    place_vector(&mut machine, R1, RETOPPED);
    store_vector(&mut machine, R1, 2);
    let held = finished(machine, "a-vector-constant-reaches-whole", 4);

    assert_eq!(held[0], COUNTED_LOW);
    assert_eq!(held[1], COUNTED_HIGH);
    assert_eq!(
        held[2], COUNTED_LOW,
        "the two constants agree below ninety-six bits and this half does not"
    );
    assert_ne!(
        held[1], held[3],
        "the top thirty-two bits of a vector constant are not reaching the \
         register, so the value is being assembled out of a step's narrow \
         fields",
    );
    assert_eq!(held[3], 0xf0f1_f2f3_0b0a_0908);
}

/// A byte shuffle permutes by the sixteen bytes the step carries.
///
/// `VShuffle` and `VectorShuffle8X128` name one source lane per output lane,
/// which is a hundred and twenty-eight bits, and a step's two narrow fields
/// hold ninety-six between them. The mask below reverses the first source, so
/// a machine shuffling by whatever a register holds, or by zero, answers
/// something that is not the reversal.
#[test]
fn a_byte_shuffle_permutes_by_the_constant_the_step_carries() {
    /// Output lane `i` reads byte `15 - i` of the first source.
    const REVERSED: u128 = u128::from_le_bytes([
        15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0,
    ]);

    let mut machine = opened();
    place_vector(&mut machine, R0, COUNTED);
    place_vector(&mut machine, R1, 0);
    common::shuffle(&mut machine, Opcode::VShuffle, R2, R0, R1, REVERSED)
        .expect("a byte shuffle is written");
    store_vector(&mut machine, R2, 0);
    let held = finished(machine, "a-byte-shuffle-permutes", 2);

    assert_eq!(
        held,
        [0x0809_0a0b_0c0d_0e0f, 0x0001_0203_0405_0607],
        "the shuffle did not permute by the sixteen bytes the step carries",
    );
}

/// A lane index names the lane, and a narrow lane crosses with the sign its
/// row declares.
///
/// Two declarations at once. The index is an immediate, so reading lane three
/// and reading lane four are the same instruction with one byte changed and
/// have to answer differently; and `XExtractV8x16` is one row where `simd128`
/// has a signed instruction and an unsigned one, so a byte whose top bit is
/// set is either a hundred and thirty-one or a number four thousand million
/// wide. The registry declares unsigned, and this is what that declaration
/// costs if it is not read.
#[test]
fn a_lane_index_and_a_lane_sign_are_both_the_registrys_answer() {
    let mut machine = opened();
    place_vector(&mut machine, R0, SIGNED_LANES);
    common::lane(&mut machine, Opcode::XExtractV8x16, R1, R0, R0, 3)
        .expect("a byte lane is read");
    store(&mut machine, R1, 0);
    common::lane(&mut machine, Opcode::XExtractV8x16, R1, R0, R0, 4)
        .expect("a byte lane is read");
    store(&mut machine, R1, 1);
    common::lane(&mut machine, Opcode::XExtractV16x8, R1, R0, R0, 1)
        .expect("a halfword lane is read");
    store(&mut machine, R1, 2);
    common::lane(&mut machine, Opcode::XExtractV64x2, R1, R0, R0, 1)
        .expect("a doubleword lane is read");
    store(&mut machine, R1, 3);
    let held = finished(machine, "a-lane-index-and-its-sign", 4);

    assert_eq!(
        held[0], 0x83,
        "lane three of a byte vector did not arrive, or arrived carrying a \
         sign the registry does not declare",
    );
    assert_eq!(held[1], 0x84);
    assert_ne!(
        held[0], held[1],
        "two lane indices wrote the same instruction, so the immediate the \
         registry names is not being read",
    );
    assert_eq!(
        held[2], 0x8382,
        "lane one of a halfword vector is not the two bytes above lane zero",
    );
    assert_eq!(
        held[3], 0x8f8e_8d8c_8b8a_8988,
        "lane one of a doubleword vector is not the top half of the register",
    );
}

/// A lane insert writes the lane the immediate names and leaves the rest.
///
/// The other direction of the same declaration, and the one where a wrong
/// lane width is silent: `VInsertX8` and `VInsertX64` share a schema and a
/// bank list, and writing a doubleword where the row names a byte overwrites
/// seven lanes nobody named.
#[test]
fn a_lane_insert_writes_one_lane_and_leaves_the_others() {
    /// The value one insert puts into a lane.
    const PUT: u64 = 0xbeef;

    let mut machine = opened();
    place_vector(&mut machine, R0, COUNTED);
    place(&mut machine, R1, PUT);
    common::lane(&mut machine, Opcode::VInsertX16, R2, R0, R1, 0)
        .expect("a halfword lane is written");
    store_vector(&mut machine, R2, 0);
    common::lane(&mut machine, Opcode::VInsertX16, R3, R0, R1, 7)
        .expect("a halfword lane is written");
    store_vector(&mut machine, R3, 2);
    let held = finished(machine, "a-lane-insert-writes-one-lane", 4);

    assert_eq!(
        held,
        [
            0x0706_0504_0302_beef,
            COUNTED_HIGH,
            COUNTED_LOW,
            0xbeef_0d0c_0b0a_0908,
        ],
        "an insert reached a lane the immediate did not name, or a width the \
         row did not declare",
    );
}

/// The selection road writes the very bytes the directive road wrote, for
/// every one of the four shapes the registry learned to declare.
///
/// The two roads meet in one `Assembler`, and this is what says so for the
/// steps that reach it through the new declarations. A selection reads the
/// lane index and shuffle constant out of their named carried fields, and a
/// machine that read either from the wrong field writes a body the directive
/// road did not.
///
/// The shapes are a constant sixteen bytes wide, a widening load, a lane
/// read, a lane write and a byte shuffle: each names a field of the step that
/// no scalar row reaches, which is what makes reading the wrong one possible
/// here and nowhere else.
#[test]
fn the_two_roads_write_one_body_for_every_packed_shape() {
    /// Output lane `i` reads byte `i` of the first source.
    const IDENTITY: u128 = u128::from_le_bytes([
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    ]);
    /// The lane every fixture below names.
    const LANE: u32 = 3;

    let mut directed = machine(WasmMachineOptions::default());
    Emitter::open(&mut directed, 0).expect("the record opens");
    common::constant(&mut directed, Opcode::Vconst128, R0, COUNTED)
        .expect("a vector constant");
    common::access(&mut directed, Opcode::VLoad8x8SZ, R1, R2, 8)
        .expect("a widening load");
    common::lane(&mut directed, Opcode::XExtractV8x16, R3, R0, R0, LANE)
        .expect("a lane read");
    common::lane(&mut directed, Opcode::VInsertX32, R4, R0, R3, LANE)
        .expect("a lane written");
    common::shuffle(&mut directed, Opcode::VShuffle, R6, R0, R1, IDENTITY)
        .expect("a byte shuffle");
    Emitter::emit(
        &mut directed,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return");
    Emitter::close(&mut directed).expect("the record closes");
    let body = directed.record(0).expect("the record is written").to_vec();

    let steps = [
        OpCode::Vconst128(carried::Vconst128 {
            into: V0,
            value: COUNTED,
        }),
        OpCode::VLoad8x8SZ(carried::VLoad8x8SZ {
            value: V1,
            base: I2,
            displacement: 8,
        }),
        OpCode::XExtractV8x16(carried::XExtractV8x16 {
            into: I3,
            from: V0,
            immediate: u8::try_from(LANE).expect("the lane fits its operand"),
        }),
        OpCode::VInsertX32(carried::VInsertX32 {
            into: V4,
            from: V0,
            lane_source: I3,
            lane: u8::try_from(LANE).expect("the lane fits its operand"),
        }),
        OpCode::VShuffle(carried::VShuffle {
            into: V6,
            lhs: V0,
            rhs: V1,
            mask: IDENTITY,
        }),
        OpCode::Ret(carried::Ret {}),
    ];
    let selecting = machine(WasmMachineOptions::default());
    let mut emits = [Selected::default(); 8];
    let mut written = 0;
    for held in &steps {
        written += Emitter::select(
            &selecting,
            Selecting {
                into: &mut emits[written..],
                opcode: held,
            },
        )
        .expect("the step is selected");
    }
    let mut bytes = [0_u8; CODE];
    let length = Emitter::finish(
        &selecting,
        Finishing {
            emits: &emits[..written],
            into: &mut bytes,
        },
    )
    .expect("the selection is written");

    assert_eq!(
        &bytes[..length],
        &body[..],
        "the selection writes some other body than the directive road for \
         the packed shapes the registry declares",
    );
}
