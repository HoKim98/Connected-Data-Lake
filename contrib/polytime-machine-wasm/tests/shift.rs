//! Where a packed shift keeps its amount, run on a WebAssembly engine.
//!
//! # The slot that is not a register
//!
//! Six opcodes in the registry carry their shift amount in the step's third
//! register slot: `Xshl32U6` and its five kin, whose schema
//! [`::polyasm_format::bank::Banks`] declares as naming *two* registers. The
//! third slot holds a six-bit number and no register at all, which is exactly
//! the trap the slot is shaped like. Reading it as a register makes a shift
//! by three read whatever register three happens to hold, and the resulting
//! module is valid: `i64.shl` takes its amount off the stack and does not
//! care where the stack got it.
//!
//! This machine did something quieter than reading it wrongly. It refused all
//! six, twice over: the table mapping opcodes to WebAssembly instructions
//! named `Xshl64` and not `Xshl64U6`, and the selection road's dispatch
//! listed the schemas it folds an immediate out of and left this one off. So
//! a constant shift, which is what the LLVM frontend emits for every shift by
//! a literal, could not be lowered to WebAssembly at all, and the refusal
//! read as though the target lacked something. WebAssembly has `i64.shl`.
//!
//! # Why these fixtures run rather than validate
//!
//! `wasm-validate` cannot tell a shift by seven from a shift by three. Both
//! are `i64.const` followed by `i64.shl` and both are valid modules. Only
//! running one answers which number went in, so every fixture below hands its
//! module to `wasmtime` and reads the register the record answered through.

use std::{io::Write, process::Command};

use ::polyasm_format::{
    bank::IntegerFile,
    executable::Opcode,
    operands::{OpCode, carried},
    register::{Banked, Register},
};
use ::polytime_core::machine::{Emitter, Finishing, Selecting};
use ::polytime_machine_wasm::{Selected, WasmMachine, WasmMachineOptions};

mod common;

/// How wide a register file these fixtures direct.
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

/// The validator this crate's emitted bytes are checked against.
const VALIDATOR: &str = "wasm-validate";

/// The register a fixture's shift writes, which is the one a record answers
/// through.
const INTO: Register = Register::R0;

/// The register a fixture's shift reads.
const FROM: Register = Register::R1;

/// The value every fixture shifts.
///
/// One bit, low, and signed when read as a word: a left shift moves it to a
/// place that says how far it went, and a right shift of the sign-extended
/// form separates the arithmetic spelling from the logical one.
const PLANTED: u128 = 1;

/// The amount every fixture shifts by.
///
/// Seven, and it matters that it is neither [`INTO`] nor [`FROM`] nor the
/// slot's own index: a machine reading the slot as a register would shift by
/// whatever register seven holds, which in these bodies is nothing at all.
const AMOUNT: u8 = 7;

/// Directs one packed shift through the method its own row carries.
///
/// Six rows and six methods, named apart rather than reached through a tag:
/// the whole point of the row being the method is that a walk asking for
/// `Xshl64U6` cannot arrive at `Xshl64`'s lowering, so a fixture that wants
/// to ask each of the six has to name each of the six.
fn shifted(machine: &mut Fixture, opcode: Opcode, by: u8) {
    let into = Banked {
        register: INTO,
        file: IntegerFile,
    };
    let from = Banked {
        register: FROM,
        file: IntegerFile,
    };
    let written =
        match opcode {
            Opcode::Xshl32U6 => Emitter::emit(
                machine,
                &::polyasm_format::operands::OpCode::Xshl32U6(
                    carried::Xshl32U6 { into, from, by },
                ),
            ),
            Opcode::Xshl64U6 => Emitter::emit(
                machine,
                &::polyasm_format::operands::OpCode::Xshl64U6(
                    carried::Xshl64U6 { into, from, by },
                ),
            ),
            Opcode::Xshr32SU6 => Emitter::emit(
                machine,
                &::polyasm_format::operands::OpCode::Xshr32SU6(
                    carried::Xshr32SU6 { into, from, by },
                ),
            ),
            Opcode::Xshr64SU6 => Emitter::emit(
                machine,
                &::polyasm_format::operands::OpCode::Xshr64SU6(
                    carried::Xshr64SU6 { into, from, by },
                ),
            ),
            Opcode::Xshr32UU6 => Emitter::emit(
                machine,
                &::polyasm_format::operands::OpCode::Xshr32UU6(
                    carried::Xshr32UU6 { into, from, by },
                ),
            ),
            Opcode::Xshr64UU6 => Emitter::emit(
                machine,
                &::polyasm_format::operands::OpCode::Xshr64UU6(
                    carried::Xshr64UU6 { into, from, by },
                ),
            ),
            other => {
                panic!("{other:?} packs no shift amount in its third slot")
            }
        };
    written.unwrap_or_else(|error| panic!("{opcode:?} is refused: {error}"));
}

/// Places the word a fixture shifts, through the row that carries it.
///
/// `Xconst64` names its value as a signed word, so a planted pattern whose
/// top bit is set crosses as the negative number those bits are and reaches
/// the same `i64.const` the whole-width value would have.
fn planting(machine: &mut Fixture, value: u128) {
    let held = u64::try_from(value).expect("the planted word is a register");
    Emitter::emit(
        machine,
        &::polyasm_format::operands::OpCode::Xconst64(carried::Xconst64 {
            into: Banked {
                register: FROM,
                file: IntegerFile,
            },
            immediate: held.cast_signed(),
        }),
    )
    .expect("the planted word");
}

/// Writes one module out and refuses anything the format does not accept.
fn validated(machine: &Fixture, name: &str) -> Vec<u8> {
    let mut bytes = [0_u8; MODULE];
    let written = machine.module(&mut bytes).expect("a module is written");
    let module = bytes[..written].to_vec();
    let mut path = std::env::temp_dir();
    path.push(format!("polytime-machine-wasm-shift-{name}.wasm"));
    let mut file = std::fs::File::create(&path).expect("a module is opened");
    file.write_all(&module).expect("a module is saved");
    drop(file);
    let answer =
        Command::new(VALIDATOR)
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

/// Runs one emitted module on a WebAssembly engine and answers what it left.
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

/// Answers what one packed shift of [`PLANTED`] leaves in the answer
/// register, through the road a directive stream takes.
fn directed(opcode: Opcode, planted: u128, amount: u8, name: &str) -> u64 {
    let mut machine = Fixture::new(WasmMachineOptions::wasm32());
    Emitter::open(&mut machine, 0).expect("a record opened");
    planting(&mut machine, planted);
    shifted(&mut machine, opcode, amount);
    Emitter::emit(
        &mut machine,
        &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
    )
    .expect("a return");
    Emitter::close(&mut machine).expect("the record closed");
    ran(&validated(&machine, name), name)
}

/// Answers the body the selection road writes for one packed shift.
fn selected(opcode: Opcode, planted: u128, amount: u8) -> Vec<u8> {
    let machine = Fixture::new(WasmMachineOptions::wasm32());
    let into = Banked {
        register: INTO,
        file: IntegerFile,
    };
    let from = Banked {
        register: FROM,
        file: IntegerFile,
    };
    let shift = match opcode {
        Opcode::Xshl32U6 => OpCode::Xshl32U6(carried::Xshl32U6 {
            into,
            from,
            by: amount,
        }),
        Opcode::Xshl64U6 => OpCode::Xshl64U6(carried::Xshl64U6 {
            into,
            from,
            by: amount,
        }),
        Opcode::Xshr32SU6 => OpCode::Xshr32SU6(carried::Xshr32SU6 {
            into,
            from,
            by: amount,
        }),
        Opcode::Xshr64SU6 => OpCode::Xshr64SU6(carried::Xshr64SU6 {
            into,
            from,
            by: amount,
        }),
        Opcode::Xshr32UU6 => OpCode::Xshr32UU6(carried::Xshr32UU6 {
            into,
            from,
            by: amount,
        }),
        Opcode::Xshr64UU6 => OpCode::Xshr64UU6(carried::Xshr64UU6 {
            into,
            from,
            by: amount,
        }),
        other => panic!("{other:?} packs no shift amount in its third slot"),
    };
    let steps = [
        OpCode::Xconst64(carried::Xconst64 {
            into: from,
            immediate: i64::try_from(planted).expect("the word fits"),
        }),
        shift,
        OpCode::Ret(carried::Ret {}),
    ];
    let mut emits = [Selected::default(); 8];
    let mut written = 0;
    for held in &steps {
        written += Emitter::select(
            &machine,
            Selecting {
                into: &mut emits[written..],
                opcode: held,
            },
        )
        .unwrap_or_else(|error| panic!("{opcode:?} is not selected: {error}"));
    }
    let mut bytes = [0_u8; CODE];
    let length = Emitter::finish(
        &machine,
        Finishing {
            emits: &emits[..written],
            into: &mut bytes,
        },
    )
    .unwrap_or_else(|error| panic!("{opcode:?} is not written: {error}"));
    bytes[..length].to_vec()
}

/// A left shift by a packed amount runs and answers the amount it is given.
///
/// The claim the refusal denied. WebAssembly has `i64.shl`, and a shift of
/// one by seven is a hundred and twenty-eight in any engine that runs it.
#[test]
fn a_packed_left_shift_runs_and_moves_the_bit_as_far_as_the_slot_said() {
    assert_eq!(
        directed(Opcode::Xshl64U6, PLANTED, AMOUNT, "left-wide"),
        1 << AMOUNT,
        "a left shift by the seven the third slot held answered somewhere \
         else",
    );
    assert_eq!(
        directed(Opcode::Xshl32U6, PLANTED, AMOUNT, "left-narrow"),
        1 << AMOUNT,
        "a thirty-two-bit left shift by seven answered somewhere else",
    );
}

/// The answer follows the amount, so the amount is what is being read.
///
/// A machine that folded some other field would pass the fixture above for
/// one amount and fail here, because nothing else about these bodies differs.
#[test]
fn changing_only_the_amount_moves_the_answer_and_nothing_else() {
    let mut seen = Vec::new();
    for amount in [1_u8, 2, 5, AMOUNT, 31] {
        let answered = directed(
            Opcode::Xshl64U6,
            PLANTED,
            amount,
            &format!("left-by-{amount}"),
        );
        assert_eq!(
            answered,
            1 << amount,
            "a left shift by {amount} answered {answered}",
        );
        assert!(
            !seen.contains(&answered),
            "two different amounts answered the same word",
        );
        seen.push(answered);
    }
}

/// The arithmetic right shift and the logical one are different instructions
/// and answer differently.
///
/// The fault a table with one wrong row would produce. Both are valid,
/// both run, and they differ only where the sign bit is set, which is why the
/// planted word here has it set and the fixtures above do not.
#[test]
fn a_packed_right_shift_reads_the_sign_its_opcode_named() {
    let signed = directed(
        Opcode::Xshr64SU6,
        u128::from(u64::MAX),
        AMOUNT,
        "right-signed",
    );
    let unsigned = directed(
        Opcode::Xshr64UU6,
        u128::from(u64::MAX),
        AMOUNT,
        "right-unsigned",
    );
    assert_eq!(
        signed,
        u64::MAX,
        "an arithmetic right shift of every bit set answers every bit set, \
         and this answered {signed:#x}",
    );
    assert_eq!(
        unsigned,
        u64::MAX >> AMOUNT,
        "a logical right shift of every bit set clears the top seven, and \
         this answered {unsigned:#x}",
    );
    assert_ne!(
        signed, unsigned,
        "the two right shifts answered alike, so the sign is not reaching \
         the instruction",
    );
}

/// The road the design names writes the same body the road a backend walks
/// does.
///
/// The two reach the shift by different dispatches, so a mend to one of them
/// leaves the other where it stands. This is what holds them together: the
/// selection road reads the amount out of the third slot and the directive
/// road is handed it, and the bytes that come out are the same bytes.
#[test]
fn a_selection_writes_the_body_the_directive_road_wrote_for_the_same_shift() {
    for opcode in [
        Opcode::Xshl32U6,
        Opcode::Xshl64U6,
        Opcode::Xshr32SU6,
        Opcode::Xshr64SU6,
        Opcode::Xshr32UU6,
        Opcode::Xshr64UU6,
    ] {
        let mut machine = Fixture::new(WasmMachineOptions::wasm32());
        Emitter::open(&mut machine, 0).expect("a record opened");
        planting(&mut machine, PLANTED);
        shifted(&mut machine, opcode, AMOUNT);
        Emitter::emit(
            &mut machine,
            &::polyasm_format::operands::OpCode::Ret(carried::Ret {}),
        )
        .expect("a return");
        Emitter::close(&mut machine).expect("the record closed");
        let directed = machine.record(0).expect("the record is written");

        assert_eq!(
            selected(opcode, PLANTED, AMOUNT),
            directed.to_vec(),
            "{opcode:?} came out differently on the two roads, so one of \
             them is reading the amount from somewhere the other is not",
        );
    }
}
