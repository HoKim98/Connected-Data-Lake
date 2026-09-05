//! The identity path, exercised on a file this crate itself wrote.
//!
//! The claim under test is the one the design puts the most weight on: a
//! PolyASM frontend and a PolyASM machine at the two ends of one pipeline
//! have nothing to do, and the pairing is a copy where anything else would
//! be a walk. What makes the fixture worth having is that the bytes are
//! produced by the emitting half, saved as a `.poly` on disk, read back as
//! the program they spell by the loader's own decoder, and only then passed
//! through. So the two halves of this crate meet, and the identity is
//! asserted against a file that a linker and an instruction decoder have
//! both accepted.
//!
//! # Three claims, and the third is what holds the other two up
//!
//! [`identity`] copies a container, and the fixtures below assert that the
//! copy is the bytes. That much a memory copy satisfies on its own, so it
//! says nothing about the emitting half.
//!
//! The round trip reaches further: the saved `.poly` is decoded into
//! instructions, those instructions are handed back to a fresh machine one
//! directive at a time, the machine is asked for a file again, and the two
//! files are compared byte for byte. That catches a decode and a re-emission
//! that disagree.
//!
//! It catches nothing that both sides get wrong the same way, and the
//! emitting half stands on both sides of it, so the anchor is the third
//! claim: the file the fixture wrote is read back and its opcodes are named
//! one by one against the directives that are given. An emitter that read
//! an opcode tag as a family would answer `Xconst64` where `FConst64` is
//! directed, and it would answer it on both sides of the round trip alike,
//! which is why the naming is what fails and the byte comparison is what
//! rests on it. Every directive whose spelling turns on its tag is in the
//! body for exactly that reason.

use ::polyasm_format::{
    bank::{Bank, FloatFile, IntegerFile, banks},
    decode_container, decode_sections,
    executable::Opcode,
    immediate::{Immediate, immediate},
    ir::Program,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use ::polytime_core::portable::abi::REGISTER_SET_WIDTH;
use ::polytime_core::portable::{
    decode::{Instruction, Program as Decoded, decode},
    link::{Linkable, link},
};
use ::polytime_core::{
    ir::{Image, LinkedBytes},
    machine::Emitter,
};
use ::polytime_machine_polyasm::{
    PolyasmMachine, PolyasmMachineOptions, identity, image, passes_through,
};

/// A machine wide enough for every body these fixtures write.
type Fixture = PolyasmMachine<REGISTER_SET_WIDTH, 4096, 256>;

/// The instructions [`body`] directs, in the order it directs them.
///
/// Written out here so that a fixture asserting on a file names the
/// directives that are given and never a second reading of what the machine
/// happened to write.
const DIRECTED: [Opcode; 6] = [
    Opcode::Xconst64,
    Opcode::FConst64,
    Opcode::Xmov,
    Opcode::Fmov,
    Opcode::Xadd64,
    Opcode::Ret,
];

/// Answers a machine that takes no spelling choice it can decline.
///
/// The plain policy, so a constant is written as the instruction its tag
/// named and never as the narrowest one that held the value. A round trip
/// under a narrowing policy would compare a re-narrowed spelling with an
/// already narrow one and pass while saying less.
fn plain() -> Box<Fixture> {
    Box::new(Fixture::new(PolyasmMachineOptions::plain()))
}

/// Directs one machine with the body every fixture here is written from.
///
/// One directive of each kind whose spelling once turned on an opcode tag: a
/// constant into the integer file, one into the wide float file, a move in
/// each of the two files, an arithmetic step and a return. Each is now the
/// row's own method, so a family cannot be answered by the wrong bank at all;
/// what the round trip below still has to prove is that the same six rows
/// come back out.
fn body(machine: &mut Fixture) {
    Emitter::open(machine, 0).expect("a record opened");
    Emitter::emit(
        machine,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            immediate: 9,
        }),
    )
    .expect("an integer constant is placed");
    Emitter::emit(
        machine,
        &OpCode::FConst64(operands::FConst64 {
            into: Banked {
                register: Register::R2,
                file: FloatFile,
            },
            immediate: f64::to_bits(1.5).cast_signed(),
        }),
    )
    .expect("a float constant is placed");
    Emitter::emit(
        machine,
        &OpCode::Xmov(operands::Xmov {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            from: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
        }),
    )
    .expect("an integer move is written");
    Emitter::emit(
        machine,
        &OpCode::Fmov(operands::Fmov {
            into: Banked {
                register: Register::R3,
                file: FloatFile,
            },
            from: Banked {
                register: Register::R2,
                file: FloatFile,
            },
        }),
    )
    .expect("a float move is written");
    Emitter::emit(
        machine,
        &OpCode::Xadd64(operands::Xadd64 {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            lhs: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
            rhs: Banked {
                register: Register::R0,
                file: IntegerFile,
            },
        }),
    )
    .expect("a sum is written");
    Emitter::emit(machine, &OpCode::Ret(operands::Ret {}))
        .expect("a return is written");
    Emitter::close(machine).expect("a record closed");
}

/// Answers a file this crate wrote, with one record that computes and
/// returns.
fn written() -> Vec<u8> {
    let mut machine = plain();
    body(&mut machine);
    image::encode(&machine).expect("a file is written")
}

/// Saves one file under the extension its loaders name and reads it back.
///
/// The bytes make the trip through the filesystem so that what the decoder
/// reads is a `.poly` on disk and never a buffer that stayed in this
/// process.
fn saved(bytes: &[u8], name: &str) -> Vec<u8> {
    let path = std::env::temp_dir().join(format!(
        "polytime-machine-polyasm-{name}-{}-{}.poly",
        std::process::id(),
        SAVED.fetch_add(1, ::std::sync::atomic::Ordering::Relaxed),
    ));
    std::fs::write(&path, bytes).expect("the file reaches the disk");
    let read = std::fs::read(&path).expect("the file is read back");
    std::fs::remove_file(&path).expect("the file is taken away again");
    read
}

/// How many files this process has saved.
///
/// `name` alone tells two assertions of one run apart and nothing else: two
/// runs of this binary at once, which is what a retried or a parallel
/// measurement is, name the same file for the same assertion. One reads what
/// the other overwrote and a third finds no file at all. The process
/// identifier and this counter together give every write its own name.
static SAVED: ::std::sync::atomic::AtomicU64 =
    ::std::sync::atomic::AtomicU64::new(0);

/// Where a heap this image never names would end.
///
/// Absent, and absence is what these fixtures mean: a body here addresses the
/// memory the header declares and asks the linker for no boundary above it.
const NAMES_NO_HEAP: Option<u64> = None;

/// Loads one container the way the runtime loads one.
///
/// Four steps and no shortcut: the envelope, the section table, the linker
/// and the instruction decoder. Anything the emitting half got wrong about a
/// frame, a relocation or a header is a refusal in one of them.
fn loaded(bytes: &[u8]) -> Decoded {
    let view = decode_container(bytes).expect("the bytes are a container");
    let header = view.header();
    let sections =
        decode_sections(view.payload()).expect("the payload has sections");
    let linked = link(Linkable {
        sections: &sections,
        header,
        heap_end: NAMES_NO_HEAP,
    })
    .expect("the image links");
    decode(&linked.functions).expect("the image decodes")
}

/// Directs one machine with one instruction a decoder read off the file.
///
/// Each row the decoder answers is directed by that row's own method, so the
/// machine makes the same spelling decision it made the first time from the
/// same input and no tag crosses back into it. An opcode outside the body
/// this fixture writes is a decoder answering something the emitter never
/// wrote, which fails here by name.
fn direct(machine: &mut Fixture, step: &Instruction) {
    let opcode = match step.opcode {
        Opcode::Xconst64 => OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: step.regs[0]
                    .expect("the integer constant names its result"),
                file: IntegerFile,
            },
            immediate: step.immediate,
        }),
        Opcode::FConst64 => OpCode::FConst64(operands::FConst64 {
            into: Banked {
                register: step.regs[0]
                    .expect("the float constant names its result"),
                file: FloatFile,
            },
            immediate: step.immediate,
        }),
        Opcode::Xmov => OpCode::Xmov(operands::Xmov {
            into: Banked {
                register: step.regs[0]
                    .expect("the integer move names its result"),
                file: IntegerFile,
            },
            from: Banked {
                register: step.regs[1]
                    .expect("the integer move names its source"),
                file: IntegerFile,
            },
        }),
        Opcode::Fmov => OpCode::Fmov(operands::Fmov {
            into: Banked {
                register: step.regs[0]
                    .expect("the float move names its result"),
                file: FloatFile,
            },
            from: Banked {
                register: step.regs[1]
                    .expect("the float move names its source"),
                file: FloatFile,
            },
        }),
        Opcode::Xadd64 => OpCode::Xadd64(operands::Xadd64 {
            into: Banked {
                register: step.regs[0].expect("the sum names its result"),
                file: IntegerFile,
            },
            lhs: Banked {
                register: step.regs[1].expect("the sum names its left source"),
                file: IntegerFile,
            },
            rhs: Banked {
                register: step.regs[2].expect("the sum names its right source"),
                file: IntegerFile,
            },
        }),
        Opcode::Ret => OpCode::Ret(operands::Ret {}),
        other => panic!("this fixture writes no {other:?}"),
    };
    Emitter::emit(machine, &opcode)
        .expect("the directive the file spells is one this machine writes");
}

/// Answers every instruction one record decoded to.
fn steps(program: &Decoded, record: u32) -> &[Instruction] {
    let (_, body) = program
        .body_of(record)
        .expect("the image defines that record");
    body
}

/// Answers every opcode one decoded file holds for its only record.
fn named(program: &Decoded) -> Vec<Opcode> {
    steps(program, 0).iter().map(|step| step.opcode).collect()
}

/// Answers the file a fresh machine writes when the decoded one drives it.
fn reemitted(program: &Decoded) -> Vec<u8> {
    let mut machine = plain();
    let records: Vec<u32> = program.records().collect();
    for record in records {
        Emitter::open(&mut machine, record).expect("a record opened");
        for step in steps(program, record) {
            direct(&mut machine, step);
        }
        Emitter::close(&mut machine).expect("a record closed");
    }
    image::encode(&machine).expect("a file is written")
}

/// A program that still has its container passes through byte for byte.
#[test]
fn a_program_that_still_has_its_container_passes_through_unchanged() {
    let bytes = written();
    let program = Image::try_linked(LinkedBytes {
        bytes: bytes.clone(),
        heap_end: None,
    })
    .expect("the file is a program");

    assert!(passes_through(&program));
    let mut into = vec![0_u8; bytes.len()];
    let written = identity(&program, &mut into).expect("the bytes copied");

    assert_eq!(written, bytes.len());
    assert_eq!(into, bytes);
}

/// The pass-through reads no record and spells no instruction.
///
/// Asserted by giving it a buffer exactly the size of the container: a walk
/// would have to re-encode, and a re-encoding that landed on the same length
/// by accident would still not land on the same bytes, which the fixture
/// above already checks. What this one adds is that the program's own record
/// count is never consulted, because the copy is the whole of the work.
#[test]
fn a_pass_through_answers_the_length_of_the_container_and_no_more() {
    let bytes = written();
    let program = Image::try_linked(LinkedBytes {
        bytes: bytes.clone(),
        heap_end: None,
    })
    .expect("the file is a program");
    let mut into = vec![0_u8; bytes.len() + 64];

    assert_eq!(
        identity(&program, &mut into).expect("the bytes copied"),
        bytes.len()
    );
    assert!(into[bytes.len()..].iter().all(|byte| *byte == 0));
}

/// A program with no container is refused rather than quietly walked.
///
/// The unit type is the program that carries nothing, and it answers no
/// bytes, which is exactly the state a frontend that built its IR from a
/// syntax tree is in.
#[test]
fn a_program_with_no_container_is_refused() {
    assert!(!passes_through(&()));
    let mut into = [0_u8; 16];
    assert!(identity(&(), &mut into).is_err());
}

/// A container passed through is one a loader still accepts.
///
/// The point of the identity path is that nothing is lost, and the way to
/// say that is to load what came out rather than to compare it with what went
/// in a second time.
#[test]
fn a_container_passed_through_is_still_a_file_that_loads() {
    let bytes = written();
    let program = Image::try_linked(LinkedBytes {
        bytes: bytes.clone(),
        heap_end: None,
    })
    .expect("the file is a program");
    let mut into = vec![0_u8; bytes.len()];
    identity(&program, &mut into).expect("the bytes copied");

    let reloaded = Image::try_linked(LinkedBytes {
        bytes: into,
        heap_end: None,
    })
    .expect("the copy is a program");
    assert_eq!(reloaded.encoded(), Some(bytes.as_slice()));
}

/// The instructions the fixture directed are the instructions the file holds.
///
/// This is the anchor every claim below leans on, and it is the one a round
/// trip cannot make for itself: an emitter that dropped an opcode tag would
/// write the same wrong opcode going out and coming back, so a comparison of
/// the two files would agree while both are wrong. Naming the six opcodes
/// against the six directives is what closes that hole. The body carries a
/// constant and a move in each register file, so a tag read as a family
/// answers `Xconst64` where `FConst64` is directed and `Xmov` where `Fmov`
/// is, with every register number still right.
#[test]
fn the_file_holds_the_instruction_each_directive_named() {
    let program = loaded(&saved(&written(), "directed"));
    let opcodes: Vec<Opcode> =
        steps(&program, 0).iter().map(|step| step.opcode).collect();

    assert_eq!(opcodes, DIRECTED);
}

/// A file decoded and handed back one directive at a time is written again
/// byte for byte.
///
/// This is the claim the pass-through fixtures above cannot make. A memory
/// copy satisfies them; only a machine that spelled every directive the way
/// the file spells it satisfies this one. The opcodes of both files are
/// named against the directives as well, so the comparison stands on what
/// the fixture asked for and never on the two halves agreeing with each
/// other.
#[test]
fn a_file_decoded_and_re_emitted_is_the_same_file() {
    let original = saved(&written(), "roundtrip");
    let program = loaded(&original);
    let again = reemitted(&program);

    assert_eq!(again, original);
    assert_eq!(named(&program), DIRECTED);
    assert_eq!(named(&loaded(&again)), DIRECTED);
}

/// The bits a float constant carries survive the trip through the file.
///
/// The value is read back as the double it is written as, so a constant
/// that reached the integer path and came back narrowed fails here with the
/// number it becomes.
#[test]
fn the_round_trip_keeps_the_bits_a_float_constant_was_given() {
    let original = saved(&written(), "bits");
    let again = reemitted(&loaded(&original));
    let program = loaded(&again);
    let constant = steps(&program, 0)
        .iter()
        .find(|step| step.opcode == Opcode::FConst64)
        .expect("the record holds a wide float constant");

    assert_eq!(constant.regs[0], Some(Register::R2));
    assert_eq!(f64::from_bits(i64::cast_unsigned(constant.immediate)), 1.5);
}

/// What each directive in [`body`] places, and into which file.
///
/// The fixture's own statement of intent, written by hand: the opcode, the
/// bank its registers name, how many slots it names, and how its immediate
/// reaches its width. Nothing here is read from the registry, which is the
/// point of the assertion below, and a table filled in from the registry
/// would agree with the registry whatever either of them said.
const INTENDED: [(Opcode, Option<Bank>, usize, Option<Immediate>); 6] = [
    (
        Opcode::Xconst64,
        Some(Bank::Integer),
        1,
        Some(Immediate::Signed),
    ),
    (
        Opcode::FConst64,
        Some(Bank::Float),
        1,
        Some(Immediate::Unsigned),
    ),
    (Opcode::Xmov, Some(Bank::Integer), 2, None),
    (Opcode::Fmov, Some(Bank::Float), 2, None),
    (Opcode::Xadd64, Some(Bank::Integer), 3, None),
    (Opcode::Ret, None, 0, None),
];

/// The file this crate wrote names the bank each directive placed into.
///
/// The claim the byte comparison cannot make. A round trip compares an
/// emitter against itself: a machine that read an opcode tag as a family
/// writes the wrong instruction on both sides of the trip and the two files
/// match. `FConst64` and `Vconst128` both place one constant into one
/// register and both carry an unsigned immediate, so swapping them leaves
/// every byte assertion in this file satisfied and changes which register
/// file the guest's value lands in.
///
/// What tells them apart is the registry, which answers `floats(1)` for one
/// and `vectors(1)` for the other. So the file is decoded, each opcode is
/// asked what it names, and the answer is held against what the fixture set
/// out to write.
#[test]
fn the_file_names_the_bank_each_directive_placed_into() {
    let program = loaded(&written());
    let held = steps(&program, 0);
    assert_eq!(
        held.len(),
        INTENDED.len(),
        "the file holds a different number of instructions than the fixture \
         directed"
    );

    for (step, (opcode, bank, named, carried)) in held.iter().zip(INTENDED) {
        assert_eq!(
            step.opcode, opcode,
            "the file spells an instruction the fixture did not direct"
        );

        let slots = banks(step.opcode);
        let declared: Vec<Bank> =
            slots.slots().iter().flatten().copied().collect();
        assert_eq!(
            declared.len(),
            named,
            "{opcode:?} names {} registers where the fixture placed {named}",
            declared.len()
        );
        for held_bank in &declared {
            assert_eq!(
                Some(*held_bank),
                bank,
                "{opcode:?} names the {held_bank:?} file where the fixture \
                 placed into {bank:?}, so the value reaches a register file \
                 the directive did not name"
            );
        }

        assert_eq!(
            immediate(step.opcode),
            carried,
            "{opcode:?} carries a different immediate rule than the fixture \
             wrote it under, so a value the guest reads back is filled above \
             its field the other way"
        );
    }
}

/// A slot the registry names no register in carries no register.
///
/// The other half of what the registry answers. `Banks` says which of the
/// six slots hold register numbers, and the ones it leaves empty are not
/// registers at all: a `PackedU6` shift carries its amount in the third slot
/// as a number, and an instruction naming two registers leaves four slots
/// unused. An emitter that wrote a live register number into one of those
/// would hand a decoder a number to read as a register, and every byte
/// assertion in this file would still hold.
#[test]
fn a_slot_the_registry_names_no_register_in_carries_none() {
    let program = loaded(&written());

    for step in steps(&program, 0) {
        let slots = banks(step.opcode);
        for (at, (held, declared)) in
            step.regs.iter().zip(slots.slots()).enumerate()
        {
            if declared.is_none() {
                assert_eq!(
                    *held, None,
                    "{:?} leaves slot {at} naming no register and the file \
                     carries {held:?} there, which a reader that trusted the \
                     slot count would read as a register",
                    step.opcode
                );
            }
        }
    }
}
