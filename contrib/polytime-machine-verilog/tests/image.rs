//! What the design runs is what a PolyASM image off disk carries.
//!
//! The fixtures beside this file check the design against the host machine and
//! against a Verilog front end. These check the road the bodies travel to get
//! there: every record is assembled as canonical PolyASM frames, encoded into
//! a `.poly` container, written to a file, read back, decoded, and only then
//! handed to the design. So a body the design answers about is a body the
//! format can carry, and a frame this fixture spells wrongly is refused by the
//! codec here instead of running as some other instruction.
//!
//! Nothing here names the host machine, which is what lets these assertions
//! stand on the format and the design alone. No assertion reads a clock.

#![feature(const_trait_impl)]

use wasm_direct_core::primitive::{Primitive, ShortPrimitive};

use polyasm_format::{board::InstructionClass, executable::instructions};
use polytime_machine_verilog::{
    Environment, VerilogMachine, VerilogMachineOptions,
};

mod fixture;

use fixture::{PASSES, WORD, program};

/// How much room an emitted design is given.
const OBJECT_BYTES: usize = 1 << 20;

/// How wide a register file the design under test carries.
const REGISTERS: usize = 8;

/// The byte a copying record's source is filled with.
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

/// Every record the image carries is one the frame reader accepts.
///
/// The codec verifies the frames on the way in, so this is the assertion that
/// what comes back out is still framed: each body's window is walked to its
/// exact end and the advances sum to the code size the function declares.
#[test]
fn every_body_the_image_carries_is_framed_to_its_own_end() {
    let program = program();
    assert!(!program.named().is_empty(), "the image holds records");
    for (body, named) in program.bodies().iter().zip(program.named()) {
        let ::polytime_machine_verilog::machine::Body {
            offset: start,
            length,
            code_size: size,
        } = *body;
        let window = program
            .code()
            .get(start.to_usize()..start.to_usize() + length.to_usize())
            .expect("a body stands inside the image");
        let mut counted = 0_u32;
        for frame in
            instructions(window, size).expect("the body reads as frames")
        {
            counted += u32::from(frame.advance());
        }
        assert_eq!(
            counted, size,
            "the advances of {} sum to the code size its function declares",
            named.name
        );
    }
}

/// Every record the image carries runs on the design and answers one.
///
/// Each fixture ends by placing one in the register a return answers from, so
/// a record answering anything else runs a body other than the one this
/// fixture builds.
#[test]
fn every_record_the_image_carries_runs_and_answers_what_it_places() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    linear[..4096].fill(FILLER);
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
    for (record, named) in program.named().iter().enumerate() {
        let record =
            u32::try_from_usize(record).expect("the record numbers fit");
        assert_eq!(
            design.enter(record).expect("the record runs"),
            1,
            "{}",
            named.name
        );
    }
}

/// A copying record moves the bytes it names and leaves the rest alone.
///
/// The assertion the cycle counters beside it cannot make. A design charging
/// the right number of port accesses for a body that copied nothing charges
/// the right number, and only reading the destination tells the two apart.
#[test]
fn a_copying_record_moves_the_bytes_it_names_and_nothing_beside_them() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    linear[..4096].fill(FILLER);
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
    let record = program
        .record("copy-one-cache-line")
        .expect("the record is there");
    assert_eq!(design.enter(record).expect("the record runs"), 1);

    let destination = usize::try_from(fixture::DESTINATION)
        .expect("the destination is an offset into memory");
    let copied = 8 * WORD.to_usize();
    assert!(
        design.linear()[destination..destination + copied]
            .iter()
            .all(|byte| *byte == FILLER),
        "a cache line of the filled head of memory reaches the destination"
    );
    assert!(
        design.linear()[destination + copied..destination + copied + copied]
            .iter()
            .all(|byte| *byte == 0),
        "nothing past the bytes the record names is written"
    );
}

/// A record that fills storage writes zeroes and reads nothing.
#[test]
fn a_filling_record_writes_the_words_it_names_and_reads_none() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    linear.fill(FILLER);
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
    let record = program
        .record("allocate-one-page-zeroed")
        .expect("the record is there");
    assert_eq!(design.enter(record).expect("the record runs"), 1);

    let destination = usize::try_from(fixture::DESTINATION)
        .expect("the destination is an offset into memory");
    let page = 512 * WORD.to_usize();
    assert!(
        design.linear()[destination..destination + page]
            .iter()
            .all(|byte| *byte == 0),
        "a page of storage the record fills reads as zero"
    );
    assert_eq!(
        design.linear()[destination + page],
        FILLER,
        "the byte after the page the record names keeps what it held"
    );
}

/// A record with no store leaves every byte of memory as it found it.
#[test]
fn a_record_that_stores_nothing_leaves_every_byte_of_memory_alone() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    linear[..4096].fill(FILLER);
    let untouched = linear.clone();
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
    let record = program
        .record("allocate-one-page-uninitialized")
        .expect("the record is there");
    assert_eq!(design.enter(record).expect("the record runs"), 1);
    assert_eq!(design.linear(), untouched.as_slice());
}

/// A record that loops a thousand times retires a thousand passes' worth.
///
/// The counted difference and never a ratio, because a body whose loop runs
/// once and whose counter lies answers a ratio of one just as well. One pass
/// of a copy over one word is seven instructions: the cursor reset, a load, a
/// store, the cursor bump, the inner transfer, the pass bump and the outer
/// transfer. So the difference between one pass and [`PASSES`] is exactly the
/// passes between them times seven.
#[test]
fn a_record_that_loops_retires_one_pass_of_instructions_for_each_pass() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    linear[..4096].fill(FILLER);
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

    let once = program
        .record("copy-one-word")
        .expect("the record is there");
    design.enter(once).expect("the record runs");
    let single = design.retired();

    let many = program
        .record("copy-one-word-in-loop")
        .expect("the record is there");
    design.enter(many).expect("the record runs");
    let repeated = design.retired();

    assert_eq!(
        repeated - single,
        7 * (PASSES - 1),
        "one pass of a copy over one word is a cursor reset, a load, a store, \
         a cursor bump, an inner transfer, a pass bump and an outer transfer"
    );
}

/// The port accesses and calls each record makes are what its board charges.
///
/// The counts the fixtures carry are read off the bodies and never off the
/// design, so this is where the two meet. A design charging for an access it
/// did not make, or a fixture claiming one the body does not, fails here.
#[test]
fn what_each_record_costs_is_what_the_body_it_carries_names() {
    let program = program();
    let zynq = ::polyasm_format::board::XILINX_ZYNQ_7000_AT_100_MHZ;
    let agilex = ::polyasm_format::board::INTEL_AGILEX_AT_300_MHZ;
    let memory_difference = u64::from(
        agilex.cycles(InstructionClass::Memory)
            - zynq.cycles(InstructionClass::Memory),
    );
    let call_difference = u64::from(
        agilex.cycles(InstructionClass::Call)
            - zynq.cycles(InstructionClass::Call),
    );
    let control_difference = u64::from(
        agilex.cycles(InstructionClass::Control)
            - zynq.cycles(InstructionClass::Control),
    );
    for named in program.named() {
        let quick = cost(&program, named.name, options());
        let mut target = options();
        target.target = agilex.target().into();
        let slow = cost(&program, named.name, target);
        let calls = u64::from(named.name == "time-sleep-raw-call");
        assert_eq!(
            slow - quick,
            memory_difference * named.accesses
                + control_difference * named.taken
                + call_difference * calls,
            "{}",
            named.name
        );
    }
}

/// Answers what one record cost the design under the options given.
fn cost(
    program: &fixture::Program,
    name: &str,
    options: VerilogMachineOptions,
) -> u64 {
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    linear[..4096].fill(FILLER);
    let mut design = VerilogMachine::<REGISTERS>::new(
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
    design.enter(record).expect("the record runs");
    design.cycles()
}
