//! What a file this machine wrote does when it is run.
//!
//! Every other fixture in this crate ends at a decoder. The bytes go out,
//! `polyasm-format` reads them back, and what is asserted is which opcode,
//! which register and which landing the reader saw. That is a strong claim
//! and it has one hole: the emitter and the assertions are the only two
//! parties to it, and neither of them ever performs the instruction. A body
//! whose operands are written in an order the format declares and the guest
//! does not decodes exactly as directed and computes the wrong number.
//!
//! So these fixtures run it. The file is encoded, saved as a `.poly`, loaded
//! the way a runtime loads one, and stepped by `polytime-backend-interpret`,
//! which is a third party to both halves of this crate: it never emits, and
//! the assertions here are numbers worked out by hand from what each
//! directive means rather than read back out of anything.
//!
//! # What only a run says
//!
//! The decoding fixtures beside these are thorough about the wire: an
//! emitter that swapped a store's two registers, or a binary step's two
//! sources, moves a byte to a slot the reader names and one of them fails.
//! Every mutation of that kind is caught twice over.
//!
//! What none of them reaches is the join. A slot assertion holds an emitter
//! against the order the format declares, and stops there; whether a runtime
//! reads that same order, and whether an immediate the format says an opcode
//! carries arrives where the run looks for it, is a claim no byte in this
//! crate can make. That join is where `Xsub64U8` sits: the file spells a
//! decrement of one, every decoding fixture agrees that it does, and the
//! counter does not come down when the body is stepped. These fixtures are
//! the only place in this crate where that shows.

use ::wasm_direct_core::primitive::BigPrimitive;

use ::polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use ::polytime_backend_interpret::{
    Calling, Environment, InterpretBackend, InterpretOptions, Reach,
};
use ::polytime_backend_jit::analysis::Bodies;
use ::polytime_core::{
    Result,
    capability::{Capabilities, Windows},
    machine::Emitter,
    portable::abi::REGISTER_SET_WIDTH,
};
use ::polytime_machine_polyasm::{
    PolyasmMachine, PolyasmMachineOptions, image,
};

/// A machine wide enough for every body these fixtures write.
type Fixture = PolyasmMachine<REGISTER_SET_WIDTH, 4096, 256>;

/// How many registers a run is lent.
///
/// The width the portable ABI names, so a body that is refused for naming a
/// register is refused by the machine rather than by the state it runs
/// against.
const REGISTERS: usize = REGISTER_SET_WIDTH;

/// How many bytes of linear memory a run is lent.
const LINEAR: usize = 4096;

/// Where the guest stack sits inside that memory.
const STACK_BASE: u64 = 2048;

/// How many bytes of stack sit above that base.
const STACK_BYTES: u64 = 1024;

/// The widest single guest access the lent capabilities admit.
const MAX_ACCESS_BYTES: u32 = 8;

/// The address every memory fixture writes to and reads back from.
///
/// Sixty-four, which is inside the lent memory, below the stack base, and
/// aligned for a whole word, so an access there is one the capabilities admit
/// and a refusal at it would be about the instruction rather than the site.
const SITE: i64 = 64;

/// The state one run is lent, and the whole of what it is lent.
#[derive(Clone, Debug)]
struct Lent {
    linear: [u8; LINEAR],
    registers: [u64; REGISTERS],
}

impl Default for Lent {
    fn default() -> Self {
        Self {
            linear: [0; LINEAR],
            registers: [0; REGISTERS],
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

    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        Ok(0)
    }
}

/// Answers a machine that takes no spelling choice it can decline.
fn machine() -> Box<Fixture> {
    Box::new(Fixture::new(PolyasmMachineOptions::plain()))
}

/// How many files this process has saved.
///
/// `name` alone tells two assertions of one run apart and nothing else: two
/// runs of this binary at once, which is what a retried or a parallel
/// measurement is, name the same file for the same assertion. One reads what
/// the other overwrote and a third finds no file at all. The process
/// identifier and this counter together give every write its own name, which
/// is the shape the tools beside this file already carry.
static SAVED: ::std::sync::atomic::AtomicU64 =
    ::std::sync::atomic::AtomicU64::new(0);

/// Saves one file under the extension its loaders name and reads it back.
///
/// The bytes make the trip through the filesystem, so what a run steps is a
/// `.poly` on disk and never a buffer that stayed in this process.
fn saved(bytes: &[u8], name: &str) -> Vec<u8> {
    let path = std::env::temp_dir().join(format!(
        "polytime-machine-polyasm-run-{name}-{}-{}.poly",
        std::process::id(),
        SAVED.fetch_add(1, ::std::sync::atomic::Ordering::Relaxed),
    ));
    std::fs::write(&path, bytes).expect("the file reaches the disk");
    let read = std::fs::read(&path).expect("the file is read back");
    std::fs::remove_file(&path).expect("the file is taken away again");
    read
}

/// Runs one file this machine wrote and answers the state it left.
///
/// The bound is a step ceiling rather than none, so a body whose landing is
/// written wrong stops at a number this fixture names instead of running
/// until something else gives out.
fn ran(machine: &Fixture, name: &str) -> Lent {
    let bytes =
        saved(&image::encode(machine).expect("a file is written"), name);
    let bodies = Bodies::open(&bytes).expect("the file opens as a program");
    let entry = bodies.entry().expect("the file names an entry record");
    let mut lent = Lent::default();
    InterpretBackend::new(InterpretOptions::default())
        .perform::<Lent>(&bodies, Reach::Entered(entry), &mut lent)
        .expect("the file this machine wrote does not run");
    lent
}

/// Answers what one register holds after a run.
fn held(lent: &Lent, register: usize) -> u64 {
    match lent.registers.get(register) {
        Some(value) => *value,
        None => panic!("the fixture names a register outside the lent file"),
    }
}

/// Answers the whole word one address holds after a run.
fn word(lent: &Lent, at: i64) -> u64 {
    let at = usize::try_from(at).expect("the site is a position in memory");
    let bytes = lent
        .linear
        .get(at..at + 8)
        .expect("the site is inside the lent memory");
    let mut held = [0_u8; 8];
    held.copy_from_slice(bytes);
    u64::from_le_bytes(held)
}

/// The two numbers every arithmetic fixture is written from.
const LEFT: u64 = 100;

/// The second of them.
const RIGHT: u64 = 7;

/// A body of arithmetic leaves the numbers its directives mean.
///
/// Worked out by hand from what each opcode names and never read back from
/// anything: a hundred and seven, ninety-three, seven hundred. A machine that
/// spelled a subtraction with its operands the other way round writes a file
/// that decodes as `Xsub64` naming registers one and two, in that order, and
/// leaves minus ninety-three here.
#[test]
fn a_body_of_arithmetic_leaves_the_numbers_its_directives_mean() {
    let mut machine = machine();
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit(
        &mut machine,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            immediate: placed(LEFT),
        }),
    )
    .expect("a constant is placed");
    Emitter::emit(
        &mut machine,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            immediate: placed(RIGHT),
        }),
    )
    .expect("a constant is placed");
    Emitter::emit(
        &mut machine,
        &OpCode::Xadd64(operands::Xadd64 {
            into: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            lhs: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            rhs: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
        }),
    )
    .expect("a sum is written");
    Emitter::emit(
        &mut machine,
        &OpCode::Xsub64(operands::Xsub64 {
            into: Banked {
                register: Register::R4,
                file: IntegerFile,
            },
            lhs: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            rhs: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
        }),
    )
    .expect("a difference is written");
    Emitter::emit(
        &mut machine,
        &OpCode::XMul64(operands::XMul64 {
            into: Banked {
                register: Register::R5,
                file: IntegerFile,
            },
            lhs: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            rhs: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
        }),
    )
    .expect("a product is written");
    Emitter::emit(&mut machine, &OpCode::Ret(operands::Ret {}))
        .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let lent = ran(&machine, "arithmetic");

    assert_eq!(held(&lent, 1), LEFT);
    assert_eq!(held(&lent, 2), RIGHT);
    assert_eq!(held(&lent, 3), 107, "a sum of a hundred and seven");
    assert_eq!(held(&lent, 4), 93, "a difference of ninety-three");
    assert_eq!(held(&lent, 5), 700, "a product of seven hundred");
}

/// The byte one narrow arithmetic step carries.
///
/// Neither zero nor one: zero is what a step whose operand was lost computes
/// with, and one leaves a product and a sum a reader could confuse.
const NARROW: u8 = 5;

/// Answers one constant at the width the row that places it carries.
///
/// These fixtures name their values as the unsigned numbers a register holds
/// and `Xconst64` carries a signed one. The two are the same bits, and saying
/// so is what a conversion is for.
fn placed(value: u64) -> i64 {
    value.cast_signed()
}

/// A body of narrow arithmetic reaches its operand and does not read zero.
///
/// The claim decoding cannot make. A one-byte operand is decoded into the
/// step's own immediate and a four-byte one into the auxiliary word, and both
/// fields survive a round trip through the encoder and the decoder whichever
/// of them was written. A reader that looked in the wrong one for a `U8` step
/// finds the zero nothing wrote there, computes a subtraction by nothing and
/// a sum of nothing, and leaves a register holding exactly what it started
/// with. Only performing the step tells that apart, which is why the numbers
/// below are worked out by hand from what each opcode means.
///
/// The signed form is here beside the unsigned one because they are decoded
/// by different arms into the same field, and a reader that fixed one and not
/// the other would still answer zero for half the family.
#[test]
fn a_body_of_narrow_arithmetic_reaches_the_byte_its_opcode_carries() {
    let mut machine = machine();
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit(
        &mut machine,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            immediate: placed(LEFT),
        }),
    )
    .expect("a constant is placed");
    Emitter::emit(
        &mut machine,
        &OpCode::Xsub64U8(operands::Xsub64U8 {
            into: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            from: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            immediate: NARROW,
        }),
    )
    .expect("a narrow difference is written");
    Emitter::emit(
        &mut machine,
        &OpCode::Xadd64U8(operands::Xadd64U8 {
            into: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            from: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            immediate: NARROW,
        }),
    )
    .expect("a narrow sum is written");
    Emitter::emit(
        &mut machine,
        &OpCode::Xmul64S8(operands::Xmul64S8 {
            into: Banked {
                register: Register::R4,
                file: IntegerFile,
            },
            from: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            immediate: NARROW.cast_signed(),
        }),
    )
    .expect("a narrow product is written");
    Emitter::emit(
        &mut machine,
        &OpCode::Xadd64U32(operands::Xadd64U32 {
            into: Banked {
                register: Register::R5,
                file: IntegerFile,
            },
            from: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            immediate: u32::from(NARROW),
        }),
    )
    .expect("a wide-field sum is written");
    Emitter::emit(&mut machine, &OpCode::Ret(operands::Ret {}))
        .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let lent = ran(&machine, "narrow-arithmetic");

    assert_eq!(held(&lent, 1), LEFT);
    assert_ne!(
        held(&lent, 2),
        LEFT,
        "a one-byte difference left its register where it found it, so the \
         operand the opcode carries was read out of a field nothing wrote",
    );
    assert_eq!(held(&lent, 2), 95, "a difference of ninety-five");
    assert_eq!(held(&lent, 3), 105, "a sum of a hundred and five");
    assert_eq!(held(&lent, 4), 500, "a product of five hundred");
    assert_eq!(
        held(&lent, 5),
        105,
        "a four-byte operand keeps its own field, and a reader repaired for \
         the one-byte shapes moved this one with it",
    );
}

/// A store puts the value at the address and never the address at the value.
///
/// The claim decoding cannot make. `emit_store` takes the value first and
/// PolyASM spells the address first, so the two swap on the way to the wire,
/// and a decoder reading them back into the two slots agrees with an emitter
/// that swapped them the wrong way. Reading the word out of memory at the
/// site the directive named is what tells the two apart, and loading it back
/// into a third register says the load reads the same pairing.
#[test]
fn a_store_puts_the_value_at_the_address_and_a_load_reads_it_back() {
    let mut machine = machine();
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit(
        &mut machine,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            immediate: placed(LEFT),
        }),
    )
    .expect("a value is placed");
    Emitter::emit(
        &mut machine,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            immediate: SITE,
        }),
    )
    .expect("an address is placed");
    Emitter::emit(
        &mut machine,
        &OpCode::XStore64LeO32(operands::XStore64LeO32 {
            value: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            base: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            displacement: 0,
        }),
    )
    .expect("a store is written");
    Emitter::emit(
        &mut machine,
        &OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
            value: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            base: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            displacement: 0,
        }),
    )
    .expect("a load is written");
    Emitter::emit(&mut machine, &OpCode::Ret(operands::Ret {}))
        .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let lent = ran(&machine, "memory");

    assert_eq!(
        word(&lent, SITE),
        LEFT,
        "the value never reached the address the directive named"
    );
    assert_eq!(
        held(&lent, 3),
        LEFT,
        "the load read something other than what the store left"
    );
    assert_eq!(held(&lent, 2), u64::try_from(SITE).expect("a number"));
}

/// How many times the counting fixture goes round.
const TRIPS: u64 = 5;

/// The step the counting fixture's landing is marked at.
///
/// Three, because three constants are placed before it and a landing names
/// the step it stands in front of. Naming it once is what keeps the mark and
/// the branch that reaches it from drifting apart.
const LANDING: u32 = 3;

/// A branch that lands behind itself goes round the number of times its
/// counter says.
///
/// A landing written one step off decodes as a landing and runs a different
/// number of laps, which nothing that reads the file can see. The counter
/// starts at five and the accumulator ends at fifteen, both worked out here
/// rather than read back.
#[test]
fn a_backward_branch_goes_round_the_number_of_times_its_counter_says() {
    let mut machine = machine();
    Emitter::open(&mut machine, 0).expect("a record opened");
    Emitter::emit(
        &mut machine,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            immediate: placed(TRIPS),
        }),
    )
    .expect("a counter is placed");
    Emitter::emit(
        &mut machine,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            immediate: 0,
        }),
    )
    .expect("an accumulator is placed");
    Emitter::emit(
        &mut machine,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            immediate: 1,
        }),
    )
    .expect("a step of one is placed");
    Emitter::emit_label(
        &mut machine,
        ::polytime_core::machine::Labeled { step: LANDING },
    )
    .expect("a landing is marked");
    Emitter::emit(
        &mut machine,
        &OpCode::Xadd64(operands::Xadd64 {
            into: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            lhs: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            rhs: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
        }),
    )
    .expect("the counter is accumulated");
    Emitter::emit(
        &mut machine,
        &OpCode::Xsub64(operands::Xsub64 {
            into: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            lhs: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            rhs: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
        }),
    )
    .expect("the counter is decremented");
    Emitter::emit(
        &mut machine,
        &OpCode::BrIf(operands::BrIf {
            condition: Banked {
                register: Register::R1,
                file: IntegerFile,
            },
            target: LANDING,
        }),
    )
    .expect("a branch is written");
    Emitter::emit(&mut machine, &OpCode::Ret(operands::Ret {}))
        .expect("a return is written");
    Emitter::close(&mut machine).expect("a record closed");

    let lent = ran(&machine, "counting");

    assert_eq!(held(&lent, 1), 0, "the counter never reached zero");
    assert_eq!(
        held(&lent, 2),
        15,
        "five, four, three, two and one sum to fifteen, so a landing one \
         step off ran a different number of laps"
    );
}
