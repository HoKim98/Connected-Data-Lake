//! What this frontend lowers, judged by LLVM's own evaluator.
//!
//! `tests/running.rs` beside this one steps the lowered PolyASM and holds the
//! answer against a number worked out in Rust from what the fixture means.
//! That is a real claim and it has one gap: the number and the lowering are
//! both read off the same reading of the `.ll`. A fixture whose IR says
//! something other than what its author believed leaves a Rust expression
//! agreeing with a lowering that agrees with the same misreading.
//!
//! `lli` closes it. The fixture module is handed to LLVM's own interpreter
//! with a driver that calls the function and prints what comes back, so what
//! the IR means is settled by the project that defines the IR, and this tree
//! gets no say in it. The number counted here is how many arguments the two
//! evaluators answer alike on.
//!
//! # Why a driver rather than the module alone
//!
//! `lli` enters a module at `main`, and these fixtures declare no `main`
//! because a frontend fixture is a body and not a program. So one is written
//! here, appended to the fixture text, and it does nothing but call the named
//! function and print the answer. The fixture text is never altered, which is
//! what keeps the two evaluators reading the same module.

#![feature(const_trait_impl)]

use ::std::process::Command;

use ::polyasm_format::{decode_container, decode_sections, ir::Program};
use ::polytime_backend_interpret::{
    Environment, InterpretBackend, Reach, Result,
};
use ::polytime_core::{
    capability::{Capabilities, Windows},
    portable::{abi::REGISTER_SET_WIDTH, link::link},
};
use ::polytime_frontend_llvm::{
    Frontend, LlvmFrontend, options::LlvmFrontendOptions,
};
use ::wasm_direct_core::primitive::Primitive as _;

/// The evaluator that answers what a module means.
///
/// LLVM's own, so a disagreement is between this frontend and the project
/// that defines the language, and never between two readings this tree made.
const EVALUATOR: &str = "lli";

/// A narrow unsigned multiplication and the overflow flag beside it.
const NARROW_UNSIGNED_MULTIPLY: &str =
    include_str!("fixtures/narrow-unsigned-multiply.ll");

/// Every ordering of two halves, answered a bit at a time.
///
/// A half occupies no PolyASM register, so this frontend carries one in the
/// integer file as the sixteen bits it is. That makes an ordering comparison
/// over halves the one floating operation whose operands are not in the
/// floating file, and a lowering that reached for the floating comparison
/// anyway would name integer register numbers in the other file entirely.
const HALF_ORDERING: &str = include_str!("fixtures/half-ordering.ll");

/// Each of the ten classes a half can be in, asked one at a time.
///
/// Every bound a classification reads is a place in the format, and a half
/// puts those places somewhere a single or a double does not. Asking the ten
/// separately is what tells a bound that moved from a bound that vanished:
/// one wrong boundary shows as one wrong bit and never as a wrong answer
/// somewhere else.
const HALF_CLASS: &str = include_str!("fixtures/half-class.ll");

/// The body `fmaximumf16` is, with the halves carried as their bits.
///
/// The shape that stood behind two of this image's stubs: an unordered
/// comparison, an ordered one, a class test for a negative zero, a sign read
/// off the bits, and a join over four arms. It is one fixture because the
/// five only answer together, and a lowering that got any of them wrong
/// answers the other operand at one of the arguments below.
const HALF_MAXIMUM: &str = include_str!("fixtures/half-maximum.ll");

/// A join over two arms that computed in the floating file.
///
/// A phi seated in a register is written by the edges entering its block, and
/// what an edge writes is a move. PolyASM addresses its register files with
/// the same field and the opcode says which one is meant, so a move spelled
/// for the integer file over a value living in the floating one copies the
/// integer register carrying the same number. Both arms here compute
/// something the other cannot have left behind, so an edge that moved in the
/// wrong file answers whatever the integer register held.
const FLOAT_PHI_EDGE: &str = include_str!("fixtures/float-phi-edge.ll");

/// A double built out of an integer's bits, added, and taken apart again.
///
/// The shape `f64::from_bits` and `f64::to_bits` are, and the one place a
/// value crosses between the two register files without a conversion. Both
/// ends are integers, so the two evaluators are compared on bits and not on
/// two roundings.
const FLOAT_THROUGH_BITS: &str =
    include_str!("fixtures/float-through-bits.ll");

/// Four folded constants, one per arithmetic spelling that carries one.
const IMMEDIATES: &str = include_str!("fixtures/immediates.ll");

/// A struct holding a struct, built and taken apart a field at a time.
const NESTED_AGGREGATE: &str = include_str!("fixtures/nested-aggregate.ll");

/// A join whose other arm carries poison.
const POISON_PHI: &str = include_str!("fixtures/poison-phi.ll");

/// Every body whose answer is one of two values a condition picks between.
///
/// A `select`, the four minimum and maximum intrinsics, a magnitude, and the
/// four saturating additions and subtractions. They are one fixture because
/// they lower to one instruction between them: PolyASM spells the choice as
/// `XSelect`, and a lowering that put the two arms in the other order, or
/// that read the condition as the value, answers the other arm at every
/// argument where the two differ. The arguments below are chosen so that they
/// always differ.
const CHOSEN_AND_SATURATED: &str =
    include_str!("fixtures/chosen-and-saturated.ll");

/// A sixty-four bit multiplication and the overflow flag beside it.
///
/// The narrow fixture above widens its operands and multiplies them in one
/// register, which a sixty-four bit multiplication has no room for: its
/// product is a hundred and twenty-eight bits and the flag is whether the
/// high half says anything. So this is the one that reaches PolyASM's
/// full-width multiplication, and the arguments are chosen so that a lowering
/// which kept only the low half, or which read the high half unsigned where
/// the operation is signed, answers a flag of zero where LLVM answers one.
const WIDE_MULTIPLY_OVERFLOW: &str =
    include_str!("fixtures/wide-multiply-overflow.ll");

/// Arithmetic and ordered comparison in the other register file.
///
/// Every body here reads its operands from the floating file and four of them
/// answer into the integer one, which is the pairing `FSelect32`'s registry
/// row is named after. Nothing in this fixture is judged at all unless the
/// environment carries a floating file: a step naming a floating slot is
/// refused, the refusal reaches no answer, and a wrong lowering of `fadd` is
/// as green as a right one.
///
/// The cases carry the bits and not the numbers. Zero, one, a negative, a
/// value that is not a whole number, both infinities and a NaN, so that a
/// comparison folded the wrong way round, a sign taken from the wrong
/// operand, or an unordered pair answered as ordered shows at one of them.
const FLOATING: &str = include_str!("fixtures/floating.ll");

/// Arithmetic on a value two registers wide.
///
/// The three steps PolyASM spells for it, reached the way a guest reaches
/// them: `Xadd128` and `Xsub128` take two halves in each hand and answer two,
/// and `XMulHi64U` keeps the half of a product that a single register has no
/// room for. The lane emits all three for every `i128` a guest adds,
/// subtracts or multiplies, and nothing walks any of them, which leaves every
/// one of those green for want of anything that runs it.
///
/// Each body takes its operands a register wide and widens them, so the cases
/// remain the arguments this harness passes while the arithmetic underneath is
/// twice that. Both halves of each answer are asked for, because
/// a lowering that dropped the carry answers the low half correctly and the
/// high half as zero.
const WIDE_SCALAR: &str = include_str!("fixtures/wide-scalar.ll");

/// Which of the ten classes `llvm.is.fpclass` names a float is in.
///
/// Two bodies ask about every class one at a time and pack the ten answers
/// into one word, so a lowering that put a class at another's place answers a
/// different word at whichever value stands in either. Three more ask the way
/// a guest asks: a whole class mask at once, which is what Rust's own
/// `is_nan`, `is_finite` and `is_normal` compile to.
const FLOATING_CLASS: &str = include_str!("fixtures/floating-class.ll");

/// Every double-precision bit pattern the classes are asked at.
///
/// One of each class and both signs, and the three magnitudes where two
/// classes meet: the largest subnormal, the smallest normal and the largest
/// finite value. A classification that read its bounds one place out answers
/// the neighbouring class at one of those three and nowhere else.
const CLASSED_DOUBLES: &[&[u64]] = &[
    &[0x0000_0000_0000_0000],
    &[0x8000_0000_0000_0000],
    &[0x3ff0_0000_0000_0000],
    &[0xbff0_0000_0000_0000],
    &[0x0000_0000_0000_0001],
    &[0x8000_0000_0000_0001],
    &[0x000f_ffff_ffff_ffff],
    &[0x0010_0000_0000_0000],
    &[0x7fef_ffff_ffff_ffff],
    &[0xffef_ffff_ffff_ffff],
    &[0x7ff0_0000_0000_0000],
    &[0xfff0_0000_0000_0000],
    &[0x7ff8_0000_0000_0000],
    &[0xfff8_0000_0000_0000],
    &[0x7ff0_0000_0000_0001],
];

/// The same patterns at single precision.
const CLASSED_SINGLES: &[&[u64]] = &[
    &[0x0000_0000],
    &[0x8000_0000],
    &[0x3f80_0000],
    &[0xbf80_0000],
    &[0x0000_0001],
    &[0x8000_0001],
    &[0x007f_ffff],
    &[0x0080_0000],
    &[0x7f7f_ffff],
    &[0xff7f_ffff],
    &[0x7f80_0000],
    &[0xff80_0000],
    &[0x7fc0_0000],
    &[0xffc0_0000],
    &[0x7f80_0001],
];

/// One half-precision bit pattern from each class, and both ends of each.
///
/// The same walk [`CLASSED_SINGLES`] makes at the width above: the two
/// zeroes, the two ones, the smallest and largest subnormal, the smallest and
/// largest normal, both infinities, both quiet NaNs and a signalling one.
const CLASSED_HALVES: &[&[u64]] = &[
    &[0x0000],
    &[0x8000],
    &[0x3c00],
    &[0xbc00],
    &[0x0001],
    &[0x8001],
    &[0x03ff],
    &[0x83ff],
    &[0x0400],
    &[0x8400],
    &[0x7bff],
    &[0xfbff],
    &[0x7c00],
    &[0xfc00],
    &[0x7e00],
    &[0xfe00],
    &[0x7c01],
];

/// Pairs of half-precision bit patterns, one class against another.
///
/// A half has no register of its own, so its bits are carried through the
/// integer file and the fixture makes the float back out of them. The pairs
/// walk every ordering a comparison can answer and every one it cannot: two
/// equal values, a greater and a lesser at each sign, the two zeroes against
/// each other, and a quiet and a signalling NaN against a number. A lowering
/// that read the bits as an integer answers the ordering correctly for two
/// positive values and backwards for two negative ones, which is why both
/// signs stand here.
const PAIRED_HALVES: &[&[u64]] = &[
    &[0x0000, 0x0000],
    &[0x0000, 0x8000],
    &[0x8000, 0x0000],
    &[0x3c00, 0x3c00],
    &[0x3c00, 0x4000],
    &[0x4000, 0x3c00],
    &[0xbc00, 0xc000],
    &[0xc000, 0xbc00],
    &[0xbc00, 0x3c00],
    &[0x3c00, 0xbc00],
    &[0x0001, 0x0000],
    &[0x8001, 0x0000],
    &[0x03ff, 0x0400],
    &[0x7bff, 0x7c00],
    &[0xfbff, 0xfc00],
    &[0x7c00, 0xfc00],
    &[0x7e00, 0x3c00],
    &[0x3c00, 0x7e00],
    &[0x7c01, 0x3c00],
    &[0x7e00, 0x7e00],
];

/// The bits of `1.0`.
const ONE: u64 = 0x3ff0_0000_0000_0000;

/// The bits of `2.5`.
const TWO_AND_A_HALF: u64 = 0x4004_0000_0000_0000;

/// The bits of `-3.0`.
const MINUS_THREE: u64 = 0xc008_0000_0000_0000;

/// The bits of positive infinity.
const INFINITE: u64 = 0x7ff0_0000_0000_0000;

/// The bits of a quiet NaN, which no ordered comparison answers true for.
const NOT_A_NUMBER: u64 = 0x7ff8_0000_0000_0000;

/// The bits of negative zero, which equals zero and does not share its sign.
const MINUS_ZERO: u64 = 0x8000_0000_0000_0000;

/// The bits of a value past everything any integer destination holds.
///
/// Two to the eightieth, which is finite and above both a `u64` and an `i64`,
/// so a saturating conversion answers the top of whatever it is asked for and
/// a lowering that let the significand wrap answers something else.
const HUGE: u64 = 0x44f0_0000_0000_0000;

/// The same magnitude below zero.
const MINUS_HUGE: u64 = 0xc4f0_0000_0000_0000;

/// A call whose arguments arrive in the slots the call itself writes.
const CALL_ARGUMENT_ORDER: &str =
    include_str!("fixtures/call-argument-order.ll");

/// The shape a guest's allocation shim is called in.
///
/// Taken from what `demo-guest-yield` compiles to: two `i32` arguments, the
/// second carrying `allocalign`, reached by a `tail call` and often standing
/// behind a void call. The arguments are constants at most call sites, which
/// is what separates this from every aggregate the fixtures beside it pass.
const ALLOC_SHIM: &str = include_str!("fixtures/alloc-shim.ll");

/// How wide one value an evaluator passes or answers is.
///
/// The spelling reaches the driver, because LLVM writes the type beside every
/// argument and every return. The mask reaches the comparison, because a
/// PolyASM register is sixty-four bits wide and holds a narrower answer with
/// whatever the lowering left above it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Width {
    /// One bit, which LLVM spells `i1`.
    One,
    /// Thirty-two bits.
    Narrow,
    /// Sixty-four bits, the whole of a register.
    Wide,
    /// A sixty-four bit float, which lives in the other register file.
    ///
    /// Carried as bits at both ends: the case is written into the module as a
    /// hexadecimal bit pattern and the answer is bitcast back to an integer
    /// before it is printed. A float printed as text and read back compares
    /// two roundings and never two answers, and what this fixture settles is
    /// whether the two evaluators reach the same bits.
    Double,
    /// A thirty-two bit float, in the same file.
    ///
    /// Carried as bits too, and by a different spelling. LLVM writes a
    /// single-precision hexadecimal literal as the double the value widens to,
    /// and widening quiets a signalling NaN, so a pattern spelled that way
    /// reaches the parser in one class and leaves it in another. A constant
    /// bitcast of the integer carries the pattern itself, which is what a
    /// classification reads.
    Single,
}

impl Width {
    /// Answers how LLVM spells this width in a call and a return.
    const fn spelling(self) -> &'static str {
        match self {
            Self::One => "i1",
            Self::Narrow => "i32",
            Self::Wide => "i64",
            Self::Double => "double",
            Self::Single => "float",
        }
    }

    /// Answers every bit a value of this width occupies in a register.
    const fn mask(self) -> u64 {
        match self {
            Self::One => 1,
            Self::Narrow | Self::Single => 0xffff_ffff,
            Self::Wide | Self::Double => u64::MAX,
        }
    }

    /// Whether a value of this width lives in the floating file.
    const fn is_float(self) -> bool {
        matches!(self, Self::Double | Self::Single)
    }
}

/// One body both evaluators are asked about, and where they are asked.
struct Subject {
    /// The module text, which neither evaluator alters.
    source: &'static str,
    /// The function inside it both are entered at.
    entry: &'static str,
    /// How wide each argument is, in the order the signature names them.
    widths: &'static [Width],
    /// How wide the answer is.
    answer: Width,
    /// Every argument list the pair is asked at.
    cases: &'static [&'static [u64]],
}

/// Bytes of linear memory a run is lent.
const LINEAR_WIDTH: u64 = 4096;

/// The same count, as the length of the array that holds it.
const LINEAR: usize = match LINEAR_WIDTH.try_to_usize() {
    Some(bytes) => bytes,
    None => 0,
};

/// Where the guest stack sits inside that memory.
const STACK_BASE: u64 = 2048;

/// Bytes of stack above that base.
const STACK_BYTES: u64 = 1024;

/// The widest access a run is allowed to make.
const WIDEST_ACCESS: u32 = 8;

/// Read-only bytes a run is lent, which is none.
const READ_ONLY_BYTES: u64 = 0;

/// What entering a record answers when nothing had to be done to enter it.
const ENTERED_UNCHANGED: u32 = 0;

/// How many values a host call leaves behind, which is none.
const NO_ANSWERS: usize = 0;

/// Every bit a thirty-two-bit answer occupies in the register holding it.
const NARROW_MASK: u64 = 0xffff_ffff;

/// The state one run is handed, and the whole of what it is handed.
#[derive(Clone, Debug)]
struct Lent {
    /// The floating file, which PolyASM names beside the integer one.
    floats: [u64; REGISTER_SET_WIDTH],
    linear: [u8; LINEAR],
    registers: [u64; REGISTER_SET_WIDTH],
}

impl Default for Lent {
    fn default() -> Self {
        Self {
            floats: [0; REGISTER_SET_WIDTH],
            linear: [0; LINEAR],
            registers: [0; REGISTER_SET_WIDTH],
        }
    }
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: LINEAR_WIDTH,
                stack_base: STACK_BASE,
                stack_bytes: STACK_BYTES,
                read_only_bytes: READ_ONLY_BYTES,
                max_access_bytes: WIDEST_ACCESS,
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

    /// The floating file this run lends.
    ///
    /// Present, and that is what lets a floating fixture be judged at all: an
    /// environment answering nothing here refuses every step naming a
    /// floating slot, which leaves a lowering of `fadd` green for want of
    /// anything that runs it.
    fn floats(&mut self) -> Option<&mut [u64]> {
        Some(&mut self.floats)
    }

    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(ENTERED_UNCHANGED)
    }

    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
        Ok(NO_ANSWERS)
    }
}

/// Answers the bytes a loader places in guest memory before a run.
///
/// A body reading a constant reads it out of guest memory, and the memory a
/// run is lent begins blank, so a fixture naming a constant answers zero
/// wherever the loader would have put its bytes. That is a property of this
/// harness and never of the lowering, and it hid the whole class of bodies
/// that read one. The loader's own path answers what belongs there: the
/// container is decoded, linked, and the linked image's data is what a
/// `.poly` places at address zero upward.
///
/// No heap end is named, and the absence is the honest answer: this harness
/// lends a fixed buffer and no heap at all, so a fixture that reached for a
/// boundary would be reaching for something nothing here placed.
fn linked_data<P: Program>(program: &P) -> Vec<u8> {
    let bytes = Program::encoded(program)
        .expect("the program carries its own encoding")
        .to_vec();
    let view = decode_container(&bytes).expect("the container decodes");
    let sections =
        decode_sections(view.payload()).expect("the section table decodes");
    link(&sections, view.header(), None)
        .expect("the image links")
        .data
}

/// Lowers one module, enters the named function, and answers register zero.
///
/// Which file each argument is placed in, and which one the answer is read
/// out of, follows the widths the subject declares: PolyASM names two
/// register files and the portable ABI numbers one argument list across both,
/// so the third argument sits at index two whichever file it belongs to.
fn polytime_answer(subject: &Subject, case: &[u64]) -> u64 {
    let (source, entry, arguments) = (subject.source, subject.entry, case);
    let mut options = LlvmFrontendOptions::default();
    options.entry = entry.into();
    options.opt_level = 0;
    let program = LlvmFrontend::new(options)
        .translate(source.as_bytes())
        .expect("the module lowers");
    let mut lent = Lent::default();
    let placed = linked_data(&program);
    assert!(
        placed.len() <= STACK_BASE.try_to_usize().unwrap_or(0),
        "a fixture's constants reach the stack this run lends"
    );
    match lent.linear.get_mut(..placed.len()) {
        Some(window) => window.copy_from_slice(&placed),
        None => panic!("a fixture's constants outgrow the lent memory"),
    }
    for (index, held) in arguments.iter().enumerate() {
        let float = subject
            .widths
            .get(index)
            .copied()
            .is_some_and(Width::is_float);
        let file = if float {
            &mut lent.floats
        } else {
            &mut lent.registers
        };
        match file.get_mut(index) {
            Some(register) => *register = *held,
            None => {
                panic!("a fixture passes more arguments than the file holds")
            }
        }
    }
    InterpretBackend::default()
        .perform::<Lent>(&program, Reach::Loaded, &mut lent)
        .expect("the lowered body runs");
    let answered = if subject.answer.is_float() {
        lent.floats.first()
    } else {
        lent.registers.first()
    };
    match answered {
        Some(answer) => *answer,
        None => panic!("the lent file holds no register to answer through"),
    }
}

/// Answers what LLVM's own evaluator says the same module means.
///
/// The driver is appended rather than woven in, so the fixture text `lli`
/// reads is the fixture text this frontend reads, byte for byte, with a
/// `main` after it.
fn lli_answer(subject: &Subject, case: &[u64]) -> u64 {
    let entry = subject.entry;
    let answer = subject.answer.spelling();
    let mut driver = String::from(subject.source);
    driver.push_str(
        "\n@polytime_format = private unnamed_addr constant [6 x i8] \
         c\"%llu\\0A\\00\"\ndeclare i32 @printf(ptr, ...)\ndefine i32 \
         @main() {\nentry:\n",
    );
    let spelled: Vec<String> = subject
        .widths
        .iter()
        .zip(case)
        .map(|(width, held)| match width {
            Width::Double => format!("double 0x{held:016X}"),
            Width::Single => {
                let narrowed = u32::try_from(held & NARROW_MASK)
                    .expect("a single-precision case is thirty-two bits")
                    .cast_signed();
                format!("float bitcast (i32 {narrowed} to float)")
            }
            _ => format!("{} {held}", width.spelling()),
        })
        .collect();
    driver.push_str(&format!(
        "  %answered = call {answer} @{entry}({})\n",
        spelled.join(", ")
    ));
    match subject.answer {
        Width::Wide => {
            driver.push_str("  %widened = add i64 %answered, 0\n");
        }
        Width::Double => {
            driver.push_str("  %widened = bitcast double %answered to i64\n");
        }
        _ => driver.push_str(&format!(
            "  %widened = zext {answer} %answered to i64\n"
        )),
    }
    driver.push_str(
        "  call i32 (ptr, ...) @printf(ptr @polytime_format, i64 \
         %widened)\n  ret i32 0\n}\n",
    );

    let at = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("polytime-lli-{entry}-{}.ll", case.len()));
    std::fs::write(&at, driver).expect("the driven module reaches a file");
    let read =
        Command::new(EVALUATOR)
            .arg(&at)
            .output()
            .unwrap_or_else(|error| {
                panic!(
                    "this assertion needs {EVALUATOR} and it is not on this \
                 machine ({error}); what a module means cannot be settled \
                 without it"
                )
            });
    assert!(
        read.status.success(),
        "{EVALUATOR} would not run the fixture: {}",
        String::from_utf8_lossy(&read.stderr)
    );
    let printed = String::from_utf8_lossy(&read.stdout);
    printed
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("{EVALUATOR} printed {printed:?}"))
}

/// Every body both evaluators are asked about, and the arguments they are
/// asked at.
///
/// The arguments are chosen so that a lowering which took a neighbouring
/// field, folded a constant of the wrong sign, or widened at the wrong step
/// answers differently at one of them: zero and one for the ordinary case, a
/// bit pattern that fills all thirty-two bits, and, where a body takes two
/// numbers of the same width, two that are never equal to each other.
///
/// `through_memory` is the one floating body here that reaches memory. Every
/// other keeps its value in the floating file from entry to return, which
/// left the walk that moves a float between that file and linear memory
/// judged by nothing: it read and wrote the *integer* register numbered the
/// same as the floating one the guest named, so a stored double came back as
/// whatever whole number sat beside it. Its accesses are volatile so the
/// mid-end leaves both of them standing to be performed.
const SUBJECTS: &[Subject] = &[
    Subject {
        source: NARROW_UNSIGNED_MULTIPLY,
        entry: "product",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 0],
            &[1, 1],
            &[3, 7],
            &[0xffff, 0xffff],
            &[0xffff_ffff, 2],
            &[0x8000_0000, 3],
        ],
    },
    Subject {
        source: NARROW_UNSIGNED_MULTIPLY,
        entry: "overflowed",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 0],
            &[1, 1],
            &[3, 7],
            &[0xffff, 0xffff],
            &[0xffff_ffff, 2],
            &[0x8000_0000, 3],
        ],
    },
    Subject {
        source: IMMEDIATES,
        entry: "plus",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: &[&[0], &[1], &[37], &[0xffff_ffff], &[0x7fff_ffff]],
    },
    Subject {
        source: IMMEDIATES,
        entry: "minus",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: &[&[0], &[1], &[37], &[0xffff_ffff], &[0x8000_0000]],
    },
    Subject {
        source: IMMEDIATES,
        entry: "masked",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: &[&[0], &[255], &[256], &[0xffff], &[0xffff_ffff_ffff_ffff]],
    },
    Subject {
        source: IMMEDIATES,
        entry: "shifted",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: &[&[0], &[1], &[7], &[0x2000_0000], &[0xffff_ffff]],
    },
    Subject {
        source: NESTED_AGGREGATE,
        entry: "tail",
        widths: &[Width::Narrow, Width::Narrow, Width::Wide],
        answer: Width::Wide,
        cases: &[&[0, 0, 0], &[3, 7, 11], &[0xffff_ffff, 1, 0xdead_beef]],
    },
    Subject {
        source: NESTED_AGGREGATE,
        entry: "deep",
        widths: &[Width::Narrow, Width::Narrow, Width::Wide],
        answer: Width::Narrow,
        cases: &[&[0, 0, 0], &[3, 7, 11], &[0xffff_ffff, 1, 0xdead_beef]],
    },
    Subject {
        source: NESTED_AGGREGATE,
        entry: "replaced",
        widths: &[Width::Narrow, Width::Narrow, Width::Wide],
        answer: Width::Narrow,
        cases: &[&[0, 0, 0], &[3, 7, 11], &[0xffff_ffff, 1, 0xdead_beef]],
    },
    Subject {
        source: NESTED_AGGREGATE,
        entry: "whole",
        widths: &[Width::Narrow, Width::Narrow, Width::Wide],
        answer: Width::Narrow,
        cases: &[&[0, 0, 0], &[3, 7, 11], &[0xffff_ffff, 1, 0xdead_beef]],
    },
    Subject {
        source: CALL_ARGUMENT_ORDER,
        entry: "swapped",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[&[0, 0], &[7, 3], &[3, 7], &[0xdead_beef, 1]],
    },
    Subject {
        source: CALL_ARGUMENT_ORDER,
        entry: "rotated",
        widths: &[Width::Wide, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[&[0, 0, 0], &[1, 2, 3], &[3, 2, 1], &[15, 1, 2]],
    },
    Subject {
        source: CALL_ARGUMENT_ORDER,
        entry: "by_value",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[&[0, 0], &[16, 1], &[0xdead_beef, 3], &[8, 0xfeed]],
    },
    Subject {
        source: CALL_ARGUMENT_ORDER,
        entry: "with_address",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: &[&[0], &[1], &[0xdead_beef], &[0xffff_ffff_ffff_ffff]],
    },
    Subject {
        source: CALL_ARGUMENT_ORDER,
        entry: "address_and_number",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: &[&[0], &[1], &[3], &[0xff]],
    },
    Subject {
        source: CALL_ARGUMENT_ORDER,
        entry: "from_constant",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: &[&[0], &[1], &[7], &[0xff]],
    },
    Subject {
        source: CALL_ARGUMENT_ORDER,
        entry: "through_pointer",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: &[&[0], &[1], &[7], &[0xff]],
    },
    Subject {
        source: CALL_ARGUMENT_ORDER,
        entry: "three_from_constant",
        widths: &[Width::Wide],
        answer: Width::Wide,
        cases: &[&[0], &[1], &[7], &[0xf]],
    },
    Subject {
        source: ALLOC_SHIM,
        entry: "two_constants",
        widths: &[],
        answer: Width::Narrow,
        cases: &[&[]],
    },
    Subject {
        source: ALLOC_SHIM,
        entry: "constant_align",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: &[&[0], &[1], &[56], &[0x00ff_ffff]],
    },
    Subject {
        source: ALLOC_SHIM,
        entry: "constant_size",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: &[&[0], &[1], &[8], &[0xff]],
    },
    Subject {
        source: ALLOC_SHIM,
        entry: "after_void_call",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: &[&[0], &[1], &[56], &[0x00ff_ffff]],
    },
    Subject {
        source: ALLOC_SHIM,
        entry: "both_from_value",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: &[&[0], &[1], &[56], &[0x00ff_ffff]],
    },
    Subject {
        source: POISON_PHI,
        entry: "choose",
        widths: &[Width::One, Width::Narrow],
        answer: Width::Narrow,
        cases: &[&[1, 0], &[1, 42], &[1, 0xffff_ffff]],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "chosen",
        widths: &[Width::One, Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[1, 7, 3],
            &[0, 7, 3],
            &[1, 0, 0xffff_ffff],
            &[0, 0, 0xffff_ffff],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "chosen_wide",
        widths: &[Width::One, Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[1, 7, 3],
            &[0, 7, 3],
            &[1, 0xdead_beef_0000_0001, 2],
            &[0, 0xdead_beef_0000_0001, 2],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "chosen_by_compare",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[3, 7],
            &[7, 3],
            &[0xffff_ffff, 1],
            &[1, 0xffff_ffff],
            &[0x8000_0000, 1],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "smaller_unsigned",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[7, 3],
            &[0xffff_ffff, 1],
            &[0x8000_0000, 0x7fff_ffff],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "larger_unsigned",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[7, 3],
            &[0xffff_ffff, 1],
            &[0x8000_0000, 0x7fff_ffff],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "smaller_signed",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[7, 3],
            &[0xffff_ffff, 1],
            &[0x8000_0000, 0x7fff_ffff],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "larger_signed",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[7, 3],
            &[0xffff_ffff, 1],
            &[0x8000_0000, 0x7fff_ffff],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "smaller_unsigned_wide",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[7, 3],
            &[0xffff_ffff_ffff_ffff, 1],
            &[0x8000_0000_0000_0000, 0x7fff_ffff_ffff_ffff],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "magnitude",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: &[&[0], &[1], &[0xffff_ffff], &[0x8000_0000], &[0x7fff_ffff]],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "added_unsigned_saturating",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 0],
            &[1, 2],
            &[0xffff_ffff, 1],
            &[0xffff_ffff, 0xffff_ffff],
            &[0x8000_0000, 0x8000_0000],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "taken_unsigned_saturating",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 1],
            &[5, 3],
            &[3, 5],
            &[0xffff_ffff, 1],
            &[0x8000_0000, 0x8000_0001],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "added_signed_saturating",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 0],
            &[1, 2],
            &[0x7fff_ffff, 1],
            &[0x8000_0000, 0xffff_ffff],
            &[0xffff_ffff, 0xffff_ffff],
            &[0x7fff_ffff, 0x8000_0000],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "taken_signed_saturating",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: &[
            &[0, 0],
            &[3, 5],
            &[0x8000_0000, 1],
            &[0x7fff_ffff, 0xffff_ffff],
            &[0xffff_ffff, 0x7fff_ffff],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "added_signed_saturating_wide",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[1, 2],
            &[0x7fff_ffff_ffff_ffff, 1],
            &[0x8000_0000_0000_0000, 0xffff_ffff_ffff_ffff],
            &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff],
        ],
    },
    Subject {
        source: CHOSEN_AND_SATURATED,
        entry: "taken_signed_saturating_wide",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 5],
            &[0x8000_0000_0000_0000, 1],
            &[0x7fff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff],
        ],
    },
    Subject {
        source: WIDE_MULTIPLY_OVERFLOW,
        entry: "wide_product",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[0xffff_ffff, 0xffff_ffff],
            &[0x1_0000_0000, 0x1_0000_0000],
            &[0xffff_ffff_ffff_ffff, 2],
            &[0x8000_0000_0000_0000, 3],
        ],
    },
    Subject {
        source: WIDE_MULTIPLY_OVERFLOW,
        entry: "wide_overflowed",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[0xffff_ffff, 0xffff_ffff],
            &[0x1_0000_0000, 0x1_0000_0000],
            &[0xffff_ffff_ffff_ffff, 2],
            &[0x8000_0000_0000_0000, 3],
        ],
    },
    Subject {
        source: WIDE_MULTIPLY_OVERFLOW,
        entry: "wide_signed_product",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[0xffff_ffff_ffff_ffff, 7],
            &[0xffff_ffff, 0xffff_ffff],
            &[0x8000_0000_0000_0000, 2],
            &[0x7fff_ffff_ffff_ffff, 2],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "through_memory",
        widths: &[Width::Double],
        answer: Width::Double,
        cases: &[
            &[0],
            &[ONE],
            &[TWO_AND_A_HALF],
            &[MINUS_THREE],
            &[MINUS_ZERO],
            &[INFINITE],
            &[NOT_A_NUMBER],
            &[HUGE],
            &[MINUS_HUGE],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "sum",
        widths: &[Width::Double, Width::Double],
        answer: Width::Double,
        cases: &[
            &[0, 0],
            &[ONE, TWO_AND_A_HALF],
            &[MINUS_THREE, TWO_AND_A_HALF],
            &[INFINITE, ONE],
            &[NOT_A_NUMBER, ONE],
            &[MINUS_ZERO, 0],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "difference",
        widths: &[Width::Double, Width::Double],
        answer: Width::Double,
        cases: &[
            &[0, 0],
            &[ONE, TWO_AND_A_HALF],
            &[TWO_AND_A_HALF, ONE],
            &[MINUS_THREE, TWO_AND_A_HALF],
            &[INFINITE, INFINITE],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "product",
        widths: &[Width::Double, Width::Double],
        answer: Width::Double,
        cases: &[
            &[ONE, TWO_AND_A_HALF],
            &[MINUS_THREE, TWO_AND_A_HALF],
            &[MINUS_THREE, MINUS_THREE],
            &[INFINITE, 0],
            &[MINUS_ZERO, ONE],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "quotient",
        widths: &[Width::Double, Width::Double],
        answer: Width::Double,
        cases: &[
            &[TWO_AND_A_HALF, ONE],
            &[ONE, TWO_AND_A_HALF],
            &[MINUS_THREE, TWO_AND_A_HALF],
            &[ONE, 0],
            &[0, 0],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "negated",
        widths: &[Width::Double],
        answer: Width::Double,
        cases: &[
            &[0],
            &[MINUS_ZERO],
            &[ONE],
            &[MINUS_THREE],
            &[INFINITE],
            &[NOT_A_NUMBER],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "ordered_below",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[ONE, TWO_AND_A_HALF],
            &[TWO_AND_A_HALF, ONE],
            &[ONE, ONE],
            &[MINUS_THREE, ONE],
            &[NOT_A_NUMBER, ONE],
            &[ONE, NOT_A_NUMBER],
            &[MINUS_ZERO, 0],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "ordered_at_or_below",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[ONE, TWO_AND_A_HALF],
            &[TWO_AND_A_HALF, ONE],
            &[ONE, ONE],
            &[NOT_A_NUMBER, ONE],
            &[MINUS_ZERO, 0],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "ordered_equal",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[ONE, ONE],
            &[ONE, TWO_AND_A_HALF],
            &[NOT_A_NUMBER, NOT_A_NUMBER],
            &[MINUS_ZERO, 0],
            &[INFINITE, INFINITE],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "ordered_above",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[TWO_AND_A_HALF, ONE],
            &[ONE, TWO_AND_A_HALF],
            &[ONE, ONE],
            &[NOT_A_NUMBER, ONE],
            &[INFINITE, TWO_AND_A_HALF],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "unordered",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[ONE, TWO_AND_A_HALF],
            &[NOT_A_NUMBER, ONE],
            &[ONE, NOT_A_NUMBER],
            &[NOT_A_NUMBER, NOT_A_NUMBER],
            &[INFINITE, INFINITE],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "both_numbers",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[ONE, TWO_AND_A_HALF],
            &[NOT_A_NUMBER, ONE],
            &[ONE, NOT_A_NUMBER],
            &[NOT_A_NUMBER, NOT_A_NUMBER],
            &[INFINITE, MINUS_ZERO],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "unordered_or_equal",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[ONE, ONE],
            &[ONE, TWO_AND_A_HALF],
            &[NOT_A_NUMBER, ONE],
            &[NOT_A_NUMBER, NOT_A_NUMBER],
            &[MINUS_ZERO, 0],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "unordered_or_above",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[TWO_AND_A_HALF, ONE],
            &[ONE, TWO_AND_A_HALF],
            &[ONE, ONE],
            &[NOT_A_NUMBER, ONE],
            &[ONE, NOT_A_NUMBER],
            &[MINUS_THREE, ONE],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "unordered_or_below",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[ONE, TWO_AND_A_HALF],
            &[TWO_AND_A_HALF, ONE],
            &[ONE, ONE],
            &[NOT_A_NUMBER, ONE],
            &[ONE, NOT_A_NUMBER],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "unordered_or_at_or_above",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[TWO_AND_A_HALF, ONE],
            &[ONE, TWO_AND_A_HALF],
            &[ONE, ONE],
            &[NOT_A_NUMBER, ONE],
            &[MINUS_ZERO, 0],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "ordered_unequal",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[ONE, TWO_AND_A_HALF],
            &[ONE, ONE],
            &[NOT_A_NUMBER, ONE],
            &[NOT_A_NUMBER, NOT_A_NUMBER],
            &[MINUS_ZERO, 0],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "unordered_unequal",
        widths: &[Width::Double, Width::Double],
        answer: Width::Wide,
        cases: &[
            &[ONE, TWO_AND_A_HALF],
            &[ONE, ONE],
            &[NOT_A_NUMBER, ONE],
            &[NOT_A_NUMBER, NOT_A_NUMBER],
            &[MINUS_ZERO, 0],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "sign_carried",
        widths: &[Width::Double, Width::Double],
        answer: Width::Double,
        cases: &[
            &[ONE, ONE],
            &[ONE, MINUS_THREE],
            &[MINUS_THREE, ONE],
            &[MINUS_THREE, MINUS_THREE],
            &[ONE, MINUS_ZERO],
            &[MINUS_ZERO, ONE],
            &[NOT_A_NUMBER, MINUS_THREE],
            &[INFINITE, MINUS_THREE],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "magnitude_only",
        widths: &[Width::Double],
        answer: Width::Double,
        cases: &[&[0], &[MINUS_ZERO], &[ONE], &[MINUS_THREE], &[INFINITE]],
    },
    Subject {
        source: FLOATING,
        entry: "narrowed_signed",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: &[
            &[0],
            &[ONE],
            &[MINUS_THREE],
            &[TWO_AND_A_HALF],
            &[MINUS_ZERO],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "narrowed_unsigned",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: &[&[0], &[ONE], &[TWO_AND_A_HALF], &[MINUS_ZERO]],
    },
    Subject {
        source: FLOATING,
        entry: "widened_signed",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: &[
            &[0],
            &[ONE],
            &[MINUS_THREE],
            &[TWO_AND_A_HALF],
            &[MINUS_ZERO],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "clamped_signed",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: &[
            &[0],
            &[ONE],
            &[MINUS_THREE],
            &[TWO_AND_A_HALF],
            &[INFINITE],
            &[NOT_A_NUMBER],
            &[HUGE],
            &[MINUS_HUGE],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "clamped_unsigned",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: &[
            &[0],
            &[ONE],
            &[MINUS_THREE],
            &[TWO_AND_A_HALF],
            &[INFINITE],
            &[NOT_A_NUMBER],
            &[HUGE],
        ],
    },
    Subject {
        source: FLOATING,
        entry: "clamped_wide",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: &[
            &[0],
            &[ONE],
            &[MINUS_THREE],
            &[INFINITE],
            &[NOT_A_NUMBER],
            &[HUGE],
            &[MINUS_HUGE],
        ],
    },
    Subject {
        source: WIDE_SCALAR,
        entry: "wide_sum_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[0xffff_ffff_ffff_ffff, 1],
            &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff],
            &[0x8000_0000_0000_0000, 0x8000_0000_0000_0000],
        ],
    },
    Subject {
        source: WIDE_SCALAR,
        entry: "wide_sum_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[0xffff_ffff_ffff_ffff, 1],
            &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff],
            &[0x8000_0000_0000_0000, 0x8000_0000_0000_0000],
        ],
    },
    Subject {
        source: WIDE_SCALAR,
        entry: "wide_difference_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[7, 3],
            &[3, 7],
            &[0, 1],
            &[0x8000_0000_0000_0000, 0xffff_ffff_ffff_ffff],
        ],
    },
    Subject {
        source: WIDE_SCALAR,
        entry: "wide_difference_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[7, 3],
            &[3, 7],
            &[0, 1],
            &[0x8000_0000_0000_0000, 0xffff_ffff_ffff_ffff],
        ],
    },
    Subject {
        source: WIDE_SCALAR,
        entry: "wide_signed_sum_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[0xffff_ffff_ffff_ffff, 1],
            &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff],
            &[0x8000_0000_0000_0000, 1],
        ],
    },
    Subject {
        source: WIDE_SCALAR,
        entry: "wide_product_low",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[0xffff_ffff, 0xffff_ffff],
            &[0x1_0000_0000, 0x1_0000_0000],
            &[0xffff_ffff_ffff_ffff, 2],
        ],
    },
    Subject {
        source: WIDE_SCALAR,
        entry: "wide_product_high",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[0xffff_ffff, 0xffff_ffff],
            &[0x1_0000_0000, 0x1_0000_0000],
            &[0xffff_ffff_ffff_ffff, 2],
            &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff],
        ],
    },
    Subject {
        source: FLOATING_CLASS,
        entry: "classed_double",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: CLASSED_DOUBLES,
    },
    Subject {
        source: FLOATING_CLASS,
        entry: "classed_single",
        widths: &[Width::Single],
        answer: Width::Wide,
        cases: CLASSED_SINGLES,
    },
    Subject {
        source: FLOATING_CLASS,
        entry: "a_double_that_is_not_a_number",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: CLASSED_DOUBLES,
    },
    Subject {
        source: FLOATING_CLASS,
        entry: "a_double_that_is_finite",
        widths: &[Width::Double],
        answer: Width::Wide,
        cases: CLASSED_DOUBLES,
    },
    Subject {
        source: FLOATING_CLASS,
        entry: "a_single_that_is_normal",
        widths: &[Width::Single],
        answer: Width::Wide,
        cases: CLASSED_SINGLES,
    },
    Subject {
        source: HALF_ORDERING,
        entry: "half_ordering",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: PAIRED_HALVES,
    },
    Subject {
        source: HALF_CLASS,
        entry: "half_class",
        widths: &[Width::Narrow],
        answer: Width::Narrow,
        cases: CLASSED_HALVES,
    },
    Subject {
        source: HALF_MAXIMUM,
        entry: "half_maximum",
        widths: &[Width::Narrow, Width::Narrow],
        answer: Width::Narrow,
        cases: PAIRED_HALVES,
    },
    Subject {
        source: FLOAT_THROUGH_BITS,
        entry: "float_through_bits",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[ONE, TWO_AND_A_HALF],
            &[MINUS_THREE, TWO_AND_A_HALF],
            &[0, 0],
            &[ONE, ONE],
        ],
    },
    Subject {
        source: FLOAT_PHI_EDGE,
        entry: "float_phi_edge",
        widths: &[Width::Double, Width::Double, Width::Wide],
        answer: Width::Double,
        cases: &[
            &[ONE, TWO_AND_A_HALF, 0],
            &[ONE, TWO_AND_A_HALF, 1],
            &[MINUS_THREE, TWO_AND_A_HALF, 0],
            &[MINUS_THREE, TWO_AND_A_HALF, 1],
        ],
    },
    Subject {
        source: WIDE_MULTIPLY_OVERFLOW,
        entry: "wide_signed_overflowed",
        widths: &[Width::Wide, Width::Wide],
        answer: Width::Wide,
        cases: &[
            &[0, 0],
            &[3, 7],
            &[0xffff_ffff_ffff_ffff, 7],
            &[0xffff_ffff, 0xffff_ffff],
            &[0x8000_0000_0000_0000, 2],
            &[0x7fff_ffff_ffff_ffff, 2],
            &[0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff],
        ],
    },
];

/// This frontend answers what LLVM's own evaluator answers.
///
/// The anchor. `lli` decides what each module means, the lowered PolyASM is
/// stepped on the same arguments, and the count is how many of them the two
/// agree on. A lowering that read `umul.with.overflow` as a plain multiply,
/// that took a neighbouring field out of a nested aggregate, that folded a
/// negative constant as a large positive one, or that widened at the wrong
/// step still lowers, still links and still runs; it answers different
/// numbers, and this is where that shows.
///
/// `choose` is asked only where its condition holds. The other arm carries
/// poison, and a value LLVM declines to fix is one no two evaluators owe each
/// other an agreement about.
#[test]
fn every_argument_answers_what_llvms_own_evaluator_answers() {
    let mut agreed = 0;
    let mut owed = 0;
    for subject in SUBJECTS {
        for case in subject.cases {
            owed += 1;
            assert_eq!(
                case.len(),
                subject.widths.len(),
                "{} is asked at an arity its signature does not name",
                subject.entry
            );
            let theirs = lli_answer(subject, case);
            let ours = polytime_answer(subject, case) & subject.answer.mask();
            assert_eq!(
                ours, theirs,
                "{} at {case:?} answers {ours} where {EVALUATOR} answers \
                 {theirs}",
                subject.entry
            );
            agreed += 1;
        }
    }

    assert_eq!(agreed, owed);
    assert!(agreed >= SUBJECTS.len());
}
