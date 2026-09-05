//! What this frontend makes of a value that lives in the third register file.
//!
//! Every other running judge in this crate lends an environment carrying two
//! register files, so a body reaching the vector file is refused by name
//! before it computes anything and the refusal is green whatever the lowering
//! did. This lends the third file and asks what the lowered body leaves in
//! guest memory, which is the only question a wrong splat, a wrong width or a
//! swapped pair of sources cannot answer correctly by accident.
//!
//! # Why the memory and not a register
//!
//! A vector answer never reaches register zero: the answer file is a separate
//! one and the ABI hands nothing out of it. So every fixture here writes what
//! it computed into linear memory and the judge reads those bytes back. That
//! makes the store part of every claim, which is right: a lowering that
//! computed a correct vector and wrote sixty-four bits of it is a lowering
//! that is wrong in exactly the way a register comparison would miss.
//!
//! # Why the width is a parameter
//!
//! The interpreter refuses a step naming a register wider or narrower than
//! the file it is lent, rather than serving part of one. So the file's width
//! is the fixture's width, passed in, and a lowering that emitted a
//! hundred-and-twenty-eight bit step where the fixture says two hundred and
//! fifty-six is refused by the run rather than quietly answering the low half.

#![feature(const_trait_impl)]

use ::core::{
    num::NonZeroUsize,
    sync::atomic::{AtomicUsize, Ordering},
};

use ::polyasm_format::{
    decode_container, decode_sections,
    executable::{Opcode, decode as decode_executable, instructions},
    ir::Program,
};
use ::polytime_backend_interpret::{
    Environment, InterpretBackend, Reach, Result, Vectors,
};
use ::polytime_core::{
    capability::{Capabilities, Windows},
    environment::{Calling, VectorFile},
    portable::{
        abi::REGISTER_SET_WIDTH,
        link::{Linkable, link},
    },
};
use ::polytime_frontend_llvm::{
    Frontend, LlvmFrontend, options::LlvmFrontendOptions,
};
use ::wasm_direct_core::primitive::Primitive as _;

/// A byte splatted across a whole register, and the same byte masking a load.
const SPLAT: &str = include_str!("fixtures/vector-splat.ll");

/// Two vectors read out of memory, combined bit by bit, and written back.
const BITWISE: &str = include_str!("fixtures/vector-bitwise.ll");

/// The same splat at the two widths above the narrowest.
const WIDE: &str = include_str!("fixtures/vector-wide.ll");

/// A lane order that reverses a register, at the narrowest width.
const REVERSED: &str = include_str!("fixtures/vector-reversed.ll");

/// The same reversal at a width where a lane order names part of a register.
const REVERSED_WIDE: &str = include_str!("fixtures/vector-reversed-wide.ll");

/// A whole register of lanes that are not bytes.
const HALF_LANES: &str = include_str!("fixtures/vector-half-lanes.ll");

/// The same lanes under a row that reads them one at a time.
const HALF_LANE_SHIFT: &str =
    include_str!("fixtures/vector-half-lane-shift.ll");

/// Two lanes read back out of a register, one named by a constant and one by
/// a register.
///
/// PolyASM names no step that reads one lane. The registry does carry rows
/// for it and nothing in this tree walks one, so what stands here is the pair
/// of steps every machine does carry: the whole register into the frame and
/// the lane back out of it as a scalar. The dynamic lane is what says the
/// address is computed and not folded, and the constant one is what says the
/// folded case still lands on the right byte.
const LANE_OUT: &str = include_str!("fixtures/vector-lane-out.ll");

/// The same register read as two lanes of eight bytes instead of sixteen of
/// one.
///
/// The shape a packed searcher takes its answer apart with: the sixteen bytes
/// are stored, the two words are read back and each is asked about on its
/// own. It is the one fixture whose lanes are not bytes, so it is what says
/// the stride between two lanes comes from the lane's own width.
const LANE_HALVES: &str = include_str!("fixtures/vector-lane-halves.ll");

/// Two lanes written into a register holding sixteen bytes of its own.
///
/// The other end of the reading above. An insertion into the lowest lane of
/// an empty register is the first half of a broadcast and is answered
/// elsewhere; this is every other insertion, which has to keep the fifteen
/// lanes it did not write.
const LANE_WRITTEN: &str = include_str!("fixtures/vector-lane-written.ll");

/// A register of a width no vector row in the registry names.
///
/// Twelve bytes, which is narrower than the narrowest register there is. The
/// register that holds them is the narrowest one wider than them and the
/// object is still twelve bytes, so the whole of the claim is that the store
/// writes the twelve and leaves the four above them alone.
const NINETY_SIX: &str = include_str!("fixtures/vector-ninety-six.ll");

/// An insertion into the lowest lane, spread by an order that reverses.
const INSERT_THEN_REVERSE: &str =
    include_str!("fixtures/vector-insert-then-reverse.ll");

/// The same, spread by an order that takes one lane from somewhere else.
const ALMOST_BROADCAST: &str =
    include_str!("fixtures/vector-almost-broadcast.ll");

/// The same, spread by an order that leaves one lane undefined.
const UNDEFINED_LANE: &str = include_str!("fixtures/vector-undefined-lane.ll");

/// An insertion into a lane above the lowest, spread by a broadcast.
const HIGHER_LANE: &str = include_str!("fixtures/vector-higher-lane.ll");

/// A broadcast of the lowest lane of a register no insertion wrote.
const LANE_ELSEWHERE: &str = include_str!("fixtures/vector-lane-elsewhere.ll");

/// Lane-wise equality at each of the three widths, and one masked by it.
const COMPARE: &str = include_str!("fixtures/vector-compare.ll");

/// An ordering comparison, which the vector registry carries no row for.
const COMPARE_ORDERING: &str =
    include_str!("fixtures/vector-compare-ordering.ll");

/// The one comparison there is, widened with zeroes instead of its sign.
const COMPARE_WIDENED: &str =
    include_str!("fixtures/vector-compare-widened.ll");

/// Each lane's high bit gathered into an integer, at the three widths.
const BITMASK: &str = include_str!("fixtures/vector-bitmask.ll");

/// A bitmask taken of a lane-wise equality, at the three widths and once
/// over a broadcast needle, which is the shape a byte search is written as.
const BITMASK_EQUAL: &str = include_str!("fixtures/vector-bitmask-equal.ll");

/// A bitmask taken of a lane-wise inequality, at the three widths, once
/// against a zeroed register and once read as the place of the lowest lane
/// that differs.
///
/// The equality's gather with every lane flipped, which is the half of a byte
/// search that asks where two runs part rather than where they meet. The last
/// record answers a place and not a mask, so a flip that reached a bit above
/// the lanes answers a place inside the register where nothing differs at
/// all, and a mask alone would not tell the two apart.
const BITMASK_UNEQUAL: &str =
    include_str!("fixtures/vector-bitmask-unequal.ll");

/// A bitmask taken of an ordering comparison, which the vector registry
/// carries no row for at all.
const BITMASK_ORDERING: &str =
    include_str!("fixtures/vector-bitmask-ordering.ll");

/// A bitmask taken of a sign comparison against a register rather than
/// against zero, which is no reading of a lane's own high bit.
const BITMASK_SIGNED_PAIR: &str =
    include_str!("fixtures/vector-bitmask-signed-pair.ll");

/// Two lane orders over a pair of registers, at the narrowest width.
const SHUFFLE: &str = include_str!("fixtures/vector-shuffle.ll");

/// The three shift directions, by a constant count and by a broadcast one.
const SHIFT: &str = include_str!("fixtures/vector-shift.ll");

/// A shift counting each lane apart, which PolyASM states once and not once
/// per lane.
const SHIFT_APART: &str = include_str!("fixtures/vector-shift-apart.ll");

/// A lane order held in a register rather than in the instruction.
const SWIZZLE: &str = include_str!("fixtures/vector-swizzle.ll");

/// The same lane order spelled one lane at a time, which is the only spelling
/// the vendored compiler writes for a target naming no shuffle intrinsic.
const GATHERED: &str = include_str!("fixtures/vector-gathered-lanes.ll");

/// More live vector registers than the file this frontend allocates holds.
const CROWDED: &str = include_str!("fixtures/vector-crowded.ll");

/// Two lane-wise equalities combined bit by bit and then gathered, which is
/// the shape a two-byte prefilter is written as.
const LANE_CONJUNCTION: &str =
    include_str!("fixtures/vector-lane-conjunction.ll");

/// The same combination where one side is an ordering comparison, which the
/// vector registry carries no row for.
const LANE_CONJUNCTION_ORDERING: &str =
    include_str!("fixtures/vector-lane-conjunction-ordering.ll");

/// The same combination widened back to byte lanes instead of gathered.
const LANE_CONJUNCTION_WIDENED: &str =
    include_str!("fixtures/vector-lane-conjunction-widened.ll");

/// Two lane-wise equalities told apart bit by bit, which the vector registry
/// carries no row for either.
const LANE_EXCLUSIVE: &str = include_str!("fixtures/vector-lane-exclusive.ll");

/// A whole register of one constant byte, read as an operand rather than
/// loaded from anywhere.
const CONSTANT_LANES: &str = include_str!("fixtures/vector-constant-lanes.ll");

/// A constant register whose lanes are not all the same byte, which no step
/// here writes.
const CONSTANT_LANES_DIFFER: &str =
    include_str!("fixtures/vector-constant-lanes-differ.ll");

/// A constant register most of whose lanes LLVM left poisoned.
///
/// What a byte search's own shift constants are written as: three lanes named
/// and thirteen left standing for anything at all. A poisoned lane is
/// satisfied by whatever the splat writes, so the register the named lanes
/// agree on is one the constant stands for, and the whole of what a judge may
/// claim is what happens at the lanes that were named.
const POISONED_LANES: &str = include_str!("fixtures/vector-poisoned-lanes.ll");

/// A constant register whose named lanes disagree, with poison beside them.
///
/// Poison excuses the lanes it stands at and no others: two named lanes
/// carrying two bytes are two bytes whatever is poisoned around them, and no
/// step here writes such a register.
const POISONED_LANES_DIFFER: &str =
    include_str!("fixtures/vector-poisoned-lanes-differ.ll");

/// Four windows of one buffer compared against one broadcast needle and
/// combined, which is the shape a rare-byte prefilter's wide stride is
/// written as.
const LANE_WINDOW: &str = include_str!("fixtures/vector-lane-window.ll");

/// The same four windows, walked by a loop whose needle is broadcast once
/// outside it, which is the shape a rare-byte prefilter is really written as:
/// the needle escapes the block that reads it and the four windows do not.
const LANE_LOOP_WINDOW: &str =
    include_str!("fixtures/vector-lane-loop-window.ll");

/// A whole vector register joined at a block two edges enter.
///
/// The one shape that asks what file an edge's move is spelled for. PolyASM
/// numbers its three register files with one field and the opcode says which
/// is meant, so a move spelled for the integer file over a value in the
/// vector one copies the integer register carrying the same number, and the
/// answer is whatever that register held. Both arms compute something the
/// other cannot have left behind, so a move in the wrong file leaves the
/// wrong bytes wherever it is read.
const PHI_JOIN: &str = include_str!("fixtures/vector-phi-join.ll");

/// The same value carried round a loop instead, seeded by a constant splat.
///
/// The shape the packed searchers are written in: a register of all ones
/// entering the loop and the loop's own answer entering it every time after.
/// It differs from the join above in that the phi's own register is a source
/// of the edge that writes it, which is what an edge has to read before it
/// writes anything.
const PHI_CARRIED: &str = include_str!("fixtures/vector-phi-carried.ll");

/// One comparison read by two steps rather than one: combined into a mask and
/// gathered on its own beside it, in either order, and gathered twice.
///
/// A comparison is emitted where it is read, so a comparison two steps read is
/// emitted twice and its sides have to stand for both. Nothing above asks
/// that: every other fixture here reads each comparison exactly once, which is
/// the one arrangement under which counting comparisons and counting readers
/// answer the same number.
const LANE_TWICE: &str = include_str!("fixtures/vector-lane-twice.ll");

/// The four windows above, walked by a loop, and told apart afterwards.
///
/// The whole shape a rare-byte prefilter is written as. The four comparisons
/// are first combined into one mask that says whether any window holds the
/// needle, and then, only where one does, each is gathered again on its own to
/// say which. So every comparison is read twice, the second reading stands in
/// a block the first does not, and the sides all four share is a needle
/// broadcast outside the loop.
const LANE_WINDOW_TWICE: &str =
    include_str!("fixtures/vector-lane-window-twice.ll");

/// A comparison whose side is read once more after it, so the side's own last
/// use stands before the step the comparison becomes.
const LANE_KEPT: &str = include_str!("fixtures/vector-lane-kept.ll");

/// A comparison standing in one block and read in another, so the step it
/// becomes stands in a block that defines neither of its sides.
const LANE_ACROSS: &str = include_str!("fixtures/vector-lane-across.ll");

/// The same, with the comparison's block laid out after the block that reads
/// it, which is a layout LLVM is free to write. Three layouts: a branch whose
/// arms are written out of order, a loop whose body is written above its own
/// header, and a block no edge reaches standing between the two that matter.
const LANE_LATE_BLOCK: &str =
    include_str!("fixtures/vector-lane-late-block.ll");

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

/// Read-only bytes a run is lent, which is none: no fixture holds a constant.
const READ_ONLY_BYTES: u64 = 0;

/// What entering a record answers when nothing had to be done to enter it.
const ENTERED_UNCHANGED: u32 = 0;

/// How many values a host call leaves behind, which is none: none is reached.
const NO_ANSWERS: usize = 0;

/// Where a fixture's first operand buffer begins.
///
/// Past nothing this run places and short of the stack, and a whole multiple
/// of the widest register the file below carries, so no fixture's buffer is
/// ever the reason an access is refused.
const FIRST_BUFFER: u64 = 256;

/// How far apart two of a fixture's buffers are placed.
const BUFFER_STRIDE: u64 = 256;

/// The bytes one guest run is lent, and what it leaves in them.
#[derive(Clone, Debug)]
struct Lent {
    linear: [u8; LINEAR],
    registers: [u64; REGISTER_SET_WIDTH],
    vectors: Vec<u8>,
    width: NonZeroUsize,
}

impl Lent {
    /// Lends zeroed memory, a zeroed file, and a vector file of this width.
    fn new(width: NonZeroUsize) -> Self {
        Self {
            linear: [0; LINEAR],
            registers: [0; REGISTER_SET_WIDTH],
            vectors: ::std::vec![0; REGISTER_SET_WIDTH * width.get()],
            width,
        }
    }
}

impl Environment for Lent {
    /// Declares the memory, the stack and the widest access this lends.
    ///
    /// The widest access is the vector register's own width, because a vector
    /// load moves a whole register and an environment declaring less would
    /// refuse the fixture rather than judge it.
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: LINEAR_WIDTH,
                stack_base: STACK_BASE,
                stack_bytes: STACK_BYTES,
                read_only_bytes: READ_ONLY_BYTES,
                max_access_bytes: u32::try_from(self.width.get())
                    .unwrap_or(u32::MAX),
            },
            ..Capabilities::default()
        }
    }

    /// Answers the memory a guest addresses.
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    /// Answers the register file a guest holds its integers in.
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Answers the third register file, which is what this judge lends for.
    fn vectors(&mut self) -> Option<Vectors<'_>> {
        Vectors::try_whole_registers(VectorFile {
            file: &mut self.vectors,
            width: self.width,
        })
    }

    /// Enters every record where it stands, ordering no relocation.
    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(ENTERED_UNCHANGED)
    }

    /// Answers nothing, because no fixture here reaches the host.
    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        Ok(NO_ANSWERS)
    }
}

/// Answers the tuning every fixture here is lowered under.
///
/// Optimization is off so that what the fixture spells is what the selection
/// meets: the idiom this judge is about is one LLVM's own folder rewrites,
/// and a judge reading a folded module would be judging the folder.
fn tuning(entry: &str) -> LlvmFrontendOptions {
    LlvmFrontendOptions {
        entry: entry.into(),
        opt_level: 0,
        ..LlvmFrontendOptions::default()
    }
}

/// Answers the bytes a loader places in guest memory before a run.
fn linked_data<P: Program>(program: &P) -> Vec<u8> {
    let bytes = Program::encoded(program)
        .expect("the program carries its own encoding")
        .to_vec();
    let view = decode_container(&bytes).expect("the container decodes");
    let sections =
        decode_sections(view.payload()).expect("the section table decodes");
    link(Linkable {
        sections: &sections,
        header: view.header(),
        heap_end: None,
    })
    .expect("the image links")
    .data
}

/// Answers where one fixture's `index`th buffer begins.
fn buffer(index: u64) -> u64 {
    FIRST_BUFFER + index * BUFFER_STRIDE
}

/// Lowers one record, runs it over the buffers named, and answers memory.
///
/// `placed` is what each buffer holds before the run, in the order the record
/// takes its pointer arguments; `leading` is whatever integer arguments come
/// before them. The buffers are handed to the guest as addresses, so a
/// fixture reads and writes them exactly as a caller would.
fn ran(
    source: &str,
    entry: &str,
    width: usize,
    leading: &[u64],
    placed: &[&[u8]],
) -> Vec<u8> {
    let Some(width) = NonZeroUsize::new(width) else {
        panic!("a vector register carries bytes");
    };
    let frontend = LlvmFrontend::new(tuning(entry));
    let program = frontend
        .translate(source.as_bytes())
        .expect("the scenario lowers");
    let mut lent = Lent::new(width);
    let data = linked_data(&program);
    match lent.linear.get_mut(..data.len()) {
        Some(window) => window.copy_from_slice(&data),
        None => panic!("a fixture's constants outgrow the lent memory"),
    }
    for (index, held) in leading.iter().enumerate() {
        lent.registers[index] = *held;
    }
    for (index, bytes) in placed.iter().enumerate() {
        let at = buffer(u64::try_from(index).unwrap_or(0));
        let start = at.try_to_usize().unwrap_or(0);
        match lent.linear.get_mut(start..start + bytes.len()) {
            Some(window) => window.copy_from_slice(bytes),
            None => panic!("a fixture's buffer outgrows the lent memory"),
        }
        lent.registers[leading.len() + index] = at;
    }
    let backend = InterpretBackend::default();
    backend
        .perform::<Lent>(&program, Reach::Loaded, &mut lent)
        .expect("the run stands");
    let memory = lent.linear.to_vec();
    if let Some(theirs) = lli_buffers(source, entry, leading, placed) {
        for (index, held) in theirs.iter().enumerate() {
            let at = u64::try_from(index).unwrap_or(0);
            let ours = read(&memory, at, held.len());
            assert_eq!(
                ours, *held,
                "{entry} leaves {ours:02x?} in its buffer {index} where \
                 {EVALUATOR} leaves {held:02x?}"
            );
        }
    }
    memory
}

/// What decides what a module means, where a claim is asked of it.
const EVALUATOR: &str = "lli";

/// How many driven modules this judge has written.
///
/// The count names the file each one is written to. Naming it after the
/// record and its arguments instead was tried and it is what the two bitmask
/// claims are: two tests drive one record over two different registers, the
/// name is the same for both, and the harness runs them at once — so one test
/// reads the module the other was halfway through writing, and the evaluator
/// answers a parse error about a line that was never finished. A counter is
/// unique by what it is rather than by what nobody happened to repeat.
static DRIVEN: AtomicUsize = AtomicUsize::new(0);

/// Answers the argument types one record's signature names, in order.
///
/// Read off the module text rather than declared beside every call, because
/// the text is what both evaluators are handed and a declaration beside the
/// call is a second opinion about the same signature. A fixture whose
/// arguments this cannot find is a fixture nothing here can drive, and it
/// says so where it looks.
fn signature<'a>(source: &'a str, entry: &str) -> Vec<&'a str> {
    let named = format!(" @{entry}(");
    let Some(at) = source.find(&named) else {
        panic!("{entry} is not defined in the module this judge was handed");
    };
    let open = at + named.len();
    let Some(close) = source[open..].find(')') else {
        panic!("{entry} names an argument list nothing closes");
    };
    source[open..open + close]
        .split(',')
        .filter(|held| !held.trim().is_empty())
        .map(|held| held.trim().split_whitespace().next().unwrap_or_default())
        .collect()
}

/// Answers what `lli` leaves in the same buffers, or nothing where the module
/// excuses the question.
///
/// # Why this judge needed a second evaluator at all
///
/// Every claim in this file was a count written by hand beside the fixture,
/// which settles what the fixture *should* leave in memory and settles it
/// twice over: once when the fixture was written and once when the count was.
/// A lane order read backwards, a mask applied to the wrong side or a splat
/// of the wrong byte is a wrong answer in the lowering and a wrong count
/// beside it, and the two agree. So the ninety-odd bodies here were judged
/// against nobody: `tests/against_lli.rs` carries the only evaluator that
/// decides what a module means and its subject answers through a register,
/// which no vector body does.
///
/// This is that evaluator, asked the way a vector body answers: the same
/// buffers are allocated, filled with the same bytes and handed to the same
/// record, and what LLVM's own evaluator leaves in them is read back one byte
/// at a time. A lowering and a hand-written count that are wrong together
/// answer differently from this.
///
/// # What is excused, and why the excuse is the module's own word
///
/// A module naming `poison` or `undef` is not asked. A poisoned lane is
/// satisfied by whatever bytes stand at it, so two evaluators owe each other
/// no agreement there and a byte comparison would report a disagreement about
/// a lane neither of them is wrong about. The excuse is keyed on the module
/// text and never on the call site, because it is a property of what the
/// fixture spells: a fixture that stops naming poison starts being asked, and
/// nothing has to remember to ask it.
fn lli_buffers(
    source: &str,
    entry: &str,
    leading: &[u64],
    placed: &[&[u8]],
) -> Option<Vec<Vec<u8>>> {
    if source.contains("poison") || source.contains("undef") {
        return None;
    }
    let types = signature(source, entry);
    assert_eq!(
        types.len(),
        leading.len() + placed.len(),
        "{entry} is driven at an arity its signature does not name"
    );
    let mut driver = String::from(source);
    driver.push_str(
        "\n@polytime_lane_format = private unnamed_addr constant [6 x i8] \
         c\"%llu\\0A\\00\"\ndeclare i32 @printf(ptr, ...)\ndefine i32 \
         @main() {\nentry:\n",
    );
    for (index, bytes) in placed.iter().enumerate() {
        let held = bytes.len().max(1);
        driver.push_str(&format!(
            "  %b{index} = alloca [{held} x i8], align 64\n"
        ));
    }
    for (index, bytes) in placed.iter().enumerate() {
        for (at, byte) in bytes.iter().enumerate() {
            driver.push_str(&format!(
                "  %w{index}_{at} = getelementptr i8, ptr %b{index}, i64 \
                 {at}\n  store i8 {byte}, ptr %w{index}_{at}\n"
            ));
        }
    }
    let mut spelled = Vec::new();
    for (index, held) in leading.iter().enumerate() {
        let spelling = types.get(index).copied().unwrap_or("i64");
        spelled.push(format!("{spelling} {held}"));
    }
    for index in 0..placed.len() {
        spelled.push(format!("ptr %b{index}"));
    }
    driver.push_str(&format!("  call void @{entry}({})\n", spelled.join(", ")));
    for (index, bytes) in placed.iter().enumerate() {
        for at in 0..bytes.len() {
            driver.push_str(&format!(
                "  %r{index}_{at} = getelementptr i8, ptr %b{index}, i64 \
                 {at}\n  %v{index}_{at} = load i8, ptr %r{index}_{at}\n  \
                 %z{index}_{at} = zext i8 %v{index}_{at} to i64\n  call i32 \
                 (ptr, ...) @printf(ptr @polytime_lane_format, i64 \
                 %z{index}_{at})\n"
            ));
        }
    }
    driver.push_str("  ret i32 0\n}\n");

    let driven = DRIVEN.fetch_add(1, Ordering::Relaxed);
    let at = ::std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("polytime-lane-{entry}-{driven}.ll"));
    ::std::fs::write(&at, driver).expect("the driven module reaches a file");
    let read = ::std::process::Command::new(EVALUATOR)
        .arg(&at)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "this judge needs {EVALUATOR} and it is not on this machine \
                 ({error}); what a module means cannot be settled without it"
            )
        });
    assert!(
        read.status.success(),
        "{EVALUATOR} would not run {entry}: {}",
        String::from_utf8_lossy(&read.stderr)
    );
    let printed = String::from_utf8_lossy(&read.stdout);
    let mut bytes = printed.split_whitespace().map(|held| {
        held.parse::<u8>()
            .unwrap_or_else(|_| panic!("{EVALUATOR} printed {held:?}"))
    });
    let mut answered = Vec::new();
    for held in placed {
        let mut buffer = Vec::new();
        for _ in 0..held.len() {
            match bytes.next() {
                Some(byte) => buffer.push(byte),
                None => panic!(
                    "{EVALUATOR} printed fewer bytes than {entry} \
                                was handed"
                ),
            }
        }
        answered.push(buffer);
    }
    assert!(
        bytes.next().is_none(),
        "{EVALUATOR} printed more bytes than {entry} was handed"
    );
    Some(answered)
}

/// Answers the `index`th buffer's first `width` bytes after a run.
fn read(memory: &[u8], index: u64, width: usize) -> Vec<u8> {
    let start = buffer(index).try_to_usize().unwrap_or(0);
    memory
        .get(start..start + width)
        .map(<[u8]>::to_vec)
        .unwrap_or_default()
}

/// Answers every framed instruction of one record in an emitted image.
fn frames(source: &str, entry: &str) -> Vec<Opcode> {
    let frontend = LlvmFrontend::new(tuning(entry));
    let program = frontend
        .translate(source.as_bytes())
        .expect("the scenario lowers");
    let image = Program::encoded(&program)
        .expect("the program carries its own encoding")
        .to_vec();
    let view = decode_container(&image).expect("the image is a container");
    let sections =
        decode_sections(view.payload()).expect("the image has a section table");
    for section in &sections {
        let Ok(decoded) = decode_executable(section) else {
            continue;
        };
        for function in decoded.functions() {
            if function.name() != entry {
                continue;
            }
            let held = instructions(function.code(), function.code_size())
                .expect("the record frames");
            return held.map(|frame| frame.opcode()).collect();
        }
    }
    panic!("the image defines no record named {entry}");
}

/// Whether one module lowers at all, with no stub standing in for it.
///
/// Stubbing is on by default, and a stubbed body is a trap that lowers
/// without complaint, so a refusal this judge is about would be invisible
/// under it. Turning it off is what makes the refusal reach the caller.
///
/// The question is asked of a whole module and never of one record in it,
/// because a translation refuses on the first body it cannot spell whatever
/// the entry names. That is why every refused shape below is a module of its
/// own: two of them in one file would answer the same refusal, and a test
/// naming either would pass without the shape it names ever being read.
fn lowers(source: &str) -> bool {
    let mut options = tuning("");
    options.stub_unlowerable = false;
    LlvmFrontend::new(options)
        .translate(source.as_bytes())
        .is_ok()
}

/// What one module is refused with, or nothing where it lowers.
///
/// The words and not the bit, because a body that outgrows the register file
/// and one that names a step this frontend has no spelling for are two
/// different answers and `lowers` gives them the same one.
fn refusal(source: &str) -> Option<String> {
    let mut options = tuning("");
    options.stub_unlowerable = false;
    LlvmFrontend::new(options)
        .translate(source.as_bytes())
        .err()
        .map(|error| ::std::format!("{error}"))
}

/// The bytes one sixteen-lane fixture is handed, chosen so no two agree.
fn distinct() -> Vec<u8> {
    (0..16u8)
        .map(|lane| lane.wrapping_mul(17).wrapping_add(3))
        .collect()
}

/// A second sixteen-lane pattern, chosen so `and` and `or` differ everywhere.
fn masked() -> Vec<u8> {
    (0..16u8)
        .map(|lane| lane.wrapping_mul(29).wrapping_add(101))
        .collect()
}

#[test]
fn a_splatted_byte_reaches_every_lane_of_the_register() {
    for seed in [0x00u64, 0x01, 0x7f, 0x80, 0xff, 0x1ff] {
        let memory = ran(SPLAT, "splat_bytes", 16, &[seed], &[&[0u8; 16]]);
        let lane = u8::try_from(seed & 0xff).unwrap_or(0);

        assert_eq!(
            read(&memory, 0, 16),
            ::std::vec![lane; 16],
            "a splat of {seed:#x} fills every lane with {lane:#x}"
        );
    }
}

#[test]
fn a_splat_of_zero_is_told_apart_from_a_register_nobody_wrote() {
    let memory = ran(SPLAT, "splat_bytes", 16, &[0], &[&[0xabu8; 16]]);

    assert_eq!(
        read(&memory, 0, 16),
        ::std::vec![0u8; 16],
        "a splat of zero overwrites what the buffer held"
    );
}

#[test]
fn a_splatted_mask_keeps_exactly_the_bits_the_byte_names() {
    let held = distinct();
    for seed in [0x0fu64, 0xf0, 0x55, 0xff] {
        let memory = ran(
            SPLAT,
            "splat_then_conjoin",
            16,
            &[seed],
            &[&held, &[0u8; 16]],
        );
        let lane = u8::try_from(seed & 0xff).unwrap_or(0);
        let expected: Vec<u8> = held.iter().map(|byte| byte & lane).collect();

        assert_eq!(
            read(&memory, 1, 16),
            expected,
            "masking by {lane:#x} keeps the bits it names"
        );
    }
}

#[test]
fn a_vector_conjunction_is_lane_by_lane_and_not_a_word_of_it() {
    let left = distinct();
    let right = masked();
    let memory = ran(BITWISE, "conjoin", 16, &[], &[&left, &right, &[0u8; 16]]);
    let expected: Vec<u8> = left
        .iter()
        .zip(&right)
        .map(|(first, second)| first & second)
        .collect();

    assert_eq!(read(&memory, 2, 16), expected);
}

#[test]
fn a_vector_disjunction_is_lane_by_lane_and_never_the_conjunction() {
    let left = distinct();
    let right = masked();
    let memory = ran(BITWISE, "disjoin", 16, &[], &[&left, &right, &[0u8; 16]]);
    let expected: Vec<u8> = left
        .iter()
        .zip(&right)
        .map(|(first, second)| first | second)
        .collect();
    let conjunction: Vec<u8> = left
        .iter()
        .zip(&right)
        .map(|(first, second)| first & second)
        .collect();

    assert_ne!(expected, conjunction, "the two fixtures differ everywhere");
    assert_eq!(read(&memory, 2, 16), expected);
}

#[test]
fn a_whole_register_moves_through_memory_with_every_byte_kept() {
    let held = distinct();
    let memory = ran(BITWISE, "copy_through", 16, &[], &[&held, &[0u8; 16]]);

    assert_eq!(read(&memory, 1, 16), held, "all sixteen bytes moved");
}

#[test]
fn a_splat_at_two_hundred_and_fifty_six_bits_fills_thirty_two_lanes() {
    let memory = ran(WIDE, "splat_thirty_two", 32, &[0x5a], &[&[0u8; 32]]);

    assert_eq!(read(&memory, 0, 32), ::std::vec![0x5au8; 32]);
}

#[test]
fn a_splat_at_five_hundred_and_twelve_bits_fills_sixty_four_lanes() {
    let memory = ran(WIDE, "splat_sixty_four", 64, &[0xa5], &[&[0u8; 64]]);

    assert_eq!(read(&memory, 0, 64), ::std::vec![0xa5u8; 64]);
}

#[test]
fn every_width_reaches_the_step_its_own_width_names() {
    for (source, entry, splat, store) in [
        (
            SPLAT,
            "splat_bytes",
            Opcode::VectorSplat8X128,
            Opcode::VectorStoreX128,
        ),
        (
            WIDE,
            "splat_thirty_two",
            Opcode::VectorSplat8X256,
            Opcode::VectorStoreX256,
        ),
        (
            WIDE,
            "splat_sixty_four",
            Opcode::VectorSplat8X512,
            Opcode::VectorStoreX512,
        ),
    ] {
        let held = frames(source, entry);

        assert!(
            held.contains(&splat),
            "{entry} reaches {splat:?}, and emitted {held:?}"
        );
        assert!(
            held.contains(&store),
            "{entry} reaches {store:?}, and emitted {held:?}"
        );
    }
}

#[test]
fn the_bitwise_pair_reaches_two_different_steps() {
    let conjoined = frames(BITWISE, "conjoin");
    let disjoined = frames(BITWISE, "disjoin");

    assert!(conjoined.contains(&Opcode::VectorAndX128), "{conjoined:?}");
    assert!(!conjoined.contains(&Opcode::VectorOrX128), "{conjoined:?}");
    assert!(disjoined.contains(&Opcode::VectorOrX128), "{disjoined:?}");
    assert!(!disjoined.contains(&Opcode::VectorAndX128), "{disjoined:?}");
}

#[test]
fn a_vector_load_and_store_never_become_a_word_at_a_time() {
    let held = frames(BITWISE, "copy_through");

    assert!(held.contains(&Opcode::VectorLoadX128), "{held:?}");
    assert!(held.contains(&Opcode::VectorStoreX128), "{held:?}");
    assert!(
        !held.contains(&Opcode::XLoad64LeO32),
        "{held:?} moved no word by hand"
    );
    assert!(
        !held.contains(&Opcode::XStore64LeO32),
        "{held:?} moved no word by hand"
    );
}

#[test]
fn the_shapes_this_judge_refuses_are_told_apart_from_a_module_it_accepts() {
    assert!(
        lowers(SPLAT) && lowers(BITWISE) && lowers(WIDE),
        "the question this judge asks has a yes as well as a no"
    );
}

#[test]
fn a_lane_order_naming_fewer_lanes_than_the_register_holds_is_refused() {
    assert!(
        lowers(REVERSED),
        "an order naming every lane of the register is one this spells"
    );
    assert!(
        !lowers(REVERSED_WIDE),
        "a two-hundred-and-fifty-six bit lane order is unsettled"
    );
}

#[test]
fn a_lane_order_that_is_almost_a_broadcast_reaches_the_order_and_not_the_splat()
{
    for (source, entry) in [
        (INSERT_THEN_REVERSE, "insert_then_reverse"),
        (ALMOST_BROADCAST, "insert_then_almost_broadcast"),
    ] {
        let held = frames(source, entry);
        assert!(
            held.contains(&Opcode::VectorShuffle8X128),
            "{entry} spells its order as the order it is"
        );
        assert!(
            !held.contains(&Opcode::VectorSplat8X128),
            "{entry} takes one lane from somewhere else and is no broadcast"
        );
    }
    let held = frames(UNDEFINED_LANE, "insert_then_undefined_lane");
    assert!(
        held.contains(&Opcode::VectorSplat8X128),
        "{held:?} spreads the lowest lane, which is one of the values the \
         undefined lane permits and the only one that is a single step"
    );
    assert!(
        !held.contains(&Opcode::VectorShuffle8X128),
        "{held:?} pays no sixteen byte order for a lane nothing reads"
    );
}

#[test]
fn a_broadcast_of_a_lane_above_the_lowest_is_refused() {
    assert!(
        !lowers(HIGHER_LANE),
        "the splat step reads the low byte and never a higher lane"
    );
}

/// A broadcast of a register that arrived whole is spelled as the order it
/// is.
///
/// The splat reads a byte out of an integer register, so it answers a
/// broadcast only where the body held the lane as a scalar first. A register
/// loaded from memory never did, and this shape stood refused for that
/// reason: the step that would have read the lane had no register to read it
/// from.
///
/// It needs no scalar, because a broadcast's order names the lowest lane once
/// per lane and that is a constant lane order. So it reaches the order rather
/// than the splat, with the one register standing as both sources, and the
/// right source is named and never read. `through_memory.rs` holds what it
/// answers against `lli` at four blocks of lanes; here is where the shape of
/// the answer is stated.
#[test]
fn a_broadcast_of_a_register_that_arrived_whole_reaches_the_order() {
    let held = frames(LANE_ELSEWHERE, "broadcast_from_a_load");
    assert!(
        held.contains(&Opcode::VectorShuffle8X128),
        "a broadcast of a loaded register spells its order as the order it is"
    );
    assert!(
        !held.contains(&Opcode::VectorSplat8X128),
        "a splat reads an integer register and never a vector's own lane"
    );
}

/// A row that reads no lanes takes a register whose lanes are not bytes.
///
/// Every settled vector step that reads lanes names byte lanes, and a wider
/// lane reaching one of them would be an answer to a question the source
/// asked differently. A conjunction reads no lanes: it combines every bit of
/// a register at once, and eight sixteen-bit lanes and sixteen bytes are the
/// same hundred and twenty-eight bits to it, to the load that brought them
/// and to the store that takes them away.
///
/// So the width this body was refused for is a width it never asked about.
/// `through_memory.rs` holds what it answers against `lli` at two pairs of
/// blocks; here is where the shape of the answer is stated, and the shift
/// beside it is the row that does read lanes and still asks for bytes.
#[test]
fn a_lane_that_is_not_a_byte_reaches_the_rows_that_read_no_lanes() {
    let held = frames(HALF_LANES, "half_lanes");
    assert!(
        held.contains(&Opcode::VectorAndX128),
        "a conjunction over wider lanes is a conjunction over the register"
    );
    assert!(
        held.contains(&Opcode::VectorLoadX128)
            && held.contains(&Opcode::VectorStoreX128),
        "the register it combines arrives and leaves whole"
    );
    assert!(
        !lowers(HALF_LANE_SHIFT),
        "a shift states one count per lane and this tree's lanes are bytes"
    );
}

#[test]
fn a_lane_read_out_of_a_register_is_the_byte_that_lane_holds() {
    let held = spanning(16, 17, 3);
    for pick in [0_u64, 3, 9, 15] {
        let at = pick.try_to_usize().unwrap_or(0);
        let expected = u64::from(held.get(3).copied().unwrap_or(0))
            | (u64::from(held.get(at).copied().unwrap_or(0)) << 8);
        let memory = ran(
            LANE_OUT,
            "lanes_read_out_of_a_register",
            16,
            &[pick],
            &[&held, &[0u8; 8]],
        );
        assert_eq!(word(&memory, 1), expected, "lane {pick} answers its byte");
    }
}

#[test]
fn a_register_read_as_two_words_answers_the_bytes_each_word_holds() {
    let held = spanning(16, 17, 3);
    let low = <[u8; 8]>::try_from(held.get(0..8).unwrap_or(&[]))
        .map(u64::from_le_bytes)
        .unwrap_or(0);
    let high = <[u8; 8]>::try_from(held.get(8..16).unwrap_or(&[]))
        .map(u64::from_le_bytes)
        .unwrap_or(0);
    assert_ne!(low, high, "the fixture's two words differ");

    let memory = ran(
        LANE_HALVES,
        "lanes_of_eight_bytes",
        16,
        &[],
        &[&held, &[0u8; 8]],
    );
    assert_eq!(word(&memory, 1), low ^ high);
}

#[test]
fn a_lane_written_into_a_register_leaves_every_other_lane_alone() {
    let held = spanning(16, 17, 3);
    let byte = 0xa5_u64;
    for pick in [0_u64, 5, 11, 15] {
        let mut expected = held.clone();
        if let Some(place) = expected.get_mut(5) {
            *place = 0xa5;
        }
        if let Some(place) = expected.get_mut(pick.try_to_usize().unwrap_or(0))
        {
            *place = 0xa5;
        }
        let memory = ran(
            LANE_WRITTEN,
            "lanes_written_into_a_register",
            16,
            &[pick, byte],
            &[&held, &[0u8; 16]],
        );
        assert_eq!(read(&memory, 1, 16), expected, "lane {pick} is written");
    }
}

#[test]
fn a_width_no_vector_register_carries_stops_at_its_own_last_byte() {
    assert!(
        lowers(NINETY_SIX),
        "a byte vector narrower than a register is moved through the window"
    );
    let held = ::std::vec![0xabu8; 16];
    let memory = ran(NINETY_SIX, "splat_ninety_six", 16, &[0x5a], &[&held]);
    let mut expected = ::std::vec![0x5au8; 12];
    expected.extend_from_slice(&[0xab; 4]);

    assert_eq!(
        read(&memory, 0, 16),
        expected,
        "twelve bytes are written and the four above them are not"
    );
}

/// A pattern of `bytes` lanes in which no two neighbours agree.
fn spanning(bytes: usize, stride: u8, offset: u8) -> Vec<u8> {
    (0..bytes)
        .map(|lane| {
            u8::try_from(lane)
                .unwrap_or(0)
                .wrapping_mul(stride)
                .wrapping_add(offset)
        })
        .collect()
}

/// A second pattern agreeing with `held` on every third lane and nowhere
/// else.
///
/// Both answers a comparison can give are in one run, so a lowering that
/// answered all ones everywhere and one that answered nothing anywhere are
/// two different failures rather than one.
fn partly_agreeing(held: &[u8]) -> Vec<u8> {
    held.iter()
        .enumerate()
        .map(|(lane, byte)| if lane % 3 == 0 { *byte } else { byte ^ 0x5a })
        .collect()
}

/// The whole lanes a byte-wise equality of two runs answers.
fn agreeing(left: &[u8], right: &[u8]) -> Vec<u8> {
    left.iter()
        .zip(right)
        .map(|(first, second)| if first == second { 0xff } else { 0x00 })
        .collect()
}

/// The mask one run of lanes gathers, the lowest lane in the lowest bit.
fn gathered(held: &[u8]) -> u64 {
    held.iter()
        .enumerate()
        .filter(|(_lane, byte)| **byte & 0x80 != 0)
        .filter_map(|(lane, _byte)| u32::try_from(lane).ok())
        .filter_map(|lane| 1_u64.checked_shl(lane))
        .fold(0_u64, |gathered, bit| gathered | bit)
}

/// Answers the little-endian word one buffer's first eight bytes spell.
fn word(memory: &[u8], index: u64) -> u64 {
    let held = read(memory, index, 8);
    <[u8; 8]>::try_from(held.as_slice())
        .map(u64::from_le_bytes)
        .unwrap_or(0)
}

#[test]
fn a_byte_comparison_answers_a_whole_lane_or_none_of_it() {
    for (entry, bytes) in [
        ("compare_bytes", 16_usize),
        ("compare_thirty_two", 32),
        ("compare_sixty_four", 64),
    ] {
        let left = spanning(bytes, 17, 3);
        let right = partly_agreeing(&left);
        let expected: Vec<u8> = left
            .iter()
            .zip(&right)
            .map(|(first, second)| if first == second { 0xff } else { 0x00 })
            .collect();
        assert!(
            expected.contains(&0xff) && expected.contains(&0x00),
            "{entry} is asked a comparison with both answers in it"
        );

        let memory = ran(
            COMPARE,
            entry,
            bytes,
            &[],
            &[&left, &right, &::std::vec![0u8; bytes]],
        );

        assert_eq!(read(&memory, 2, bytes), expected, "{entry}");
    }
}

#[test]
fn a_comparison_reaches_the_step_its_own_width_names() {
    for (entry, opcode) in [
        ("compare_bytes", Opcode::VectorCompareEq8X128),
        ("compare_thirty_two", Opcode::VectorCompareEq8X256),
        ("compare_sixty_four", Opcode::VectorCompareEq8X512),
    ] {
        let held = frames(COMPARE, entry);

        assert!(held.contains(&opcode), "{entry} emitted {held:?}");
    }
}

#[test]
fn a_comparison_and_the_mask_it_feeds_are_two_steps_and_not_a_branch() {
    let left = spanning(16, 17, 3);
    let right = partly_agreeing(&left);
    let kept = spanning(16, 29, 101);
    let expected: Vec<u8> = kept
        .iter()
        .zip(left.iter().zip(&right))
        .map(
            |(held, (first, second))| {
                if first == second { *held } else { 0x00 }
            },
        )
        .collect();

    let memory = ran(
        COMPARE,
        "compare_then_mask",
        16,
        &[],
        &[&left, &right, &kept, &[0u8; 16]],
    );

    assert_eq!(read(&memory, 3, 16), expected);
    let held = frames(COMPARE, "compare_then_mask");
    assert!(held.contains(&Opcode::VectorCompareEq8X128), "{held:?}");
    assert!(held.contains(&Opcode::VectorAndX128), "{held:?}");
}

#[test]
fn a_comparison_the_vector_registry_carries_no_row_for_is_refused() {
    assert!(
        !lowers(COMPARE_ORDERING),
        "the registry carries an equality and no ordering"
    );
}

#[test]
fn a_comparison_widened_with_zeroes_is_not_the_one_that_is_carried() {
    assert!(
        !lowers(COMPARE_WIDENED),
        "the equality answers all of a lane and a zero extension answers one"
    );
}

#[test]
fn a_bitmask_gathers_each_lane_high_bit_with_the_lowest_lane_lowest() {
    for (entry, bytes) in [
        ("bitmask_bytes", 16_usize),
        ("bitmask_thirty_two", 32),
        ("bitmask_sixty_four", 64),
    ] {
        let held = spanning(bytes, 17, 3);
        let expected = gathered(&held);
        assert_ne!(expected, 0, "{entry} is asked lanes that set the bit");

        let memory = ran(BITMASK, entry, bytes, &[], &[&held, &[0u8; 8]]);

        assert_eq!(word(&memory, 1), expected, "{entry}");
    }
}

#[test]
fn a_bitmask_of_lanes_that_carry_no_high_bit_is_told_apart_from_a_failure() {
    let held = ::std::vec![0x7fu8; 16];

    let memory = ran(BITMASK, "bitmask_bytes", 16, &[], &[&held, &[0xffu8; 8]]);

    assert_eq!(
        word(&memory, 1),
        0,
        "no lane carries the bit, and the buffer held ones before the run"
    );
}

#[test]
fn a_bitmask_reaches_the_step_its_own_width_names() {
    for (entry, opcode) in [
        ("bitmask_bytes", Opcode::VectorBitmask8X128),
        ("bitmask_thirty_two", Opcode::VectorBitmask8X256),
        ("bitmask_sixty_four", Opcode::VectorBitmask8X512),
    ] {
        let held = frames(BITMASK, entry);

        assert!(held.contains(&opcode), "{entry} emitted {held:?}");
    }
}

#[test]
fn a_bitmask_of_a_lanes_own_sign_is_the_gather_alone_and_names_no_equality() {
    let held = frames(BITMASK, "bitmask_bytes");

    assert!(held.contains(&Opcode::VectorBitmask8X128), "{held:?}");
    assert!(
        !held.contains(&Opcode::VectorCompareEq8X128),
        "a lane's own sign is the bit already, so nothing is compared: \
         {held:?}"
    );
}

#[test]
fn a_bitmask_of_an_equality_is_the_comparison_and_the_gather_both() {
    let held = frames(BITMASK_EQUAL, "bitmask_equal_bytes");

    assert!(
        held.contains(&Opcode::VectorCompareEq8X128),
        "the equality writes the bit the gather then reads: {held:?}"
    );
    assert!(held.contains(&Opcode::VectorBitmask8X128), "{held:?}");
}

#[test]
fn a_bitmask_of_an_equality_reaches_the_steps_its_own_width_names() {
    for (entry, equality, bitmask) in [
        (
            "bitmask_equal_bytes",
            Opcode::VectorCompareEq8X128,
            Opcode::VectorBitmask8X128,
        ),
        (
            "bitmask_equal_thirty_two",
            Opcode::VectorCompareEq8X256,
            Opcode::VectorBitmask8X256,
        ),
        (
            "bitmask_equal_sixty_four",
            Opcode::VectorCompareEq8X512,
            Opcode::VectorBitmask8X512,
        ),
    ] {
        let held = frames(BITMASK_EQUAL, entry);

        assert!(held.contains(&equality), "{entry} emitted {held:?}");
        assert!(held.contains(&bitmask), "{entry} emitted {held:?}");
    }
}

#[test]
fn a_bitmask_of_an_equality_names_the_lanes_that_agree_and_no_others() {
    for (entry, bytes) in [
        ("bitmask_equal_bytes", 16_usize),
        ("bitmask_equal_thirty_two", 32),
        ("bitmask_equal_sixty_four", 64),
    ] {
        let left = spanning(bytes, 17, 3);
        let right = partly_agreeing(&left);
        let agreeing: Vec<u8> = left
            .iter()
            .zip(&right)
            .map(|(first, second)| if first == second { 0xff } else { 0x00 })
            .collect();
        let expected = gathered(&agreeing);
        assert_ne!(expected, 0, "{entry} is asked lanes that agree");
        assert_ne!(
            expected,
            gathered(&left),
            "{entry} tells the equality's answer apart from its left side's \
             own signs"
        );

        let memory = ran(
            BITMASK_EQUAL,
            entry,
            bytes,
            &[],
            &[&left, &right, &[0u8; 8]],
        );

        assert_eq!(word(&memory, 2), expected, "{entry}");
    }
}

#[test]
fn a_bitmask_of_an_equality_against_a_broadcast_finds_the_byte_it_spreads() {
    let needle = 0x5au8;
    let mut held = spanning(16, 17, 3);
    for lane in [1_usize, 7, 12] {
        match held.get_mut(lane) {
            Some(byte) => *byte = needle,
            None => panic!("the fixture holds sixteen lanes"),
        }
    }
    let agreeing: Vec<u8> = held
        .iter()
        .map(|byte| if *byte == needle { 0xff } else { 0x00 })
        .collect();
    let expected = gathered(&agreeing);

    let memory = ran(
        BITMASK_EQUAL,
        "bitmask_splatted_needle",
        16,
        &[u64::from(needle)],
        &[&held, &[0u8; 8]],
    );

    assert_eq!(word(&memory, 1), expected);
}

#[test]
fn a_bitmask_of_an_inequality_names_the_lanes_that_differ_and_no_others() {
    for (entry, bytes) in [
        ("bitmask_unequal_bytes", 16_usize),
        ("bitmask_unequal_thirty_two", 32),
        ("bitmask_unequal_sixty_four", 64),
    ] {
        let left = spanning(bytes, 17, 3);
        let right = partly_agreeing(&left);
        let differing: Vec<u8> = left
            .iter()
            .zip(&right)
            .map(|(first, second)| if first == second { 0x00 } else { 0xff })
            .collect();
        let expected = gathered(&differing);
        assert_ne!(expected, 0, "{entry} is asked lanes that differ");
        assert_ne!(
            expected,
            gathered(&agreeing(&left, &right)),
            "{entry} tells the inequality apart from the equality it flips"
        );

        let memory = ran(
            BITMASK_UNEQUAL,
            entry,
            bytes,
            &[],
            &[&left, &right, &[0u8; 8]],
        );

        assert_eq!(word(&memory, 2), expected, "{entry}");
    }
}

#[test]
fn a_bitmask_of_an_inequality_is_the_equality_gathered_and_flipped() {
    for (entry, equality, bitmask) in [
        (
            "bitmask_unequal_bytes",
            Opcode::VectorCompareEq8X128,
            Opcode::VectorBitmask8X128,
        ),
        (
            "bitmask_unequal_thirty_two",
            Opcode::VectorCompareEq8X256,
            Opcode::VectorBitmask8X256,
        ),
        (
            "bitmask_unequal_sixty_four",
            Opcode::VectorCompareEq8X512,
            Opcode::VectorBitmask8X512,
        ),
    ] {
        let held = frames(BITMASK_UNEQUAL, entry);

        assert!(held.contains(&equality), "{entry} emitted {held:?}");
        assert!(held.contains(&bitmask), "{entry} emitted {held:?}");
        assert!(
            held.iter().any(|opcode| {
                matches!(
                    opcode,
                    Opcode::Xbxor32S8
                        | Opcode::Xbxor32S32
                        | Opcode::Xbxor64S8
                        | Opcode::Xbxor64S32
                )
            }),
            "{entry} flips the gather inside the instruction that reads it \
             and never through a register of its own: {held:?}"
        );
    }
}

#[test]
fn a_bitmask_of_an_inequality_against_zero_names_every_lane_holding_a_byte() {
    let mut held = spanning(16, 17, 3);
    for lane in [0_usize, 5, 15] {
        match held.get_mut(lane) {
            Some(byte) => *byte = 0,
            None => panic!("the fixture holds sixteen lanes"),
        }
    }
    let differing: Vec<u8> = held
        .iter()
        .map(|byte| if *byte == 0 { 0x00 } else { 0xff })
        .collect();
    let expected = gathered(&differing);

    let memory = ran(
        BITMASK_UNEQUAL,
        "bitmask_unequal_zero",
        16,
        &[],
        &[&held, &[0u8; 8]],
    );

    assert_eq!(word(&memory, 1), expected);
}

#[test]
fn a_gather_of_an_inequality_that_is_empty_is_told_apart_from_a_place() {
    let left = spanning(16, 17, 3);
    let differing = partly_agreeing(&left);
    let lowest = left
        .iter()
        .zip(&differing)
        .position(|(first, second)| first != second)
        .and_then(|lane| u64::try_from(lane).ok())
        .expect("the fixture's two runs part somewhere");

    let parted = ran(
        BITMASK_UNEQUAL,
        "bitmask_unequal_lowest",
        16,
        &[],
        &[&left, &differing, &[0u8; 8]],
    );
    let alike = ran(
        BITMASK_UNEQUAL,
        "bitmask_unequal_lowest",
        16,
        &[],
        &[&left, &left, &[0u8; 8]],
    );

    assert_eq!(
        word(&parted, 2),
        lowest,
        "the lowest lane that differs is the place a byte search answers"
    );
    assert_eq!(
        word(&alike, 2),
        u64::from(u64::BITS),
        "two runs alike in every lane leave the gather empty, which is the \
         one answer a search reads as no match at all"
    );
}

/// A flip reaching a bit no lane spoke for, seen where nothing masks it away.
///
/// The sixteen and thirty-two lane records above are read through a zero
/// extension, and this frontend spells that as a step that clears everything
/// above the width: a gather carrying a bit the lanes did not set answers the
/// same word either way, and the two evaluators agree because LLVM's `i16`
/// has no such bit either. So neither of them judges the flip's reach.
///
/// The sixty-four lane record reads the gather as the whole register with no
/// extension between, so every bit it carries is the answer. Two runs alike
/// in every lane must leave it empty and two that part in every lane must
/// fill it, and a flip counting one lane too many or too few answers neither.
#[test]
fn a_gather_of_an_inequality_over_a_whole_register_flips_the_lanes_and_no_more()
{
    let left = spanning(64, 17, 3);
    let apart: Vec<u8> = left.iter().map(|byte| byte.wrapping_add(1)).collect();

    let alike = ran(
        BITMASK_UNEQUAL,
        "bitmask_unequal_sixty_four",
        64,
        &[],
        &[&left, &left, &[0xffu8; 8]],
    );
    let parted = ran(
        BITMASK_UNEQUAL,
        "bitmask_unequal_sixty_four",
        64,
        &[],
        &[&left, &apart, &[0u8; 8]],
    );

    assert_eq!(
        word(&alike, 2),
        0,
        "no lane differs, and the buffer held ones before the run"
    );
    assert_eq!(
        word(&parted, 2),
        u64::MAX,
        "every lane differs, so every bit of the gather is the flip's"
    );
}

#[test]
fn a_bitmask_of_an_ordering_comparison_is_refused() {
    assert!(
        !lowers(BITMASK_ORDERING),
        "the vector registry carries an equality and no ordering"
    );
}

#[test]
fn a_bitmask_of_a_sign_comparison_against_a_register_is_refused() {
    assert!(
        !lowers(BITMASK_SIGNED_PAIR),
        "a lane's own high bit is what it is compared against zero, and a \
         register is no zero"
    );
}

#[test]
fn a_lane_order_counts_the_left_register_first_and_the_right_after_it() {
    let left = spanning(16, 17, 3);
    let right = spanning(16, 29, 101);
    let expected: Vec<u8> = (0..16)
        .map(|lane| {
            if lane % 2 == 0 {
                left[lane / 2]
            } else {
                right[lane / 2]
            }
        })
        .collect();

    let memory = ran(
        SHUFFLE,
        "interleave_low",
        16,
        &[],
        &[&left, &right, &[0u8; 16]],
    );

    assert_eq!(read(&memory, 2, 16), expected);
    let held = frames(SHUFFLE, "interleave_low");
    assert!(held.contains(&Opcode::VectorShuffle8X128), "{held:?}");
}

#[test]
fn an_order_naming_only_the_second_register_never_answers_the_first() {
    let left = spanning(16, 17, 3);
    let right = spanning(16, 29, 101);
    let mut expected = right.clone();
    expected.reverse();
    assert_ne!(expected, left, "the two registers hold different bytes");

    let memory = ran(
        SHUFFLE,
        "take_the_right",
        16,
        &[],
        &[&left, &right, &[0u8; 16]],
    );

    assert_eq!(read(&memory, 2, 16), expected);
}

#[test]
fn a_reversal_of_one_register_is_the_order_it_spells() {
    let held = spanning(16, 17, 3);
    let mut expected = held.clone();
    expected.reverse();

    let memory = ran(REVERSED, "reversed", 16, &[], &[&held, &[0u8; 16]]);

    assert_eq!(read(&memory, 1, 16), expected);
}

#[test]
fn a_lane_wise_shift_moves_every_lane_and_never_the_register_as_a_word() {
    let held = spanning(16, 17, 3);
    for (entry, expected) in [
        (
            "shift_left",
            held.iter().map(|byte| byte << 3).collect::<Vec<u8>>(),
        ),
        (
            "shift_right_unsigned",
            held.iter().map(|byte| byte >> 3).collect(),
        ),
        (
            "shift_right_signed",
            held.iter()
                .map(|byte| (byte.cast_signed() >> 3).cast_unsigned())
                .collect(),
        ),
    ] {
        let memory = ran(SHIFT, entry, 16, &[], &[&held, &[0u8; 16]]);

        assert_eq!(read(&memory, 0 + 1, 16), expected, "{entry}");
    }
}

#[test]
fn the_three_shift_directions_reach_three_different_steps() {
    for (entry, opcode) in [
        ("shift_left", Opcode::VectorShiftLeft8X128),
        (
            "shift_right_unsigned",
            Opcode::VectorShiftRightUnsigned8X128,
        ),
        ("shift_right_signed", Opcode::VectorShiftRightSigned8X128),
        ("shift_left_thirty_two", Opcode::VectorShiftLeft8X256),
        ("shift_left_sixty_four", Opcode::VectorShiftLeft8X512),
    ] {
        let held = frames(SHIFT, entry);

        assert!(held.contains(&opcode), "{entry} emitted {held:?}");
    }
}

#[test]
fn a_shift_at_the_two_wider_widths_moves_every_lane_it_holds() {
    for (entry, bytes, opcode) in [
        (
            "shift_left_thirty_two",
            32_usize,
            Opcode::VectorShiftLeft8X256,
        ),
        ("shift_left_sixty_four", 64, Opcode::VectorShiftLeft8X512),
        (
            "shift_right_unsigned_thirty_two",
            32,
            Opcode::VectorShiftRightUnsigned8X256,
        ),
        (
            "shift_right_unsigned_sixty_four",
            64,
            Opcode::VectorShiftRightUnsigned8X512,
        ),
        (
            "shift_right_signed_thirty_two",
            32,
            Opcode::VectorShiftRightSigned8X256,
        ),
        (
            "shift_right_signed_sixty_four",
            64,
            Opcode::VectorShiftRightSigned8X512,
        ),
    ] {
        let held = spanning(bytes, 17, 3);
        let expected: Vec<u8> =
            held.iter()
                .map(|byte| match opcode {
                    Opcode::VectorShiftLeft8X256
                    | Opcode::VectorShiftLeft8X512 => byte << 3,
                    Opcode::VectorShiftRightUnsigned8X256
                    | Opcode::VectorShiftRightUnsigned8X512 => byte >> 3,
                    _ => (byte.cast_signed() >> 3).cast_unsigned(),
                })
                .collect();

        let memory =
            ran(SHIFT, entry, bytes, &[], &[&held, &::std::vec![0u8; bytes]]);

        assert_eq!(read(&memory, 1, bytes), expected, "{entry}");
        assert!(frames(SHIFT, entry).contains(&opcode), "{entry}");
    }
}

#[test]
fn a_count_broadcast_across_the_lanes_is_the_byte_it_was_broadcast_from() {
    let held = spanning(16, 17, 3);
    for count in [0_u64, 1, 3, 7] {
        let expected: Vec<u8> = held.iter().map(|byte| byte << count).collect();

        let memory =
            ran(SHIFT, "shift_left_by", 16, &[count], &[&held, &[0u8; 16]]);

        assert_eq!(read(&memory, 1, 16), expected, "a shift by {count}");
    }
}

#[test]
fn a_broadcast_read_only_as_a_count_never_becomes_a_register_of_its_own() {
    let held = frames(SHIFT, "shift_left_by");

    assert!(held.contains(&Opcode::VectorShiftLeft8X128), "{held:?}");
    assert!(
        !held.contains(&Opcode::VectorSplat8X128),
        "{held:?} spread no count across lanes it never reads"
    );
}

#[test]
fn a_signed_shift_by_a_broadcast_count_keeps_each_lane_own_sign() {
    let held = spanning(16, 17, 3);
    let count = 2_u64;
    let expected: Vec<u8> = held
        .iter()
        .map(|byte| (byte.cast_signed() >> count).cast_unsigned())
        .collect();

    let memory = ran(
        SHIFT,
        "shift_right_signed_by",
        16,
        &[count],
        &[&held, &[0u8; 16]],
    );

    assert_eq!(read(&memory, 1, 16), expected);
}

#[test]
fn a_shift_counting_each_lane_apart_is_refused() {
    assert!(
        !lowers(SHIFT_APART),
        "PolyASM counts one shift for the register and not one per lane"
    );
}

#[test]
fn a_lane_order_held_in_a_register_answers_zero_where_it_names_no_lane() {
    let held = spanning(16, 17, 3);
    let order: Vec<u8> = (0..16u8)
        .map(|lane| {
            if lane % 4 == 3 {
                0x80 | lane
            } else {
                15 - lane
            }
        })
        .collect();
    let expected: Vec<u8> = order
        .iter()
        .map(|byte| {
            if byte & 0x80 != 0 {
                0
            } else {
                held[usize::from(byte % 16)]
            }
        })
        .collect();
    assert!(
        expected.contains(&0),
        "the order names lanes that answer zero"
    );

    let memory = ran(
        SWIZZLE,
        "swizzle_bytes",
        16,
        &[],
        &[&held, &order, &[0u8; 16]],
    );

    assert_eq!(read(&memory, 2, 16), expected);
    let framed = frames(SWIZZLE, "swizzle_bytes");
    assert!(framed.contains(&Opcode::VectorSwizzle8X128), "{framed:?}");
}

#[test]
fn a_lane_order_spelled_one_lane_at_a_time_is_one_step_and_not_sixteen() {
    let held = spanning(16, 17, 3);
    let order: Vec<u8> = (0..16u8).map(|lane| (lane * 7) % 16).collect();
    let expected: Vec<u8> = order
        .iter()
        .map(|byte| held[usize::from(byte % 16)])
        .collect();

    let memory = ran(
        GATHERED,
        "gathered_bytes",
        16,
        &[],
        &[&held, &order, &[0u8; 16]],
    );

    assert_eq!(read(&memory, 2, 16), expected);
    let framed = frames(GATHERED, "gathered_bytes");
    let spelled = frames(GATHERED, "masked_gathered_bytes");
    assert!(framed.contains(&Opcode::VectorSwizzle8X128), "{framed:?}");
    assert_eq!(
        framed.len(),
        11,
        "two loads, one shuffle, one store and the frame rows: {framed:?}"
    );
    assert!(
        spelled.len() > framed.len() * 16,
        "the lane-by-lane spelling this replaces is what it costs, and a \
         fold that saved nothing is one of them: {} against {}",
        spelled.len(),
        framed.len()
    );
}

#[test]
fn a_lane_order_cut_down_before_it_is_read_stays_spelled_lane_by_lane() {
    let held = spanning(16, 17, 3);
    let order: Vec<u8> = (0..16u8).map(|lane| lane.wrapping_mul(31)).collect();
    let expected: Vec<u8> = order
        .iter()
        .map(|byte| held[usize::from(byte % 16)])
        .collect();
    assert!(
        order.iter().any(|byte| *byte >= 16),
        "the order names bytes a shuffle would answer zero for"
    );

    let memory = ran(
        GATHERED,
        "masked_gathered_bytes",
        16,
        &[],
        &[&held, &order, &[0u8; 16]],
    );

    assert_eq!(read(&memory, 2, 16), expected);
    let framed = frames(GATHERED, "masked_gathered_bytes");
    assert!(
        !framed.contains(&Opcode::VectorSwizzle8X128),
        "a cut-down index answers a byte where a shuffle answers zero, so the \
         two are not one step: {framed:?}"
    );
}

#[test]
fn a_gather_whose_half_is_read_elsewhere_is_left_where_it_stands() {
    let held = spanning(16, 17, 3);
    let order: Vec<u8> = (0..16u8).map(|lane| (lane * 7) % 16).collect();
    let whole: Vec<u8> = order
        .iter()
        .map(|byte| held[usize::from(byte % 16)])
        .collect();

    let memory = ran(
        GATHERED,
        "gathered_bytes_read_twice",
        16,
        &[],
        &[&held, &order, &[0u8; 16], &[0u8; 16]],
    );

    assert_eq!(read(&memory, 2, 16), whole);
    assert_eq!(read(&memory, 3, 8), whole[..8].to_vec());
    let framed = frames(GATHERED, "gathered_bytes_read_twice");
    assert!(
        !framed.contains(&Opcode::VectorSwizzle8X128),
        "swallowing a half somebody else reads strands that reader: \
         {framed:?}"
    );
}

#[test]
fn a_body_holding_more_vectors_than_the_file_evicts_them_to_the_frame() {
    assert_eq!(
        refusal(CROWDED),
        None,
        "a body that outgrows the file is evicted and not refused"
    );
}

#[test]
fn an_evicted_vector_comes_back_whole_and_never_as_its_low_half() {
    let bytes: Vec<u8> = (0..256u32)
        .map(|byte| u8::try_from(byte % 251).unwrap_or(0).wrapping_add(1))
        .collect();
    let expected: Vec<u8> = (0..16usize)
        .map(|lane| {
            (0..16usize)
                .fold(0u8, |held, block| held | bytes[block * 16 + lane])
        })
        .collect();

    let memory = ran(CROWDED, "crowded", 16, &[], &[&bytes, &[0u8; 16]]);

    assert_eq!(read(&memory, 1, 16), expected);
}

#[test]
fn the_widths_this_frontend_reaches_are_the_ones_the_registry_settles() {
    for opcode in [
        Opcode::VectorSplat8X128,
        Opcode::VectorSplat8X256,
        Opcode::VectorSplat8X512,
        Opcode::VectorLoadX128,
        Opcode::VectorLoadX256,
        Opcode::VectorLoadX512,
        Opcode::VectorStoreX128,
        Opcode::VectorStoreX256,
        Opcode::VectorStoreX512,
        Opcode::VectorAndX128,
        Opcode::VectorAndX256,
        Opcode::VectorAndX512,
        Opcode::VectorOrX128,
        Opcode::VectorOrX256,
        Opcode::VectorOrX512,
        Opcode::VectorCompareEq8X128,
        Opcode::VectorCompareEq8X256,
        Opcode::VectorCompareEq8X512,
        Opcode::VectorBitmask8X128,
        Opcode::VectorBitmask8X256,
        Opcode::VectorBitmask8X512,
        Opcode::VectorShiftLeft8X128,
        Opcode::VectorShiftLeft8X256,
        Opcode::VectorShiftLeft8X512,
        Opcode::VectorShiftRightUnsigned8X128,
        Opcode::VectorShiftRightUnsigned8X256,
        Opcode::VectorShiftRightUnsigned8X512,
        Opcode::VectorShiftRightSigned8X128,
        Opcode::VectorShiftRightSigned8X256,
        Opcode::VectorShiftRightSigned8X512,
        Opcode::VectorSwizzle8X128,
        Opcode::VectorSwizzle8X256,
        Opcode::VectorSwizzle8X512,
        Opcode::VectorShuffle8X128,
        Opcode::VectorShuffle8X256,
        Opcode::VectorShuffle8X512,
    ] {
        assert!(
            !::polyasm_format::bank::banks(opcode).slots().is_empty(),
            "{opcode:?} declares the registers its schema names"
        );
        assert_ne!(
            ::polyasm_format::bank::banks(opcode).named(),
            0,
            "{opcode:?} names at least one register bank"
        );
    }
}

/// A pattern agreeing with `held` on every second lane and nowhere else.
///
/// The counterpart of [`partly_agreeing`], which agrees on every third. Two
/// runs that agree on different lanes are what tells a conjunction from a
/// disjunction and either of them from one side alone.
fn evenly_agreeing(held: &[u8]) -> Vec<u8> {
    held.iter()
        .enumerate()
        .map(|(lane, byte)| if lane % 2 == 0 { *byte } else { byte ^ 0x33 })
        .collect()
}

/// The lanes two runs of bytes both agree on, as whole lanes.
fn both(left: &[u8], right: &[u8], third: &[u8], fourth: &[u8]) -> Vec<u8> {
    left.iter()
        .zip(right)
        .zip(third.iter().zip(fourth))
        .map(|((first, second), (near, far))| {
            if first == second && near == far {
                0xff
            } else {
                0x00
            }
        })
        .collect()
}

/// The lanes either of two runs of bytes agrees on, as whole lanes.
fn either(left: &[u8], right: &[u8], third: &[u8], fourth: &[u8]) -> Vec<u8> {
    left.iter()
        .zip(right)
        .zip(third.iter().zip(fourth))
        .map(|((first, second), (near, far))| {
            if first == second || near == far {
                0xff
            } else {
                0x00
            }
        })
        .collect()
}

#[test]
fn a_conjunction_of_two_lane_comparisons_is_two_equalities_and_one_gather() {
    let held = frames(LANE_CONJUNCTION, "conjoined_lanes_bytes");

    assert_eq!(
        held.iter()
            .filter(|opcode| **opcode == Opcode::VectorCompareEq8X128)
            .count(),
        2,
        "each side is compared where it stands: {held:?}"
    );
    assert!(held.contains(&Opcode::VectorAndX128), "{held:?}");
    assert!(held.contains(&Opcode::VectorBitmask8X128), "{held:?}");
}

#[test]
fn a_conjunction_and_a_disjunction_of_lanes_reach_different_steps() {
    let conjoined = frames(LANE_CONJUNCTION, "conjoined_lanes_bytes");
    let disjoined = frames(LANE_CONJUNCTION, "disjoined_lanes_bytes");

    assert!(conjoined.contains(&Opcode::VectorAndX128), "{conjoined:?}");
    assert!(!conjoined.contains(&Opcode::VectorOrX128), "{conjoined:?}");
    assert!(disjoined.contains(&Opcode::VectorOrX128), "{disjoined:?}");
    assert!(!disjoined.contains(&Opcode::VectorAndX128), "{disjoined:?}");
}

#[test]
fn a_conjunction_of_lanes_reaches_the_steps_its_own_width_names() {
    for (entry, conjunction, bitmask) in [
        (
            "conjoined_lanes_bytes",
            Opcode::VectorAndX128,
            Opcode::VectorBitmask8X128,
        ),
        (
            "conjoined_lanes_thirty_two",
            Opcode::VectorAndX256,
            Opcode::VectorBitmask8X256,
        ),
        (
            "conjoined_lanes_sixty_four",
            Opcode::VectorAndX512,
            Opcode::VectorBitmask8X512,
        ),
    ] {
        let held = frames(LANE_CONJUNCTION, entry);

        assert!(held.contains(&conjunction), "{entry} emitted {held:?}");
        assert!(held.contains(&bitmask), "{entry} emitted {held:?}");
    }
}

#[test]
fn a_conjunction_of_lanes_names_the_lanes_both_comparisons_agree_on() {
    for (entry, bytes) in [
        ("conjoined_lanes_bytes", 16_usize),
        ("conjoined_lanes_thirty_two", 32),
        ("conjoined_lanes_sixty_four", 64),
    ] {
        let left = spanning(bytes, 17, 3);
        let right = partly_agreeing(&left);
        let third = spanning(bytes, 29, 101);
        let fourth = evenly_agreeing(&third);
        let expected = gathered(&both(&left, &right, &third, &fourth));
        assert_ne!(expected, 0, "{entry} is asked lanes both agree on");
        assert_ne!(
            expected,
            gathered(&either(&left, &right, &third, &fourth)),
            "{entry} tells a conjunction from a disjunction"
        );

        let memory = ran(
            LANE_CONJUNCTION,
            entry,
            bytes,
            &[],
            &[&left, &right, &third, &fourth, &[0u8; 8]],
        );

        assert_eq!(word(&memory, 4), expected, "{entry}");
    }
}

#[test]
fn a_disjunction_of_lanes_names_the_lanes_either_comparison_agrees_on() {
    let bytes = 16_usize;
    let left = spanning(bytes, 17, 3);
    let right = partly_agreeing(&left);
    let third = spanning(bytes, 29, 101);
    let fourth = evenly_agreeing(&third);
    let expected = gathered(&either(&left, &right, &third, &fourth));
    assert_ne!(
        expected,
        gathered(&both(&left, &right, &third, &fourth)),
        "a disjunction is told from a conjunction"
    );

    let memory = ran(
        LANE_CONJUNCTION,
        "disjoined_lanes_bytes",
        bytes,
        &[],
        &[&left, &right, &third, &fourth, &[0u8; 8]],
    );

    assert_eq!(word(&memory, 4), expected);
}

#[test]
fn a_combination_naming_the_later_comparison_first_keeps_what_both_read() {
    let bytes = 16_usize;
    let held = spanning(bytes, 17, 3);
    let first = partly_agreeing(&held);
    let second = evenly_agreeing(&held);
    let expected = gathered(&either(&held, &first, &held, &second));
    assert_ne!(expected, 0, "the fixture holds lanes that agree");

    let memory = ran(
        LANE_CONJUNCTION,
        "conjoined_needle_named_last_first",
        bytes,
        &[],
        &[&held, &first, &second, &[0u8; 8]],
    );

    assert_eq!(word(&memory, 3), expected);
}

#[test]
fn a_chain_of_disjunctions_keeps_the_needle_every_link_reads() {
    let bytes = 16_usize;
    let needle = spanning(bytes, 17, 3);
    let mut haystack = Vec::new();
    haystack.extend(partly_agreeing(&needle));
    haystack.extend(evenly_agreeing(&needle));
    haystack.extend(spanning(bytes, 29, 101));
    haystack.extend(needle.clone());
    let mut agreeing = ::std::vec![0u8; bytes];
    for chunk in haystack.chunks(bytes) {
        for (lane, byte) in chunk.iter().enumerate() {
            if needle.get(lane) == Some(byte)
                && let Some(held) = agreeing.get_mut(lane)
            {
                *held = 0xff;
            }
        }
    }
    let expected = gathered(&agreeing);
    assert_ne!(expected, 0, "the fixture holds lanes that agree");

    let memory = ran(
        LANE_CONJUNCTION,
        "disjoined_four_ways",
        bytes,
        &[],
        &[&haystack, &needle, &[0u8; 8]],
    );

    assert_eq!(word(&memory, 2), expected);
}

#[test]
fn a_comparison_gathered_in_another_block_still_has_both_its_sides() {
    let left = spanning(16, 17, 3);
    let right = partly_agreeing(&left);
    let agreeing: Vec<u8> = left
        .iter()
        .zip(&right)
        .map(|(first, second)| if first == second { 0xff } else { 0x00 })
        .collect();
    let expected = gathered(&agreeing);
    assert_ne!(expected, 0, "the fixture holds lanes that agree");

    let memory = ran(
        LANE_ACROSS,
        "a_comparison_gathered_in_another_block",
        16,
        &[0],
        &[&left, &right, &[0u8; 8]],
    );

    assert_eq!(word(&memory, 2), expected);
}

/// A comparison two steps read stands for both of them.
///
/// The mask a disjunction writes and the mask a gather writes are the same
/// comparison emitted twice, and both emissions read the comparison's own
/// sides. A frontend that hands a side's register back at the first of the two
/// leaves the second with no register to read, which is a refusal and not a
/// wrong number, so what this asserts first is that the body lowers at all.
/// The high half of the answer is the comparison on its own and the low half
/// is the disjunction, so a lowering that emitted one where the other belongs
/// answers a word in which the two halves agree.
#[test]
fn one_comparison_read_by_two_steps_stands_for_both_of_them() {
    let held = spanning(16, 17, 3);
    let first = partly_agreeing(&held);
    let second: Vec<u8> = held
        .iter()
        .enumerate()
        .map(|(lane, byte)| if lane % 5 == 0 { *byte } else { byte ^ 0x33 })
        .collect();
    let one = gathered(&agreeing(&held, &first));
    let two = gathered(&agreeing(&held, &second));
    assert_ne!(one, 0, "the first comparison holds lanes that agree");
    assert_ne!(two, 0, "the second comparison holds lanes that agree");
    assert_ne!(one, two, "the two comparisons answer different lanes");
    let high = one
        .checked_shl(16)
        .expect("a gathered mask reaches the high half of a word");
    let expected = (one | two) | high;

    for entry in [
        "a_comparison_combined_and_gathered",
        "a_comparison_gathered_and_combined",
    ] {
        let memory = ran(
            LANE_TWICE,
            entry,
            16,
            &[],
            &[&held, &first, &second, &[0xffu8; 8]],
        );
        assert_eq!(word(&memory, 3), expected, "{entry}");
    }

    let memory = ran(
        LANE_TWICE,
        "a_comparison_gathered_twice",
        16,
        &[],
        &[&held, &first, &[0xffu8; 8]],
    );
    assert_eq!(word(&memory, 2), one | high);
}

/// Which of four windows holds the needle, asked after whether any does.
///
/// This is the whole shape a rare-byte prefilter is written as and the one
/// every other window fixture here stops short of: the four comparisons are
/// combined once to answer whether the needle is anywhere in sixty-four bytes,
/// and then each is gathered again on its own, in a block the combination does
/// not stand in, to answer which sixteen of them hold it. The needle they all
/// share is broadcast outside the loop and the four windows are loaded inside
/// it, so the sides that have to survive the second reading are of both kinds.
///
/// The answer names the window, so a lowering that told them apart in the
/// wrong order answers the same mask at another shift.
#[test]
fn four_windows_are_told_apart_after_a_mask_says_one_of_them_holds_the_needle()
{
    let needle = 0x5au64;
    for window in 0..4_usize {
        let first = window.saturating_mul(16).saturating_add(1);
        let second = window.saturating_mul(16).saturating_add(8);
        let haystack: Vec<u8> = (0..64_usize)
            .map(|lane| {
                if lane == first || lane == second {
                    0x5a
                } else {
                    u8::try_from(lane).unwrap_or(0) | 1
                }
            })
            .collect();
        let start = window.saturating_mul(16);
        let lanes: Vec<u8> = haystack
            .get(start..start.saturating_add(16))
            .unwrap_or(&[])
            .iter()
            .map(|byte| if *byte == 0x5a { 0xff } else { 0x00 })
            .collect();
        let mask = gathered(&lanes);
        assert_ne!(mask, 0, "window {window} holds the needle");
        let shift = u32::try_from(start).expect("a window names its own lane");
        let expected = mask
            .checked_shl(shift)
            .expect("a window's mask reaches its own half of a word");

        let memory = ran(
            LANE_WINDOW_TWICE,
            "four_windows_told_apart",
            16,
            &[needle, 1],
            &[&haystack, &[0xffu8; 8]],
        );

        assert_eq!(word(&memory, 1), expected, "window {window}");
    }
}

/// A loop whose combined mask says nothing tells no window apart.
///
/// The other edge of the same fixture. Every window is walked, none holds the
/// needle, and the blocks that gather the four comparisons on their own are
/// never entered. The buffer starts full of ones, so a lowering that never
/// reached the store at all is not the same answer as one that stored nothing
/// found.
#[test]
fn a_loop_whose_combined_mask_says_nothing_tells_no_window_apart() {
    let needle = 0x5au64;
    let haystack: Vec<u8> = (0..64_usize)
        .map(|lane| u8::try_from(lane).unwrap_or(0) | 1)
        .collect();
    assert!(
        !haystack.contains(&0x5a),
        "the haystack holds the needle nowhere"
    );

    let memory = ran(
        LANE_WINDOW_TWICE,
        "four_windows_told_apart",
        16,
        &[needle, 1],
        &[&haystack, &[0xffu8; 8]],
    );

    assert_eq!(word(&memory, 1), 0);
}

#[test]
fn four_windows_of_a_needle_broadcast_outside_the_loop_that_reads_them() {
    let needle = 0x5au64;
    let mut haystack = ::std::vec![0u8; 64];
    for (lane, byte) in haystack.iter_mut().enumerate() {
        *byte = if lane % 7 == 0 {
            0x5a
        } else {
            u8::try_from(lane).unwrap_or(0) | 1
        };
    }
    let mut expected = 0_u64;
    for window in 0..4_u32 {
        let start = window.try_to_usize().unwrap_or(0).saturating_mul(16);
        let held = haystack.get(start..start + 16).unwrap_or(&[]);
        let lanes: Vec<u8> = held
            .iter()
            .map(|byte| if *byte == 0x5a { 0xff } else { 0x00 })
            .collect();
        expected |= gathered(&lanes);
    }
    assert_ne!(expected, 0, "the fixture holds lanes that agree");

    let memory = ran(
        LANE_LOOP_WINDOW,
        "four_windows_in_a_loop",
        16,
        &[needle, 1],
        &[&haystack, &[0u8; 8]],
    );

    assert_eq!(word(&memory, 1), expected);
}

#[test]
fn a_comparison_standing_in_a_block_laid_out_later_still_has_both_sides() {
    let left = spanning(16, 17, 3);
    let right = partly_agreeing(&left);
    let expected = gathered(&agreeing(&left, &right));
    assert_ne!(expected, 0, "the fixture holds lanes that agree");

    let memory = ran(
        LANE_LATE_BLOCK,
        "a_comparison_standing_in_a_block_laid_out_later",
        16,
        &[0],
        &[&left, &right, &[0u8; 8]],
    );

    assert_eq!(word(&memory, 2), expected);
}

#[test]
fn a_block_laid_out_later_is_still_only_entered_by_its_own_edge() {
    let left = spanning(16, 17, 3);
    let right = partly_agreeing(&left);
    assert_ne!(
        gathered(&agreeing(&left, &right)),
        0,
        "the fixture holds lanes that agree"
    );

    let memory = ran(
        LANE_LATE_BLOCK,
        "a_comparison_standing_in_a_block_laid_out_later",
        16,
        &[1],
        &[&left, &right, &[0xffu8; 8]],
    );

    assert_eq!(
        word(&memory, 2),
        0,
        "the arm the branch did not take is the arm that wrote"
    );
}

#[test]
fn a_comparison_in_a_loop_laid_out_before_its_reader_runs_every_pass() {
    let left = spanning(16, 17, 3);
    let right = partly_agreeing(&left);
    let once = gathered(&agreeing(&left, &right));
    assert_ne!(once, 0, "the fixture holds lanes that agree");

    for passes in [1u64, 2, 3, 5] {
        let memory = ran(
            LANE_LATE_BLOCK,
            "a_comparison_in_a_loop_laid_out_before_its_reader",
            16,
            &[passes],
            &[&left, &right, &[0u8; 8]],
        );

        assert_eq!(
            word(&memory, 2),
            once.saturating_mul(passes),
            "a loop of {passes} passes gathers the same mask each pass"
        );
    }
}

#[test]
fn a_switch_arm_no_early_operand_names_is_still_walked_before_its_reader() {
    let left = spanning(16, 17, 3);
    let right = partly_agreeing(&left);
    let expected = gathered(&agreeing(&left, &right));
    assert_ne!(expected, 0, "the fixture holds lanes that agree");

    let memory = ran(
        LANE_LATE_BLOCK,
        "a_switch_arm_holding_a_late_comparison",
        16,
        &[2],
        &[&left, &right, &[0u8; 8]],
    );

    assert_eq!(word(&memory, 2), expected);
}

#[test]
fn a_switch_arm_no_case_picks_writes_what_its_own_default_writes() {
    let left = spanning(16, 17, 3);
    let right = partly_agreeing(&left);
    assert_ne!(
        gathered(&agreeing(&left, &right)),
        0,
        "the fixture holds lanes that agree"
    );

    for pick in [0u64, 1, 3] {
        let memory = ran(
            LANE_LATE_BLOCK,
            "a_switch_arm_holding_a_late_comparison",
            16,
            &[pick],
            &[&left, &right, &[0xffu8; 8]],
        );

        assert_eq!(
            word(&memory, 2),
            0,
            "case {pick} names no arm that gathers"
        );
    }
}

#[test]
fn a_block_no_edge_reaches_writes_nothing_and_costs_no_other_block() {
    let left = spanning(16, 17, 3);
    let right = partly_agreeing(&left);
    let expected = gathered(&agreeing(&left, &right));
    assert_ne!(expected, 7, "the orphan's own byte is told from the answer");
    assert_ne!(expected, 0, "the fixture holds lanes that agree");

    let memory = ran(
        LANE_LATE_BLOCK,
        "a_block_no_edge_reaches_stands_beside_a_late_comparison",
        16,
        &[],
        &[&left, &right, &[0u8; 8]],
    );

    assert_eq!(word(&memory, 2), expected);
}

#[test]
fn a_comparison_combined_in_another_block_still_has_both_its_sides() {
    let held = spanning(16, 17, 3);
    let first = partly_agreeing(&held);
    let second = evenly_agreeing(&held);
    let expected = gathered(&either(&held, &first, &held, &second));
    assert_ne!(expected, 0, "the fixture holds lanes that agree");

    let memory = ran(
        LANE_ACROSS,
        "a_comparison_combined_in_another_block",
        16,
        &[0],
        &[&held, &first, &second, &[0u8; 8]],
    );

    assert_eq!(word(&memory, 3), expected);
}

#[test]
fn a_side_read_again_after_its_comparison_is_still_there_to_compare() {
    let left = spanning(16, 17, 3);
    let right = partly_agreeing(&left);
    let agreeing: Vec<u8> = left
        .iter()
        .zip(&right)
        .map(|(first, second)| if first == second { 0xff } else { 0x00 })
        .collect();
    let expected = gathered(&agreeing);
    assert_ne!(expected, 0, "the fixture holds lanes that agree");

    let memory = ran(
        LANE_KEPT,
        "a_side_used_after_the_comparison_it_feeds",
        16,
        &[],
        &[&left, &right, &[0u8; 16], &[0u8; 8]],
    );

    assert_eq!(read(&memory, 2, 16), left, "the side is kept whole");
    assert_eq!(word(&memory, 3), expected);
}

#[test]
fn a_side_read_again_after_the_comparison_it_widens_is_still_there() {
    let left = spanning(16, 17, 3);
    let right = partly_agreeing(&left);
    let agreeing: Vec<u8> = left
        .iter()
        .zip(&right)
        .map(|(first, second)| if first == second { 0xff } else { 0x00 })
        .collect();

    let memory = ran(
        LANE_KEPT,
        "a_side_used_after_the_comparison_it_widens",
        16,
        &[],
        &[&left, &right, &[0u8; 16], &[0u8; 16]],
    );

    assert_eq!(read(&memory, 2, 16), left, "the side is kept whole");
    assert_eq!(read(&memory, 3, 16), agreeing);
}

#[test]
fn a_side_read_again_after_the_masks_that_combine_it_is_still_there() {
    let held = spanning(16, 17, 3);
    let first = partly_agreeing(&held);
    let second = evenly_agreeing(&held);
    let expected = gathered(&either(&held, &first, &held, &second));
    assert_ne!(expected, 0, "the fixture holds lanes that agree");

    let memory = ran(
        LANE_KEPT,
        "a_side_used_after_the_masks_that_read_it",
        16,
        &[],
        &[&held, &first, &second, &[0u8; 16], &[0u8; 8]],
    );

    assert_eq!(read(&memory, 3, 16), held, "the side is kept whole");
    assert_eq!(word(&memory, 4), expected);
}

#[test]
fn four_windows_of_one_broadcast_needle_name_every_lane_that_holds_it() {
    let needle = 0x5au8;
    let mut haystack = spanning(64, 17, 3);
    for lane in [1_usize, 20, 35, 60] {
        match haystack.get_mut(lane) {
            Some(byte) => *byte = needle,
            None => panic!("the fixture holds four windows"),
        }
    }
    let mut agreeing = ::std::vec![0u8; 16];
    for chunk in haystack.chunks(16) {
        for (lane, byte) in chunk.iter().enumerate() {
            if *byte == needle
                && let Some(held) = agreeing.get_mut(lane)
            {
                *held = 0xff;
            }
        }
    }
    let expected = gathered(&agreeing);
    assert_ne!(expected, 0, "the fixture holds lanes that agree");

    let memory = ran(
        LANE_WINDOW,
        "four_windows_of_one_needle",
        16,
        &[u64::from(needle)],
        &[&haystack, &[0u8; 8]],
    );

    assert_eq!(word(&memory, 1), expected);
}

#[test]
fn a_constant_register_of_one_byte_is_spread_rather_than_loaded() {
    let held = frames(CONSTANT_LANES, "equal_to_one_constant_byte");

    assert!(held.contains(&Opcode::VectorSplat8X128), "{held:?}");
    assert!(held.contains(&Opcode::VectorCompareEq8X128), "{held:?}");
    assert_eq!(
        held.iter()
            .filter(|opcode| **opcode == Opcode::VectorLoadX128)
            .count(),
        1,
        "only the argument is loaded, the constant is spread: {held:?}"
    );
}

#[test]
fn a_constant_register_of_one_byte_names_the_lanes_that_hold_it() {
    let needle = 36u8;
    let mut held = spanning(16, 17, 3);
    for lane in [0_usize, 5, 11] {
        match held.get_mut(lane) {
            Some(byte) => *byte = needle,
            None => panic!("the fixture holds sixteen lanes"),
        }
    }
    let agreeing: Vec<u8> = held
        .iter()
        .map(|byte| if *byte == needle { 0xff } else { 0x00 })
        .collect();
    let expected = gathered(&agreeing);
    assert_ne!(expected, 0, "the fixture holds lanes that agree");

    let memory = ran(
        CONSTANT_LANES,
        "equal_to_one_constant_byte",
        16,
        &[],
        &[&held, &[0u8; 8]],
    );

    assert_eq!(word(&memory, 1), expected);
}

#[test]
fn a_constant_register_of_zeroed_lanes_is_spread_like_any_other_byte() {
    let mut held = spanning(16, 17, 3);
    for lane in [2_usize, 9] {
        match held.get_mut(lane) {
            Some(byte) => *byte = 0,
            None => panic!("the fixture holds sixteen lanes"),
        }
    }
    let agreeing: Vec<u8> = held
        .iter()
        .map(|byte| if *byte == 0 { 0xff } else { 0x00 })
        .collect();
    let expected = gathered(&agreeing);
    assert_ne!(expected, 0, "the fixture holds lanes that are zero");

    let memory = ran(
        CONSTANT_LANES,
        "equal_to_zeroed_lanes",
        16,
        &[],
        &[&held, &[0u8; 8]],
    );

    assert_eq!(word(&memory, 1), expected);
}

#[test]
fn a_constant_register_reaches_a_bitwise_step_as_well_as_a_comparison() {
    let held = spanning(16, 17, 3);
    let expected: Vec<u8> = held.iter().map(|byte| byte & 15).collect();
    assert_ne!(expected, held, "the mask changes what the buffer held");

    let memory = ran(
        CONSTANT_LANES,
        "masked_by_one_constant_byte",
        16,
        &[],
        &[&held, &[0u8; 16]],
    );

    assert_eq!(read(&memory, 1, 16), expected);
}

#[test]
fn a_constant_register_reaches_the_splat_its_own_width_names() {
    let held = frames(CONSTANT_LANES, "equal_to_one_constant_byte_thirty_two");

    assert!(held.contains(&Opcode::VectorSplat8X256), "{held:?}");
    assert!(!held.contains(&Opcode::VectorSplat8X128), "{held:?}");
}

#[test]
fn a_vector_joined_at_a_block_keeps_the_arm_the_edge_came_from() {
    let left = spanning(16, 17, 3);
    let right = spanning(16, 29, 11);
    let conjoined: Vec<u8> = left
        .iter()
        .zip(&right)
        .map(|(held, other)| held & other)
        .collect();
    let disjoined: Vec<u8> = left
        .iter()
        .zip(&right)
        .map(|(held, other)| held | other)
        .collect();
    assert_ne!(
        conjoined, disjoined,
        "the fixture's two arms answer different registers"
    );

    let taken = ran(
        PHI_JOIN,
        "a_vector_joined_at_a_block",
        16,
        &[0],
        &[&left, &right, &[0u8; 16]],
    );
    assert_eq!(read(&taken, 2, 16), conjoined);

    let other = ran(
        PHI_JOIN,
        "a_vector_joined_at_a_block",
        16,
        &[1],
        &[&left, &right, &[0u8; 16]],
    );
    assert_eq!(read(&other, 2, 16), disjoined);
}

#[test]
fn a_vector_carried_round_a_loop_keeps_what_every_turn_left_it() {
    let windows = 3_u64;
    let mut haystack = Vec::new();
    for window in 0..windows {
        for lane in 0..16_u64 {
            let held = lane
                .wrapping_mul(window.wrapping_add(2))
                .wrapping_add(window.wrapping_mul(5));
            haystack.push(u8::try_from(held & 0xff).unwrap_or(0));
        }
    }
    let mut expected = ::std::vec![0xffu8; 16];
    for (index, byte) in haystack.iter().enumerate() {
        let lane = index % 16;
        if let Some(held) = expected.get_mut(lane) {
            *held &= *byte;
        }
    }
    assert_ne!(
        expected,
        ::std::vec![0xffu8; 16],
        "the fixture's turns change what is carried"
    );

    let memory = ran(
        PHI_CARRIED,
        "a_vector_carried_round_a_loop",
        16,
        &[windows],
        &[&haystack, &[0u8; 16]],
    );
    assert_eq!(read(&memory, 1, 16), expected);
}

#[test]
fn the_lane_shapes_this_judge_refuses_are_told_apart_from_ones_it_accepts() {
    assert!(
        lowers(LANE_CONJUNCTION) && lowers(CONSTANT_LANES),
        "the question this judge asks has a yes as well as a no"
    );
}

#[test]
fn a_conjunction_with_an_ordering_comparison_is_refused() {
    assert!(
        !lowers(LANE_CONJUNCTION_ORDERING),
        "the vector registry carries an equality and no ordering"
    );
}

#[test]
fn lanes_told_apart_bit_by_bit_are_refused() {
    assert!(
        !lowers(LANE_EXCLUSIVE),
        "the vector registry carries a conjunction and a disjunction and \
         nothing else over a mask"
    );
}

#[test]
fn a_combined_mask_widened_back_to_byte_lanes_is_refused() {
    assert!(
        !lowers(LANE_CONJUNCTION_WIDENED),
        "a combined mask is gathered, and no step here widens one"
    );
}

#[test]
fn a_constant_register_whose_lanes_differ_is_refused() {
    assert!(
        !lowers(CONSTANT_LANES_DIFFER),
        "the splat writes one byte everywhere and no step writes sixteen"
    );
}

#[test]
fn a_constant_register_of_poison_and_one_byte_is_that_byte_everywhere() {
    let held = spanning(16, 17, 3);
    let named = [13_usize, 14, 15];

    let memory = ran(
        POISONED_LANES,
        "masked_by_named_lanes",
        16,
        &[],
        &[&held, &[0u8; 16]],
    );
    let answered = read(&memory, 1, 16);

    for lane in named {
        assert_eq!(
            answered.get(lane).copied(),
            held.get(lane).copied(),
            "lane {lane} is named as all ones and a conjunction with ones \
             keeps the byte that was there"
        );
    }
}

#[test]
fn a_poisoned_lane_beside_named_ones_takes_the_byte_the_named_lanes_hold() {
    let held = spanning(16, 17, 3);
    let poisoned = 3_usize;

    let memory = ran(
        POISONED_LANES,
        "cleared_by_named_lanes",
        16,
        &[],
        &[&held, &::std::vec![0xffu8; 16]],
    );
    let answered = read(&memory, 1, 16);

    for lane in 0..16_usize {
        if lane == poisoned {
            continue;
        }
        assert_eq!(
            answered.get(lane).copied(),
            Some(0),
            "lane {lane} is named as zero and a conjunction with zero keeps \
             nothing, whatever the buffer held before the run"
        );
    }
}

#[test]
fn a_constant_register_whose_named_lanes_differ_is_refused_past_the_poison() {
    assert!(
        !lowers(POISONED_LANES_DIFFER),
        "poison excuses the lanes it stands at, and two named lanes carrying \
         two bytes are still two bytes"
    );
}
