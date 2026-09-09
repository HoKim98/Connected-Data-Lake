//! How many steps this frontend spells one body as.
//!
//! `against_lli.rs` beside this one settles what a body answers, and it says
//! nothing at all about what a body costs. Two lowerings that agree with
//! LLVM's own evaluator at every argument can differ by a hundred steps, and
//! the one that costs a hundred more is the one a guest pays for. A change
//! that claims to shorten a body has to move a number here, and a change that
//! claims to cost nothing has to leave every number here where it was.
//!
//! The count is the body's own instructions and not its bytes. Bytes move
//! when a schema widens and say nothing about the work; a step is what a
//! machine performs.
//!
//! # Why a recorded number rather than a ceiling
//!
//! A ceiling passes every lowering below it, which means it passes a
//! regression that stays under the bar and it passes an improvement without
//! noticing one. The number is what the tree spells today, so both directions
//! are a failure that has to be read and either accepted by moving the number
//! or refused. A body that got shorter is a number to lower here; a body that
//! got longer is either a number to raise with a reason or a change to undo.
//!
//! # What handing every body the bank moved
//!
//! `Registers::reserve` used to withhold the fifteen bank registers from a
//! body that calls nothing, and every body now takes them and promises them
//! back. Nine of the ten numbers below moved for it and they moved in both
//! directions, which is the whole shape of what that costs and what it buys.
//!
//! Eight got shorter and the pairs got much shorter:
//! `conjoined_then_apart_high` by twenty steps, `pair_placed` by twenty-seven,
//! the two bitwise halves by six each. Fifteen more seats is fifteen fewer
//! evictions, and an eviction is a store and a load at every reading.
//!
//! `lowest_lane_that_differs` did not move at all, which is the lane file
//! saying the bank is an integer question.
//!
//! # What a leaf stopped paying for the bank
//!
//! Handing every body the bank cost the one body below that needs none of it.
//! `broadcast_from_a_load` is four steps of work and was six, the two being
//! the frame row that carried the promise and the restore that paid it, and
//! a body with nothing to spill paid them anyway.
//!
//! It pays neither now, and neither does any other leaf. Two readings that
//! were guesses became answers, and the numbers below moved only where a
//! guess had been wrong.
//!
//! The promise is the set of bank registers a body destroys, and the prologue
//! that states it is written before the body has destroyed anything, so it
//! promised every register the file could hand out. `Lowering::settle_promises`
//! writes those rows again once the body is selected, against the set the
//! selection actually took, and takes the row back where that set is empty
//! and the frame had no other reason to exist. One selection, read after it
//! finished — not the body selected twice, which answers a promise about
//! another body.
//!
//! The order is the second. The allocator takes from the end of the free
//! list, the bank sat at the end, and so the bank's highest register went to
//! the first value every body defined — including every body that enters no
//! other body, where nothing can destroy a register and the bank's one
//! property buys nothing at all. A leaf now takes its volatile registers
//! first and reaches the bank only where its own pressure runs them out.
//!
//! What that is worth is not the two steps. A promise of fifteen registers is
//! fifteen stores at entry, fifteen loads at exit and a hundred and twenty
//! bytes of frame; the four counted runs over memory below were four steps
//! and thirty accesses each, and are two steps and none.
//!
//! # The counted runs
//!
//! `memory_runs.rs` beside this one judges that each of the five names for a
//! run over memory becomes exactly one row and no call and no loop, and says
//! nothing about what stands around that row. The four recorded here are what
//! the surroundings cost: a copy that is one row in a body of two is a copy
//! whose whole body is the row and the return.
//!
//! `a_run_is_ordered` is three and not two because `MemoryCompare` is the one
//! of the four that answers a register, and the register the selection seats
//! its answer in is not the one the convention returns in, so a move stands
//! between them.

#![feature(const_trait_impl)]

use ::core::num::NonZeroUsize;

use ::polyasm_format::{
    decode_container, decode_sections, executable, ir::Program, saved,
};
use ::polytime_frontend_llvm::{
    Frontend, LlvmFrontend, options::LlvmFrontendOptions,
};

/// Each bitwise step over a pair, asked alone and outside a loop.
const PAIR_BITWISE: &str = include_str!("fixtures/pair-bitwise.ll");

/// A pair handed to a record and read back, at four depths of body.
const PAIR_THROUGH_A_RECORD: &str =
    include_str!("fixtures/pair-through-a-record.ll");

/// A byte search's two halves, over lanes of one register.
const LANE_GATHER: &str = include_str!("fixtures/lane-gather.ll");

/// One lane read out of a register and one written into it.
const LANE_ELSEWHERE: &str = include_str!("fixtures/vector-lane-elsewhere.ll");

/// One lane written where the register's own width is named.
const LANE_WRITTEN: &str = include_str!("fixtures/vector-lane-written.ll");

/// Each counted run over memory, asked alone with a count no pass can fold.
const MEMORY_RUNS: &str = include_str!("fixtures/memory-runs.ll");

/// One body, and how many steps this frontend spells it as.
struct Shaped {
    /// The module text the body is lowered out of.
    source: &'static str,
    /// The function inside it the lowering is entered at.
    entry: &'static str,
    /// The function inside the emitted image the steps are counted in.
    ///
    /// Usually the entry itself. It is named separately because a body worth
    /// counting is sometimes one the entry reaches rather than the entry: a
    /// record's own steps are what a loop pays a hundred and twenty-eight
    /// times over, and the caller around it is four.
    body: &'static str,
    /// How many steps that body is spelled as.
    steps: NonZeroUsize,
}

/// Answers a recorded count, refusing a body spelled as nothing.
///
/// A body of no steps is a body that was not emitted, and a table that
/// recorded one would pass whether or not the lowering ran. So the absence
/// has no spelling here at all.
const fn steps(count: usize) -> NonZeroUsize {
    match NonZeroUsize::new(count) {
        Some(held) => held,
        None => NonZeroUsize::MIN,
    }
}

/// Every body whose length this tree has settled.
const SHAPES: &[Shaped] = &[
    Shaped {
        source: PAIR_BITWISE,
        entry: "right_low",
        body: "right_low",
        steps: steps(48),
    },
    Shaped {
        source: PAIR_BITWISE,
        entry: "left_low",
        body: "left_low",
        steps: steps(47),
    },
    Shaped {
        source: PAIR_BITWISE,
        entry: "conjoined_high",
        body: "conjoined_high",
        steps: steps(59),
    },
    Shaped {
        source: PAIR_BITWISE,
        entry: "conjoined_then_both_high",
        body: "conjoined_then_both_high",
        steps: steps(63),
    },
    Shaped {
        source: PAIR_BITWISE,
        entry: "conjoined_then_both_low",
        body: "conjoined_then_both_low",
        steps: steps(59),
    },
    Shaped {
        source: PAIR_BITWISE,
        entry: "conjoined_then_apart_high",
        body: "conjoined_then_apart_high",
        steps: steps(64),
    },
    Shaped {
        source: PAIR_THROUGH_A_RECORD,
        entry: "placed_low",
        body: "pair_placed",
        // The loop latch compares its counter to zero. Folding the zero and
        // equality into `BrIfXeq64I8` takes that three-step ending to one.
        steps: steps(101),
    },
    Shaped {
        source: LANE_GATHER,
        entry: "lowest_lane_that_differs",
        body: "lowest_lane_that_differs",
        steps: steps(64),
    },
    Shaped {
        source: LANE_ELSEWHERE,
        entry: "broadcast_from_a_load",
        body: "broadcast_from_a_load",
        steps: steps(4),
    },
    Shaped {
        source: LANE_WRITTEN,
        entry: "lanes_written_into_a_register",
        body: "lanes_written_into_a_register",
        steps: steps(16),
    },
    Shaped {
        source: MEMORY_RUNS,
        entry: "a_run_is_copied",
        body: "a_run_is_copied",
        steps: steps(2),
    },
    Shaped {
        source: MEMORY_RUNS,
        entry: "a_run_is_moved",
        body: "a_run_is_moved",
        steps: steps(2),
    },
    Shaped {
        source: MEMORY_RUNS,
        entry: "a_run_is_filled",
        body: "a_run_is_filled",
        steps: steps(2),
    },
    Shaped {
        source: MEMORY_RUNS,
        entry: "a_run_is_ordered",
        body: "a_run_is_ordered",
        steps: steps(3),
    },
    Shaped {
        source: MEMORY_RUNS,
        entry: "a_run_is_equal",
        body: "a_run_is_equal",
        steps: steps(3),
    },
    Shaped {
        source: MEMORY_RUNS,
        entry: "a_named_run_is_copied",
        body: "a_named_run_is_copied",
        steps: steps(2),
    },
    Shaped {
        source: MEMORY_RUNS,
        entry: "a_named_run_is_moved",
        body: "a_named_run_is_moved",
        steps: steps(2),
    },
    Shaped {
        source: MEMORY_RUNS,
        entry: "a_named_run_is_filled",
        body: "a_named_run_is_filled",
        steps: steps(2),
    },
];

/// Answers the steps one named body of one lowered module is spelled as.
///
/// Read out of the emitted image's own instruction stream, which is the same
/// place a machine reads it from. The steps are written out beside the count
/// because a count that moved says nothing about what moved, and the body is
/// what a person has to read to find out.
fn spelled(source: &str, entry: &str, body: &str) -> (usize, String) {
    let mut options = LlvmFrontendOptions::default();
    options.entry = entry.into();
    options.opt_level = 0;
    let program = LlvmFrontend::new(options)
        .translate(source.as_bytes())
        .unwrap_or_else(|error| panic!("{entry} lowers: {error}"));
    let bytes = Program::encoded(&program)
        .expect("the program carries its own encoding")
        .to_vec();
    let view = decode_container(&bytes).expect("the container decodes");
    let sections =
        decode_sections(view.payload()).expect("the section table decodes");
    let mut counted = 0;
    let mut held = String::new();
    for section in sections {
        let Ok(image) = executable::decode(&section) else {
            continue;
        };
        for function in image.functions() {
            if function.name() != body {
                continue;
            }
            for instruction in function.instructions() {
                counted += 1;
                held.push_str(&format!("  {:?}", instruction.opcode()));
                for operand in instruction.operands() {
                    held.push_str(&format!(" {operand:02x}"));
                }
                held.push('\n');
            }
        }
    }
    (counted, held)
}

/// Every body this tree has settled the length of is still that long.
#[test]
fn every_body_is_spelled_as_many_steps_as_it_was() {
    let mut apart = Vec::new();
    let mut lengths = Vec::new();
    for shape in SHAPES {
        let (counted, held) = spelled(shape.source, shape.entry, shape.body);
        lengths.push(format!("{}\t{counted}", shape.body));
        if counted != shape.steps.get() {
            apart.push(format!(
                "{} is spelled as {counted} steps where this tree recorded \
                 {}:\n{held}",
                shape.body, shape.steps
            ));
        }
    }
    assert!(
        apart.is_empty(),
        "{} of {} bodies changed length:\n{}\n\nwhat each body is spelled \
         as:\n{}",
        apart.len(),
        SHAPES.len(),
        apart.join("\n"),
        lengths.join("\n")
    );
}

/// Where the fixtures this census walks stand.
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// What the whole fixture set is spelled as, all bodies together.
///
/// `SHAPES` above records eighteen bodies a person chose, which is what makes
/// it readable and also what makes it partial: a change that lengthens the
/// other several hundred bodies moves nothing there. This walks every fixture
/// this crate holds, lowers each one, and sums what came out. It is one
/// number for a whole tree rather than a number per body, so it says only
/// that something moved — `SHAPES` and the failure text below say what.
///
/// # What the three numbers are
///
/// The steps are the work. The frame words and the promised registers are
/// what a body owes its caller, and they are counted apart because they cost
/// differently: a frame word is one step at each end of a body, and each
/// register it promises is a store at entry and a load at exit on top of
/// that. A body promising the whole file pays fifteen of each and a hundred
/// and twenty-eight bytes of frame, and `Lowering::settle_promises` writes
/// the word again against the set the selection actually took.
///
/// So `WHOLE_FILE_PROMISES` is the standing target and not a fact about the
/// tree: it counts the bodies that still promise every register the file can
/// hand out. Each one is either a body under real pressure or a body the
/// selection walked wider than it had to, and the failure text names them so
/// the two can be told apart. It goes down or it stays; a change that raises
/// it is a change that made every one of those bodies longer.
struct Counted {
    /// Fixtures that lowered, which is every one this census counted a body
    /// of.
    lowered: usize,
    /// Bodies walked, across every fixture that lowered.
    bodies: usize,
    /// Steps those bodies are spelled as, all together.
    steps: usize,
    /// Frame words those bodies write, all together.
    frame_words: usize,
    /// Bank registers those frame words promise, all together.
    promised: usize,
    /// Bodies whose promise is every register the file can hand out.
    whole_file: usize,
}

/// How many fixtures this crate holds that this census lowers.
///
/// Every one of them. A fixture that stopped lowering would be a refusal
/// counted here and named in the failure text, and the number of bodies below
/// would fall with it — which is why the two are held apart: a census that
/// summed a refusal as a body of no steps would get cheaper as the frontend
/// got worse.
///
/// Five more fixtures now stand here: the runtime-work and generic-host
/// boundaries, an immediate switch, a wide-pointer relative table and a
/// wide-pointer clock call. The separate unspelled ePipe fixture remains a
/// named refusal and therefore does not enter this count.
///
/// One more is `rust-entry.ll`, whose two records prove that the Rust crate
/// entry selector wins over lexical record order.
const LOWERED_FIXTURES: usize = 123;

/// Every body of every lowered fixture.
///
/// Six more than it was, and all six are `narrow-constant-tags.ll`, which
/// `running.rs` reads a byte's equality out of. Nothing that stood here
/// before moved: `every_body_is_spelled_as_many_steps_as_it_was` beside this
/// answers every recorded body unchanged across the same door, so the rise
/// is the set growing and not one body of it costing more.
///
/// Three more again, and all three are `vector-gathered-lanes.ll`: the byte
/// gather the vendored compiler spells one lane at a time, the same gather
/// with its index cut down before it is read, and the same gather with a
/// half of it read a second time. The first folds into one step and the
/// other two are the shapes that must not.
///
/// The same five fixtures and the branch-immediate folding leave eight more
/// records in the complete set than the preceding census held.
///
/// `rust-entry.ll` adds its deliberately earlier decoy and its selected Rust
/// entry, so both records belong to the complete census.
const BODIES: usize = 665;

/// What those bodies are spelled as, all together.
///
/// It went up by twenty-nine when a byte vector narrower than any register
/// began to lower, and that rise is the census reading right rather than the
/// tree getting worse: `splat_ninety_six` of `vector-ninety-six.ll` was a
/// one-step stub and is now the thirty steps that move twelve bytes through
/// the lane window. A stub is one step and an answer is many, so a body that
/// starts answering always raises this.
///
/// It went up by five more when a bitcast between a scalar register and the
/// lanes of a vector one stopped being a refusal. Three of those five are
/// that bitcast itself, which is a zero, a broadcast of it and one lane
/// insertion where nothing stood before; the other two are the body that
/// carries them holding a value it never held. A body that starts answering
/// always raises this, and `vector-undefined-lane.ll` lowered it back by none
/// of it: the order it names was already one step and stays one, because the
/// lane LLVM leaves undefined now reads as the lowest one and the shuffle
/// stays the broadcast it always was.
///
/// It went up by forty two for the six bodies of `narrow-constant-tags.ll`,
/// which is the whole of the rise: a truncation into a byte answers `Zext8`
/// where it answered a move, one row for one row, and a narrow constant
/// masked to its own width is the same `Xconst32` it always was with another
/// number in it. The signed narrow comparison is the one that could have
/// cost, and no recorded body holds one.
///
/// It went up by eighteen when the other seven predicates began settling a
/// narrow pair as well. A signed ordering already sign extended both of its
/// operands before comparing them, and the two equalities and the four
/// unsigned orderings compared whatever the twenty-four bits above an `i8`
/// happened to hold — so a byte a load left as `0x000000ff` and a byte an
/// addition left as `0x000001ff` were the same `i8` and answered unequal.
/// Nine such comparisons stand in the set and each takes two extensions.
/// `every_body_is_spelled_as_many_steps_as_it_was` beside this did not move
/// at all, so the eighteen are spread over bodies no number here records.
///
/// It went up by four hundred and sixty-two when `vector-gathered-lanes.ll`
/// entered the set, and the whole of that rise is the two bodies that must
/// not fold. The one that does is eleven steps — two loads, one shuffle, one
/// store and the frame rows — where the same sixteen lanes spelled one at a
/// time are more than two hundred, and it is that ratio the fold is worth.
/// `every_body_is_spelled_as_many_steps_as_it_was` beside this did not move,
/// so no body that stood here before got longer or shorter for it.
///
/// It went down by thirty-three when the callee of a resolved call stopped
/// being counted as a reading of a pointer. The step a call is spelled as
/// carries its target as a relocation, so nothing reads that address and no
/// register ever holds it; the address survey counted the operand all the
/// same, and a body naming one record twice was given a seat, an address
/// step at entry and a third function relocation for a value neither of its
/// calls looks at. Thirty-three such steps stood in the set.
///
/// It went down by four when an address computation whose every reader is an
/// access stopped being spelled as a step of its own. Every load and store
/// PolyASM spells carries a signed byte displacement beside its base and this
/// frontend filled that field with nought, so the addition the fixtures made
/// is one the accesses now make for themselves. Four is what this set holds
/// and it is not what the standing guest holds: the fixtures are written to
/// name one shape each and the guest walks structs.
///
/// It went **up** by four when the resident reading widened past the row
/// count and began holding its register out of the file. The reading itself
/// takes steps out — 6,911 of them over the standing guest — and what it puts
/// back here is the register it withholds: a body one register tighter spills
/// where it would have kept a value, and this fixture set is small enough
/// that the second outweighs the first. The guest is the other way round,
/// 1,320,386 steps to 1,313,475, which is the count this handle is judged on.
///
/// The complete fixture additions and the immediate branch folding leave a
/// net forty-two more steps than the preceding census held.
///
/// The two constant-return records in `rust-entry.ll` add three steps apiece
/// and need neither a frame word nor a promised register.
/// Whole-half projections use a move, preserving pointer provenance and
/// avoiding scalar shift temporaries throughout this fixture set.
///
/// Power-of-two GEP scaling removes one constant row from each of
/// `data-relative-address.ll`, `gep-scaled.ll` and `operands-that-die.ll`:
/// one shift replaces the constant and multiplication without changing any
/// frame or register promise.
/// The nine scalar min/max bodies in `chosen-and-saturated.ll` and
/// `wide-choices.ll` are leaves, removing two argument moves and two frame
/// rows apiece.
/// Loop carry coalescing removes twelve repeated copies across ten bodies:
/// the allocator/copy/pattern loops, two comparison loops and two vector
/// loops. The carried vectors retain their existing treatment; their scalar
/// counters and addresses share their update seats.
/// Two-block loops remove one counter copy from `narrow-widths.ll` and one
/// from `vector-lane-late-block.ll`.
/// Typed readers of constant inbounds GEPs remove twenty-two address rows.
const STEPS: usize = 20_319;

/// How many frame words they write between them.
///
/// One more than it was, and it is the same bitcast: a body that holds a
/// vector register it did not hold before is a body with one more thing to
/// put down when it runs out of seats.
///
/// One more again, and it is `byte_read_from_memory_is_all_ones` of
/// `narrow-constant-tags.ll`: a body that writes a byte into its own frame
/// and reads it back is a body with a frame.
///
/// Three more again, one for each body of `vector-gathered-lanes.ll`. Two of
/// them move sixteen lanes through the window and want a frame for that; the
/// folded one holds two vector registers and a pointer and wants a frame for
/// nothing else, and it writes the row all the same because it holds a
/// register the file speaks for.
/// The nine scalar min/max leaves need no frame.
const FRAME_WORDS: usize = 364;

/// How many bank registers those words promise between them.
///
/// Fifty-three fewer than it was, over the same 649 bodies writing the same
/// 369 frame words and spelled as the same 20,949 steps. Nothing about what
/// a body computes moved: what moved is that a register handed to a value of
/// the floating-point or the vector file is no longer promised as a register
/// of the integer file, which is the only file a frame save speaks for.
///
/// Nineteen fewer again, over the same bodies and the same frame words: a
/// seat taken for the address of a record the call step already names is a
/// register promised and never written.
///
/// Four fewer again, over the same 652 bodies spelled as the same 21,378
/// steps writing the same 372 frame words. A body that calls anything had
/// every seat the plan handed out taken from the bank, whatever the value
/// seated needed the bank for; a value no call reaches now takes one below
/// it. Nothing about what a body computes moves, which is what the three
/// unmoved numbers beside this say — what moves is that four bank registers
/// this set used to promise are registers no body of it is handed any more.
///
/// The newly covered boundaries leave three more promised registers in the
/// complete set, while the frame-word count beside this remains unchanged.
/// Removing the false call convention from nine scalar min/max leaves saves
/// four promised registers per body.
/// Sharing loop update seats removes one more promised register.
/// Folding those constant addresses removes three more promised seats.
const PROMISED: usize = 2_711;

/// How many of those bodies promise every register the file can hand out.
///
/// Three fewer than it was. A frame save's word names the integer file and
/// this frontend's register file hands one set of numbers to every value, so
/// a body that seated a `double` in the bank used to promise the integer
/// register of that number and never write it. `Registers::filed` says which
/// file a value was handed a register for and `Registers::handed_bank` takes
/// the promise back where every value of a register filed elsewhere, which is
/// three whole-file promises here and 868 promised registers over the
/// standing guest.
///
/// One fewer again, and it is a body that names one record twice. The callee
/// of a call the image resolves is a relocation the step carries and never a
/// value, so the register the address survey preloaded it into was a seat
/// nothing read and a promise nothing wrote.
///
/// One fewer again. The plan no longer takes a bank seat for a value no call
/// reaches, so a body that stood one register short of promising the whole
/// file now promises one fewer than the whole of it. It is one body and not
/// the twenty-four still named here, because those hold pairs across their
/// own loops and a pair carried around a turn is exactly what the sparing
/// passes over.
const WHOLE_FILE_PROMISES: usize = 84;

/// Walks every fixture and answers what the whole set costs.
///
/// A fixture this frontend cannot yet lower is counted as a refusal and never
/// as a body of no steps, because the two are different answers and summing
/// them together would let the census fall as the frontend got worse.
fn counted() -> (Counted, Vec<String>, Vec<String>) {
    let mut held = Counted {
        lowered: 0,
        bodies: 0,
        steps: 0,
        frame_words: 0,
        promised: 0,
        whole_file: 0,
    };
    let mut refused = Vec::new();
    let mut widest = Vec::new();
    let mut fixtures = Vec::new();
    let reading = ::std::fs::read_dir(FIXTURES).expect("the fixtures read");
    for entry in reading {
        let path = entry.expect("a fixture entry reads").path();
        if path.extension().is_some_and(|held| held == "ll") {
            fixtures.push(path);
        }
    }
    fixtures.sort();
    for path in &fixtures {
        let named = path
            .file_name()
            .and_then(|held| held.to_str())
            .unwrap_or_default()
            .to_owned();
        let source = ::std::fs::read(path).expect("a fixture reads");
        let mut options = LlvmFrontendOptions::default();
        options.opt_level = 0;
        let program = match LlvmFrontend::new(options).translate(&source) {
            Ok(program) => program,
            Err(error) => {
                refused.push(format!("{named}\t{error}"));
                continue;
            }
        };
        let Some(encoded) = Program::encoded(&program) else {
            refused.push(format!("{named}\tcarries no encoding"));
            continue;
        };
        held.lowered += 1;
        let bytes = encoded.to_vec();
        let view = decode_container(&bytes).expect("the container decodes");
        let sections =
            decode_sections(view.payload()).expect("the table decodes");
        for section in sections {
            let Ok(image) = executable::decode(&section) else {
                continue;
            };
            for function in image.functions() {
                held.bodies += 1;
                let mut promised = 0_usize;
                for instruction in function.instructions() {
                    held.steps += 1;
                    if instruction.opcode() != executable::Opcode::PushFrameSave
                    {
                        continue;
                    }
                    held.frame_words += 1;
                    let Ok(operands) =
                        <[u8; 4]>::try_from(instruction.operands())
                    else {
                        continue;
                    };
                    let word = u32::from_le_bytes(operands);
                    let mask = saved::preserved(word);
                    let count = usize::try_from(saved::counted(mask))
                        .unwrap_or_default();
                    promised += count;
                    if mask == saved::every() {
                        held.whole_file += 1;
                        widest.push(format!(
                            "{named}\t{}\t{count}",
                            function.name()
                        ));
                    }
                }
                held.promised += promised;
            }
        }
    }
    (held, refused, widest)
}

/// The whole fixture set still costs what this tree recorded it costing.
#[test]
fn every_fixture_together_costs_what_it_did() {
    let (held, refused, widest) = counted();
    assert_eq!(
        held.whole_file,
        WHOLE_FILE_PROMISES,
        "{} bodies promise the whole file where this tree recorded \
         {WHOLE_FILE_PROMISES}:\n{}",
        held.whole_file,
        widest.join("\n")
    );
    assert_eq!(
        (held.bodies, held.steps, held.frame_words, held.promised),
        (BODIES, STEPS, FRAME_WORDS, PROMISED),
        "the fixture set is spelled as {} steps over {} bodies, writing {} \
         frame words that promise {} registers, where this tree recorded \
         {STEPS} over {BODIES}, writing {FRAME_WORDS} promising \
         {PROMISED}\n\n{} fixtures this frontend refused:\n{}",
        held.steps,
        held.bodies,
        held.frame_words,
        held.promised,
        refused.len(),
        refused.join("\n")
    );
    assert_eq!(
        held.lowered,
        LOWERED_FIXTURES,
        "{} fixtures lowered where this tree recorded {LOWERED_FIXTURES}, \
         and {} were refused:\n{}",
        held.lowered,
        refused.len(),
        refused.join("\n")
    );
}
