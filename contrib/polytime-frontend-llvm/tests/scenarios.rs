//! Representative body shapes, lowered and then read back.
//!
//! Every assertion here is about the bytes this frontend emitted, how many
//! loads a copy becomes, whether a repetition stayed a loop, whether a body
//! that needs no frame moved the stack pointer, whether a call is bound to a
//! record or left to a host trampoline. None of it is a measurement, so none of
//! it can pass because the machine is quiet.

use ::wasm_direct_core::primitive::ShortPrimitive;

use ::polyasm_format::{
    decode_container, decode_sections,
    executable::{
        AbiParam, Opcode, RelocationKind, ScalarType,
        decode as decode_executable, instructions,
    },
    ir::Program,
};
use ::polytime_core::portable::{
    decode::decode,
    link::{Linkable, link},
};
use ::polytime_frontend_llvm::{
    Frontend, LlvmFrontend,
    analysis::{ImageShape, RecordShape, shape},
    options::LlvmFrontendOptions,
};

const EMPTY_BODY: &str = include_str!("fixtures/empty-body.ll");

const COPY_ONE_WORD: &str = include_str!("fixtures/copy-one-word.ll");

const COPY_ONE_CACHE_LINE: &str =
    include_str!("fixtures/copy-one-cache-line.ll");

const COPY_ONE_PAGE: &str = include_str!("fixtures/copy-one-page.ll");

const COPY_ONE_WORD_IN_LOOP: &str =
    include_str!("fixtures/copy-one-word-in-loop.ll");

const ALLOCATE_ONE_WORD: &str = include_str!("fixtures/allocate-one-word.ll");

const ALLOCATE_ONE_WORD_IN_LOOP: &str =
    include_str!("fixtures/allocate-one-word-in-loop.ll");

/// One direct call at each arity the entry opcode can name.
const NUMBERED_CALLS: &str = r#"
define i64 @take1(i64 %a) {
entry:
  ret i64 %a
}

define i64 @take2(i64 %a, i64 %b) {
entry:
  %r = xor i64 %a, %b
  ret i64 %r
}

define i64 @take3(i64 %a, i64 %b, i64 %c) {
entry:
  %ab = xor i64 %a, %b
  %r = xor i64 %ab, %c
  ret i64 %r
}

define i64 @take4(i64 %a, i64 %b, i64 %c, i64 %d) {
entry:
  %ab = xor i64 %a, %b
  %cd = xor i64 %c, %d
  %r = xor i64 %ab, %cd
  ret i64 %r
}

define i64 @numbered_calls(i64 %a, i64 %b, i64 %c, i64 %d) {
entry:
  %one = call i64 @take1(i64 %a)
  %two = call i64 @take2(i64 %a, i64 %b)
  %three = call i64 @take3(i64 %a, i64 %b, i64 %c)
  %four = call i64 @take4(i64 %a, i64 %b, i64 %c, i64 %d)
  %first = xor i64 %one, %two
  %second = xor i64 %three, %four
  %answer = xor i64 %first, %second
  ret i64 %answer
}
"#;

const PATTERN_BUILD: &str = include_str!("fixtures/pattern-build.ll");

const PATTERN_MATCH: &str = include_str!("fixtures/pattern-match.ll");

const PIPELINE_BUILD: &str = include_str!("fixtures/pipeline-build.ll");

const PIPELINE_RUN: &str = include_str!("fixtures/pipeline-run.ll");

/// Every runtime role that owns a dedicated PolyASM instruction.
const RUNTIME_WORK: &str = include_str!("fixtures/runtime-work.ll");

/// A registered host operation that deliberately remains a raw syscall.
const GENERIC_HOST_CALL: &str = include_str!("fixtures/generic-host-call.ll");

/// The removed ePipe operation for which this ISA declares no opcode.
const UNSPELLED_EPIPE_SPAWN: &str =
    include_str!("fixtures/unspelled-epipe-spawn.ll");

const GEP_SCALED: &str = include_str!("fixtures/gep-scaled.ll");

const GEP_STRUCT: &str = include_str!("fixtures/gep-struct.ll");

const DATA_STRUCT: &str = include_str!("fixtures/data-struct.ll");

const DATA_STRUCT_TAIL: &str = include_str!("fixtures/data-struct-tail.ll");

const DATA_RELATIVE_ADDRESS: &str =
    include_str!("fixtures/data-relative-address.ll");

const POISON_PHI: &str = include_str!("fixtures/poison-phi.ll");

/// The same edge at the two float widths, where the value LLVM names carries
/// no number for a register to be given.
const POISON_FLOAT_PHI: &str = include_str!("fixtures/poison-float-phi.ll");

const IMMEDIATES: &str = include_str!("fixtures/immediates.ll");

const LIFECYCLE: &str = include_str!("fixtures/lifecycle.ll");

/// The same lifecycle, under a work that declares a manifest of its own.
const MANIFEST_LIFECYCLE: &str =
    include_str!("fixtures/manifest-lifecycle.ll");

const WIDE_POINTER_CLOCK: &str = include_str!("fixtures/wide-pointer-clock.ll");

/// A crate-root Rust entry beside a record that sorts before its mangled name.
const RUST_ENTRY: &str = include_str!("fixtures/rust-entry.ll");

/// A body carrying an operand no register holds: the metadata argument the
/// inliner writes beside every inlined `&mut`.
const METADATA_OPERAND: &str = include_str!("fixtures/metadata-operand.ll");

/// Two halves added, which is arithmetic no PolyASM step rounds.
///
/// A half is carried in the integer bank as its own bits, so a floating
/// opcode named over one reads the floating register that happens to carry
/// the same number. The shape of such a lowering is right and its file is
/// wrong, which is the one kind of mistake a shape assertion cannot see, so
/// the claim made here is that the body is refused and never emitted.
const HALF_ARITHMETIC: &str = include_str!("fixtures/half-arithmetic.ll");

/// A half widened to a single, which is a rounding with the same problem.
const HALF_WIDENED: &str = include_str!("fixtures/half-widened.ll");

/// Two brain floats ordered, at a width this tree states no format for.
///
/// A brain float and a half are the same sixteen bits and put the boundary
/// between exponent and mantissa in different places, and every bound an
/// ordering reads is one of those places. This tree has a type stating the
/// half's arrangement and none stating the other's, so the other is refused
/// and never read as the format this tree does have a type for.
const BRAIN_FLOAT_ORDERING: &str =
    include_str!("fixtures/brain-float-ordering.ll");

/// The same width classified, refused for the same reason.
const BRAIN_FLOAT_CLASS: &str = include_str!("fixtures/brain-float-class.ll");

/// Whether one module lowers at all, with no stub standing in for it.
///
/// Stubbing is on by default and a stubbed body is a trap that lowers without
/// complaint, so a refusal would be invisible under it. Each refused shape is
/// a module of its own, because a translation refuses on the first body it
/// cannot spell and two shapes in one file would leave the second unread.
fn lowers(source: &str) -> bool {
    let mut options = LlvmFrontendOptions::default();
    options.stub_unlowerable = false;
    LlvmFrontend::new(options)
        .translate(source.as_bytes())
        .is_ok()
}

#[test]
fn arithmetic_over_a_float_narrower_than_any_register_is_refused() {
    assert!(
        !lowers(HALF_ARITHMETIC),
        "no PolyASM step rounds at a width PolyASM has no register for"
    );
}

#[test]
fn a_conversion_out_of_a_narrow_float_is_refused() {
    assert!(
        !lowers(HALF_WIDENED),
        "a widening reads the float bank and a narrow float is not in it"
    );
}

#[test]
fn ordering_two_floats_of_a_format_nothing_states_is_refused() {
    assert!(
        !lowers(BRAIN_FLOAT_ORDERING),
        "nothing here says where a brain float's exponent ends"
    );
}

#[test]
fn classifying_a_float_of_a_format_nothing_states_is_refused() {
    assert!(
        !lowers(BRAIN_FLOAT_CLASS),
        "the bounds a classification reads are places in a format"
    );
}

/// Lowers one scenario and answers the container it becomes.
///
/// The frontend answers a program rather than bytes, and the bytes are that
/// program's own encoding, so a test asking about emitted code asks the
/// program for them rather than passing a buffer in.
fn translated(source: &str, options: LlvmFrontendOptions) -> Vec<u8> {
    let frontend = LlvmFrontend::new(options);
    let program = frontend
        .translate(source.as_bytes())
        .expect("the scenario lowers");
    let bytes = Program::encoded(&program)
        .expect("the program carries its own encoding")
        .to_vec();
    assert!(!bytes.is_empty(), "an image is written");
    bytes
}

/// Lowers one scenario under the default tuning and reads the image back.
fn lowered(source: &str) -> ImageShape {
    lowered_with(source, LlvmFrontendOptions::default())
}

/// Lowers one scenario under an explicit tuning and reads the image back.
fn lowered_with(source: &str, options: LlvmFrontendOptions) -> ImageShape {
    shape(&translated(source, options)).expect("the image reads back")
}

/// Lowers one scenario and answers the exact bytes of its image.
fn emitted(source: &str, entry: &str) -> Vec<u8> {
    let mut options = LlvmFrontendOptions::default();
    options.entry = entry.into();
    translated(source, options)
}

/// Answers every direct-call spelling one emitted module carries.
fn direct_calls(source: &str, entry: &str) -> Vec<Opcode> {
    let mut options = LlvmFrontendOptions::default();
    options.entry = entry.into();
    options.opt_level = 0;
    let image = translated(source, options);
    let view = decode_container(&image).expect("the container decodes");
    let sections = decode_sections(view.payload()).expect("the table decodes");
    let executable = sections
        .iter()
        .find_map(|section| decode_executable(section).ok())
        .expect("the executable section decodes");
    let mut calls = Vec::new();
    for function in executable.functions() {
        let framed = instructions(function.code(), function.code_size())
            .expect("the function instructions decode");
        for instruction in framed {
            if ::polyasm_format::transfer::calls_direct(instruction.opcode()) {
                calls.push(instruction.opcode());
            }
        }
    }
    calls
}

/// Answers one record by name, failing loudly when it is missing.
fn record<'a>(image: &'a ImageShape, name: &str) -> &'a RecordShape {
    image
        .record(name)
        .unwrap_or_else(|| panic!("{name} is emitted"))
}

#[test]
fn the_frontend_names_the_language_it_accepts() {
    assert_eq!(LlvmFrontend::default().language(), Some("llvm-ir"));
}

/// A body that does nothing reserves nothing and promises nothing.
///
/// A promise is the set of bank registers a body destroys, and the prologue
/// that states it is written before the body has destroyed anything, so it
/// promised every register the file could hand out. A body that does nothing
/// destroys none, and it wrote the row anyway: fifteen stores at entry,
/// fifteen loads at exit and a hundred and twenty-eight bytes of frame, for a
/// body whose whole work is to return.
///
/// `Lowering::settle_promises` writes the row again once the body is selected,
/// against the set the selection actually took, and takes the row back where
/// that set is empty and the frame had no other reason to exist. So the
/// emptiest body in the tree is the one that shows the whole of what that is
/// worth: no frame row at all, and its entire text is the return.
///
/// The two numbers are held apart on purpose. `frame_pushes` says whether a
/// debt to a caller was written and `stack_bytes` says whether a working
/// frame was asked for; a body can want the second without owing the first,
/// and reading either one alone would let the other move unnoticed.
#[test]
fn a_body_that_does_nothing_reserves_nothing_and_promises_nothing() {
    let image = lowered(EMPTY_BODY);
    let empty_body = record(&image, "empty_body");

    assert!(
        empty_body.reserves_no_stack(),
        "{empty_body:?} borrowed no slot"
    );
    assert_eq!(
        empty_body.frame_pushes, 0,
        "{empty_body:?} destroys no bank register, so it owes no promise"
    );
    assert_eq!(
        empty_body.instructions, 1,
        "{empty_body:?} is the return and nothing else"
    );
    assert_eq!(empty_body.loads, 0);
    assert_eq!(empty_body.stores, 0);
    assert_eq!(empty_body.stack_bytes, 0);
}

#[test]
fn an_operand_no_register_holds_is_read_past_and_never_a_panic() {
    let mut options = LlvmFrontendOptions::default();
    options.opt_level = 0;
    let image = lowered_with(METADATA_OPERAND, options);
    let copy = record(&image, "copy_under_a_scope");

    assert_eq!(copy.loads, 1, "{copy:?}");
    assert_eq!(copy.stores, 1, "{copy:?}");
}

#[test]
fn an_eight_byte_copy_is_one_load_and_one_store_without_a_loop() {
    let image = lowered(COPY_ONE_WORD);
    let copy = record(&image, "copy_one_word");

    assert_eq!(copy.loads, 1, "{copy:?}");
    assert_eq!(copy.stores, 1, "{copy:?}");
    assert_eq!(copy.loops, 0, "{copy:?} kept no loop");
    assert!(copy.reserves_no_stack(), "{copy:?} borrowed no slot");
}

#[test]
fn a_sixty_four_byte_copy_is_unrolled_into_eight_pairs() {
    let image = lowered(COPY_ONE_CACHE_LINE);
    let copy = record(&image, "copy_one_cache_line");

    assert_eq!(copy.loops, 0, "{copy:?} is flattened");
    assert_eq!(copy.stores, 8, "{copy:?} wrote eight words");
    assert!(copy.loads >= 8, "{copy:?} read at least as many");
    assert!(copy.reserves_no_stack(), "{copy:?} borrowed no slot");
}

#[test]
fn turning_unrolling_off_leaves_the_same_copy_a_loop() {
    let mut options = LlvmFrontendOptions::default();
    options.loop_unrolling = false;
    let rolled = lowered_with(COPY_ONE_CACHE_LINE, options);
    let rolled = record(&rolled, "copy_one_cache_line");

    assert!(rolled.is_rolled(), "{rolled:?} stayed a loop");
    assert_eq!(rolled.stores, 1, "{rolled:?} copies once per turn");
}

#[test]
fn a_four_kibibyte_copy_stays_a_loop_rather_than_becoming_a_transcript() {
    let image = lowered(COPY_ONE_PAGE);
    let copy = record(&image, "copy_one_page");

    assert!(copy.is_rolled(), "{copy:?} stayed a loop");
    assert!(
        copy.stores < 64,
        "{copy:?} did not unroll five hundred times"
    );
    assert!(copy.loop_body != 0, "{copy:?} has a loop body");
    assert!(
        copy.loop_body <= copy.instructions,
        "{copy:?} loop body fits its record"
    );
}

#[test]
fn a_thousand_copies_are_a_loop_and_not_a_thousand_copies() {
    let image = lowered(COPY_ONE_WORD_IN_LOOP);
    let copy = record(&image, "copy_one_word_in_loop");

    assert!(copy.is_rolled(), "{copy:?} stayed a loop");
    assert!(
        copy.stores < 64,
        "{copy:?} is not replicated a thousand times"
    );
    assert_eq!(copy.loads, copy.stores, "{copy:?} pairs its accesses");
    assert!(copy.instructions < 256, "{copy:?} stayed small");
}

#[test]
fn an_allocation_binds_straight_to_the_allocator_record() {
    let image = lowered(ALLOCATE_ONE_WORD);
    let caller = record(&image, "allocate_one_word");

    assert_eq!(caller.bound_calls, 1, "{caller:?} reaches the record");
    assert_eq!(caller.host_calls, 0, "{caller:?} needs no trampoline");
    assert_eq!(image.trampolines(), 0, "{image:?} carries no trampoline");
    assert_eq!(caller.frame_pushes, 1, "{caller:?} links one frame");
    assert_eq!(
        caller.stack_allocations, 0,
        "{caller:?} reserved nothing it does not use"
    );
}

#[test]
fn a_thousand_allocations_keep_one_call_site() {
    let image = lowered(ALLOCATE_ONE_WORD_IN_LOOP);
    let caller = record(&image, "allocate_one_word_in_loop");

    assert!(caller.is_rolled(), "{caller:?} stayed a loop");
    assert!(caller.bound_calls >= 1, "{caller:?} still calls");
    assert!(
        caller.bound_calls <= 16,
        "{caller:?} is not written out a thousand times"
    );
    assert_eq!(image.trampolines(), 0, "{image:?} carries no trampoline");
}

#[test]
fn a_short_scan_is_flattened_and_a_long_one_is_not() {
    let short = lowered(PATTERN_BUILD);
    let short = record(&short, "pattern_build");
    let long = lowered(PATTERN_MATCH);
    let long = record(&long, "pattern_search");

    assert_eq!(short.loops, 0, "{short:?} is flattened");
    assert!(short.loads != 0, "{short:?} reads");
    assert_eq!(short.stores, 0, "{short:?} writes nothing");
    assert!(short.reserves_no_stack(), "{short:?} borrowed no slot");
    assert!(long.is_rolled(), "{long:?} stayed a loop");
    assert!(
        long.loads < short.loads * 8,
        "{long:?} reads far less text than {short:?} scaled up"
    );
}

#[test]
fn two_scans_share_one_record_and_two_bound_calls() {
    let image = lowered(PATTERN_MATCH);
    let driver = record(&image, "pattern_match");
    let matcher = record(&image, "pattern_search");

    assert_eq!(driver.bound_calls, 2, "{driver:?} enters the matcher twice");
    assert_eq!(driver.host_calls, 0, "{driver:?} needs no trampoline");
    assert!(matcher.is_rolled(), "{matcher:?} stayed a loop");
    assert_eq!(image.trampolines(), 0, "{image:?} carries no trampoline");
}

#[test]
fn epipe_host_runs_are_dedicated_rows_and_never_imports() {
    let once = lowered(PIPELINE_BUILD);
    let twice = lowered(PIPELINE_RUN);
    let first = record(&once, "pipeline_build");
    let second = record(&twice, "pipeline_run");

    assert!(once.imports.is_empty(), "{once:?} imports no ePipe row");
    assert!(twice.imports.is_empty(), "{twice:?} imports no ePipe row");
    assert_eq!(first.host_calls, 0, "{first:?}");
    assert_eq!(second.host_calls, 0, "{second:?}");
    assert_eq!(first.epipe_run_host, 1, "{first:?}");
    assert_eq!(second.epipe_run_host, 2, "{second:?} names it twice");
    assert_eq!(second.bound_calls, 0, "{second:?} binds no record");
    assert_eq!(first.frame_pushes, 0, "{first:?} enters no record");
    assert_eq!(second.frame_pushes, 0, "{second:?} enters no record");
    assert_eq!(first.moves, 1, "{first:?} moves only its returned answer");
    assert_eq!(second.moves, 1, "{second:?} moves only its returned answer");
}

#[test]
fn every_runtime_work_role_lowers_to_exactly_its_dedicated_row() {
    let image = lowered(RUNTIME_WORK);
    let work = record(&image, "runtime_work");

    assert!(image.imports.is_empty(), "{image:?} imports no runtime row");
    assert_eq!(work.host_calls, 0, "{work:?}");
    assert_eq!(work.runtime_work_reads, 1, "{work:?}");
    assert_eq!(work.runtime_work_aborts, 1, "{work:?}");
    assert_eq!(work.runtime_work_wakes, 1, "{work:?}");
    assert_eq!(work.runtime_work_wakes_current, 1, "{work:?}");
    assert_eq!(work.epipe_run_host, 0, "{work:?}");
    assert_eq!(work.frame_pushes, 0, "{work:?} enters no record");
    assert_eq!(work.moves, 1, "{work:?} moves only its returned work ID");
}

#[test]
fn an_unrelated_registered_host_operation_remains_a_raw_host_call() {
    let image = lowered(GENERIC_HOST_CALL);
    let caller = record(&image, "generic_host_call");

    assert_eq!(image.imports, ["polyasm::edma::read"], "{image:?}");
    assert_eq!(caller.host_calls, 1, "{caller:?}");
    assert_eq!(caller.epipe_run_host, 0, "{caller:?}");
    assert_eq!(caller.runtime_work_reads, 0, "{caller:?}");
    assert_eq!(caller.runtime_work_aborts, 0, "{caller:?}");
    assert_eq!(caller.runtime_work_wakes, 0, "{caller:?}");
    assert_eq!(caller.runtime_work_wakes_current, 0, "{caller:?}");
}

#[test]
fn an_epipe_spawn_with_no_dedicated_opcode_is_refused() {
    assert!(
        !lowers(UNSPELLED_EPIPE_SPAWN),
        "an ePipe spawn cannot borrow the host-run row or a raw syscall"
    );
}

#[test]
fn a_body_with_no_call_never_shuffles_its_arguments() {
    let scan = lowered(PATTERN_BUILD);
    let scan = record(&scan, "pattern_build");
    let driver = lowered(PATTERN_MATCH);
    let matcher = record(&driver, "pattern_search");

    assert!(
        matcher.moves >= scan.moves,
        "a body that is entered holds its argument: {matcher:?} against {scan:?}"
    );
}

#[test]
fn an_emitted_image_links_and_decodes_the_way_a_loader_reads_it() {
    let image = emitted(COPY_ONE_WORD, "copy_one_word");
    let view = decode_container(&image).expect("the container decodes");
    let sections = decode_sections(view.payload()).expect("the table decodes");
    let linked = link(Linkable {
        sections: &sections,
        header: view.header(),
        heap_end: None,
    })
    .expect("the image links");
    let program = decode(&linked.functions).expect("the image decodes");

    assert_eq!(
        view.header().entry,
        Some(0),
        "the named record is the entry"
    );
    assert!(linked.entry.is_some(), "the entry is placed");
    assert!(
        program.function_by_record(0).is_some(),
        "the record is decoded"
    );
}

#[test]
fn a_rust_entry_selector_names_the_crate_root_record() {
    let image = emitted(RUST_ENTRY, "18polyasm_demo_guest13polyasm_entry");
    let view = decode_container(&image).expect("the container decodes");
    let sections = decode_sections(view.payload()).expect("the table decodes");
    let executable = sections
        .iter()
        .find_map(|section| decode_executable(section).ok())
        .expect("the executable section decodes");
    let entry = view
        .header()
        .entry
        .and_then(|entry| usize::try_from(entry).ok())
        .and_then(|entry| executable.functions().get(entry))
        .expect("the selected entry exists");

    assert!(
        entry.name().ends_with("13polyasm_entry"),
        "the Rust item selector reaches the crate-root entry: {}",
        entry.name()
    );
}

#[test]
fn an_emitted_numbered_call_resolves_to_the_record_it_names() {
    let image = emitted(ALLOCATE_ONE_WORD, "allocate_one_word");
    let view = decode_container(&image).expect("the container decodes");
    let sections = decode_sections(view.payload()).expect("the table decodes");
    let linked = link(Linkable {
        sections: &sections,
        header: view.header(),
        heap_end: None,
    })
    .expect("the image links");
    let program = decode(&linked.functions).expect("the image decodes");
    let caller = program
        .function_by_record(0)
        .expect("the caller is decoded");
    let mut bound = 0;
    for index in caller.first..caller.first + caller.count {
        let step = program.at(index).expect("every step is decoded");
        if !::polyasm_format::transfer::calls_direct(step.opcode) {
            continue;
        }
        assert_eq!(
            step.opcode,
            ::polyasm_format::executable::Opcode::Call1,
            "the allocator receives its one register argument in the entry"
        );
        assert!(
            step.target_index.is_some(),
            "{step:?} reaches a decoded instruction"
        );
        bound += 1;
    }
    assert_eq!(bound, 1, "one call is bound");
}

#[test]
fn every_numbered_call_arity_is_emitted_from_a_real_llvm_call() {
    let calls = direct_calls(NUMBERED_CALLS, "numbered_calls");

    assert!(
        calls.contains(&Opcode::Call1),
        "one register is named: {calls:?}"
    );
    assert!(
        calls.contains(&Opcode::Call2),
        "two registers are named: {calls:?}"
    );
    assert!(
        calls.contains(&Opcode::Call3),
        "three registers are named: {calls:?}"
    );
    assert!(
        calls.contains(&Opcode::Call4),
        "four registers are named: {calls:?}"
    );
}

#[test]
fn source_that_is_not_llvm_is_refused() {
    let frontend = LlvmFrontend::default();

    assert!(
        frontend.translate(b"this is not a module").is_err(),
        "a non-module is refused"
    );
}

/// Answers every framed instruction of one record in an emitted image.
fn frames(image: &[u8], name: &str) -> Vec<(Opcode, Vec<u8>)> {
    let view = decode_container(image).expect("the image is a container");
    let sections =
        decode_sections(view.payload()).expect("the image has a section table");
    for section in &sections {
        let Ok(decoded) = decode_executable(section) else {
            continue;
        };
        for function in decoded.functions() {
            if function.name() != name {
                continue;
            }
            let held = instructions(function.code(), function.code_size())
                .expect("the record frames");
            return held
                .map(|frame| (frame.opcode(), frame.operands().to_vec()))
                .collect();
        }
    }
    panic!("the image defines no record named {name}");
}

/// Answers the 64-bit immediates one record materializes.
fn immediates(frames: &[(Opcode, Vec<u8>)]) -> Vec<i64> {
    frames
        .iter()
        .filter_map(|(opcode, operands)| match opcode {
            Opcode::Xconst32 => operands
                .get(1..5)
                .and_then(|bytes| bytes.try_into().ok())
                .map(|bytes| i64::from(i32::from_le_bytes(bytes))),
            Opcode::Xconst64 => operands
                .get(1..9)
                .and_then(|bytes| bytes.try_into().ok())
                .map(i64::from_le_bytes),
            _ => None,
        })
        .collect()
}

/// Answers the displacements one record adds to an address.
fn displacements(frames: &[(Opcode, Vec<u8>)]) -> Vec<u32> {
    frames
        .iter()
        .filter(|(opcode, _)| *opcode == Opcode::Xadd64U32)
        .filter_map(|(_, operands)| {
            operands
                .get(2..6)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u32::from_le_bytes)
        })
        .collect()
}

#[test]
fn a_moving_index_moves_by_the_element_size_and_not_by_one() {
    let image = emitted(GEP_SCALED, "element");
    let frames = frames(&image, "element");
    assert!(
        frames.iter().any(|(opcode, _)| *opcode == Opcode::XMul64),
        "an index into a four-byte element is scaled before it is added"
    );
    assert!(
        immediates(&frames).contains(&4),
        "the scale an index is multiplied by is the element's own size"
    );
}

#[test]
fn a_struct_field_is_reached_at_the_offset_the_layout_gives_it() {
    let mut options = LlvmFrontendOptions::default();
    options.entry = "second".into();
    options.opt_level = 0;
    let image = translated(GEP_STRUCT, options);
    let image = image.as_slice();

    let second = frames(image, "second");
    assert!(
        displacements(&second).contains(&8),
        "field one of {{ i32, i64 }} sits eight bytes in, not one"
    );

    let third = frames(image, "third");
    assert!(
        displacements(&third).contains(&24),
        "element three of [4 x i64] sits twenty-four bytes in, not three"
    );
}

/// Lowers one scenario at a named pipeline level and answers its image.
fn emitted_at(source: &str, entry: &str, opt_level: u8) -> Vec<u8> {
    let mut options = LlvmFrontendOptions::default();
    options.entry = entry.into();
    options.opt_level = opt_level;
    translated(source, options)
}

/// Answers the bytes one data object came out as.
fn object(image: &[u8], name: &str) -> Vec<u8> {
    let view = decode_container(image).expect("the image is a container");
    let sections =
        decode_sections(view.payload()).expect("the image has a section table");
    for section in &sections {
        let Ok(decoded) = decode_executable(section) else {
            continue;
        };
        for data in decoded.data() {
            if data.name == name {
                return data.bytes.clone();
            }
        }
    }
    panic!("the image carries no data object named {name}");
}

#[test]
fn a_struct_initializer_keeps_its_fields_and_its_padding() {
    let image = emitted_at(DATA_STRUCT, "second", 0);
    assert_eq!(
        object(&image, "pair"),
        vec![7, 0, 0, 0, 3, 2, 1, 0],
        "{{ i8 7, i32 66051 }} is one byte, three of padding and four of value"
    );
}

#[test]
fn a_struct_initializer_keeps_the_padding_that_follows_its_last_field() {
    let image = emitted_at(DATA_STRUCT_TAIL, "tail", 0);
    assert_eq!(
        object(&image, "padded"),
        vec![
            255, 255, 255, 255, 255, 255, 255, 255, 7, 0, 0, 0, 0, 0, 0, 0
        ],
        "{{ i64, i8 }} is sixteen bytes, and seven of them follow the last \
         field rather than being dropped for sitting after it"
    );
}

#[test]
fn a_wide_pointer_switch_table_keeps_its_relative_addresses() {
    let image = emitted_at(DATA_RELATIVE_ADDRESS, "relative_word", 0);
    let view = decode_container(&image).expect("the image is a container");
    let sections =
        decode_sections(view.payload()).expect("the image has a section table");
    let relative = sections
        .iter()
        .find_map(|section| decode_executable(section).ok())
        .and_then(|executable| {
            executable
                .data()
                .iter()
                .find(|data| data.name == "relative")
                .cloned()
        })
        .expect("the relative table is emitted");

    assert_eq!(
        relative.bytes,
        [0, 0, 0, 0, 4, 0, 0, 0],
        "each field carries its own offset before place-relative linking"
    );
    assert_eq!(relative.relocations.len(), 2, "each target is relocated");
    for (relocation, offset, name) in [
        (&relative.relocations[0], 0, "left"),
        (&relative.relocations[1], 4, "right"),
    ] {
        assert_eq!(
            relocation.kind,
            RelocationKind::PcRelative32,
            "a target minus its carrier is place-relative"
        );
        assert_eq!(relocation.offset, offset, "the target field is named");
        assert_eq!(
            relocation.place_offset, offset,
            "the field is also the place the linker subtracts"
        );
        assert_eq!(relocation.addend, 0, "the target itself is not displaced");
        assert_eq!(relocation.name, name, "the intended target is retained");
    }

    link(Linkable {
        sections: &sections,
        header: view.header(),
        heap_end: None,
    })
    .expect("both relative addresses link at their final placements");
}

#[test]
fn a_wide_pointer_clock_import_carries_a_wide_address() {
    let image = emitted_at(WIDE_POINTER_CLOCK, "clock", 0);
    let view = decode_container(&image).expect("the image is a container");
    let sections =
        decode_sections(view.payload()).expect("the image has a section table");
    let clock = sections
        .iter()
        .find_map(|section| decode_executable(section).ok())
        .and_then(|executable| {
            executable
                .functions()
                .iter()
                .find(|function| {
                    function.name()
                        == "wasm-direct::interface::clock::wall-clock-now-raw"
                })
                .cloned()
        })
        .expect("the registered clock is emitted");

    assert_eq!(
        clock.params(),
        [AbiParam::normal(ScalarType::I64)],
        "the clock output address has the module's pointer width"
    );
}

#[test]
fn a_phi_that_names_poison_lowers_rather_than_being_refused() {
    let image = emitted_at(POISON_PHI, "choose", 0);
    let shape = shape(&image).expect("the image reads back");
    let record = record(&shape, "choose");
    assert!(
        record.instructions != 0,
        "a body whose unreachable edge names poison is still a body"
    );
}

#[test]
fn a_float_edge_naming_no_number_is_a_register_and_never_a_read_of_one() {
    let held = emitted_at(POISON_FLOAT_PHI, "choose_double", 0);
    let wide = shape(&held).expect("the image reads back");
    assert!(
        record(&wide, "choose_double").instructions != 0,
        "a double edge naming poison is still a body"
    );

    let held = emitted_at(POISON_FLOAT_PHI, "choose_float", 0);
    let narrow = shape(&held).expect("the image reads back");
    assert!(
        record(&narrow, "choose_float").instructions != 0,
        "a float edge naming undef is still a body"
    );
}

#[test]
fn a_constant_operand_is_spelled_inside_the_instruction_reading_it() {
    let image = emitted_at(IMMEDIATES, "plus", 0);

    let plus = frames(&image, "plus");
    assert!(
        plus.iter()
            .any(|(opcode, operands)| *opcode == Opcode::Xadd32U8
                && operands.get(2) == Some(&5)),
        "adding five is one instruction naming five, not a materialized five"
    );

    let minus = frames(&image, "minus");
    assert!(
        minus
            .iter()
            .any(|(opcode, operands)| *opcode == Opcode::Xsub32U8
                && operands.get(2) == Some(&1)),
        "adding minus one is subtracting one, which an immediate can spell"
    );

    let masked = frames(&image, "masked");
    assert!(
        masked
            .iter()
            .any(|(opcode, _)| *opcode == Opcode::Xband64S32),
        "a mask too wide for a signed byte still fits the word form"
    );

    let shifted = frames(&image, "shifted");
    assert!(
        shifted.iter().any(|(opcode, operands)| {
            *opcode == Opcode::Xshl32U6
                && operands
                    .get(..2)
                    .and_then(|bytes| bytes.try_into().ok())
                    .map(|bytes| u16::from_le_bytes(bytes) >> 10)
                    == Some(3)
        }),
        "a shift names its amount in the instruction itself"
    );

    assert!(
        !plus
            .iter()
            .chain(&minus)
            .chain(&masked)
            .chain(&shifted)
            .any(|(opcode, _)| matches!(
                opcode,
                Opcode::Xconst8
                    | Opcode::Xconst16
                    | Opcode::Xconst32
                    | Opcode::Xconst64
            )),
        "a folded constant is never also materialized into a register"
    );
}

#[test]
fn an_exported_work_becomes_a_lifecycle_the_runtime_can_drive() {
    use ::polyasm_format::work::{
        Role, Symbol, compiler_id, decode_for_module,
    };

    let image = emitted_at(LIFECYCLE, "", 0);
    let view = decode_container(&image).expect("the container decodes");
    let sections = decode_sections(view.payload()).expect("the table decodes");
    let count = view.header().function_count;
    let table = decode_for_module(&sections, count)
        .expect("the lifecycle decodes")
        .expect("the image carries a lifecycle");

    assert_eq!(table.works.len(), 1, "one export is one work");
    let work = &table.works[0];
    assert_eq!(
        work.id,
        compiler_id(Symbol {
            namespace: "yield",
            name: "empty_body",
        }),
        "a work is identified by its namespace and its name"
    );
    assert_eq!(
        work.manifest.as_slice(),
        b"yield::empty_body\0",
        "the manifest is the label the wire form terminates"
    );

    let named = |record: u32| -> String {
        for section in &sections {
            let Ok(decoded) = decode_executable(section) else {
                continue;
            };
            if let Some(function) = decoded.functions().get(record.to_usize()) {
                return function.name().into();
            }
        }
        panic!("the image defines no record {record}");
    };
    for (role, suffix) in [
        (Role::Alloc, "alloc"),
        (Role::Start, "start"),
        (Role::Poll, "poll"),
        (Role::Drop, "drop"),
        (Role::Dealloc, "dealloc"),
    ] {
        assert_eq!(
            named(work.function(role)),
            format!("wasm-direct::guest::yield::empty_body::{suffix}"),
            "the {suffix} role names the record the guest exported for it"
        );
    }
    assert_eq!(named(table.heap_alloc), "wasm-direct::alloc::alloc");
    assert_eq!(named(table.heap_dealloc), "wasm-direct::alloc::dealloc");

    let linked = link(Linkable {
        sections: &sections,
        header: view.header(),
        heap_end: None,
    })
    .expect("the image links");
    assert!(
        linked.lifecycle.is_some(),
        "a linked image keeps the lifecycle the loader drives it through"
    );
}

/// The manifest bytes a guest declares reach the work table unchanged.
///
/// The declaration is a data object named after the work, so this asks the
/// image for the object and the table for the record and holds the two to the
/// same bytes. A derived label would read `rpc::http\0` here, which is what
/// the record published before it carried what the guest wrote.
#[test]
fn a_declared_manifest_is_what_the_work_table_publishes() {
    use ::polyasm_format::work::{
        Symbol, compiler_id, decode_for_module,
    };

    const DECLARED: &[u8] = br#"{"arch":["CPU"],"method":"GET","protocol":["L7/http"],"path":"^/?$"}"#;

    let image = emitted_at(MANIFEST_LIFECYCLE, "", 0);
    let view = decode_container(&image).expect("the container decodes");
    let sections = decode_sections(view.payload()).expect("the table decodes");
    let table = decode_for_module(&sections, view.header().function_count)
        .expect("the lifecycle decodes")
        .expect("the image carries a lifecycle");

    assert_eq!(table.works.len(), 1, "one export is one work");
    let work = &table.works[0];
    assert_eq!(
        work.id,
        compiler_id(Symbol {
            namespace: "rpc",
            name: "http",
        }),
        "a work is identified by its namespace and its name"
    );

    let mut declared = DECLARED.to_vec();
    declared.push(0);
    assert_eq!(
        work.manifest, declared,
        "the table carries the bytes the guest declared, terminated once"
    );
    assert_eq!(
        object(&image, "wasm-direct::guest::rpc::http::manifest"),
        declared,
        "the declaration the table read stands in the image under its name"
    );
    assert_ne!(
        work.manifest.as_slice(),
        b"rpc::http\0",
        "a declared manifest replaces the label a work would otherwise carry"
    );
}
