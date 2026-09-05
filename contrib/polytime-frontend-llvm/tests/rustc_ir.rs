//! Lowering real `rustc --emit=llvm-ir` output, with no hand-written
//! fixture.
//!
//! A fixture says what the selection does with the shapes someone chose for it.
//! This says what it does with the shapes a compiler chose, which is the only
//! question that decides whether the frontend can stand where cg_clif stands.
//! It reads whatever modules `POLYTIME_LLVM_IR` names, lowers each, and leaves
//! the answer (the refusal and the reason it is given, or a record-by-record
//! instruction count) in the file `POLYTIME_LLVM_REPORT` names, so that nothing
//! has to be said on a stream.

use std::{
    cell::RefCell,
    fmt::{Debug, Write as _},
    fs,
    path::PathBuf,
};

use ::polyasm_format::ir::Program;
use ::polytime_core::portable::{
    decode::decode,
    link::{Linkable, link},
};
use ::polytime_frontend_llvm::{
    Frontend, LlvmFrontend, analysis::shape, options::LlvmFrontendOptions,
};
use ::tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Id, Record},
};

thread_local! {
    /// Whatever the first refusal says about itself.
    ///
    /// Thread local, as every static in this block is, because the subscriber
    /// runs on whichever thread emitted the event and `cargo test` gives more
    /// than one. One collection shared across threads interleaves two runs
    /// into one sequence, and "the first event after a reset" then names
    /// whatever another thread happened to say.
    ///
    /// `wasm_direct_core` carries a refusal's reason in a `tracing` event and
    /// keeps it out of the error, so listening is the way to it. The first
    /// event after a reset is the innermost refusal, and everything after it
    /// is the same failure reported again by whoever the error passed
    /// through, so this keeps the first and drops the rest.
    static REASON: RefCell<Vec<(String, usize)>> =
        const { RefCell::new(Vec::new()) };

    /// Whatever is said since the last record is stubbed.
    ///
    /// A refusal is wrapped as it travels outward and each layer that carries
    /// it says so, so the last thing said before a stub is the outermost
    /// report. The first thing said after the previous stub is the innermost
    /// refusal, which is the one that names what is missing.
    static PENDING: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };

    /// Every stubbed record paired with the refusal that stubbed it.
    static PAIRS: RefCell<Vec<(String, String)>> =
        const { RefCell::new(Vec::new()) };
}

struct Listener;

struct Capture(String);

impl Visit for Capture {
    fn record_debug(&mut self, _: &Field, value: &dyn Debug) {
        let _recorded = write!(self.0, "{value:?}");
    }
}

impl Subscriber for Listener {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut capture = Capture(String::new());
        event.record(&mut capture);
        if capture.0.starts_with("stubbed ") {
            let cause = PENDING.with_borrow_mut(|seen| {
                let first = seen.first().cloned();
                seen.clear();
                first.unwrap_or_default()
            });
            PAIRS.with_borrow_mut(|held| {
                held.push((capture.0.clone(), cause));
            });
            return;
        }
        PENDING.with_borrow_mut(|seen| {
            if seen.len() < 8 {
                seen.push(capture.0.clone());
            }
        });
        REASON.with_borrow_mut(|held| {
            let room = held.len() < 512;
            match held.iter_mut().find(|(text, _)| *text == capture.0) {
                Some((_, count)) => *count += 1,
                None if room => held.push((capture.0, 1)),
                None => {}
            }
        });
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

fn taken() -> String {
    REASON.with_borrow_mut(|held| {
        let mut seen = std::mem::take(held);
        seen.sort_by(|left, right| right.1.cmp(&left.1));
        seen.iter()
            .map(|(text, count)| format!("{count}\t{text}"))
            .collect::<Vec<_>>()
            .join("\n")
    })
}

/// The module `rustc` is asked to compile.
///
/// A loop, a call it cannot see through, and an addition that carries an
/// overflow check: the shape every scalar gap measured in this tree comes out
/// of. Small enough that a refusal names one missing thing rather than many.
const SUBJECT: &str = "\
#![no_std]\n\
#[unsafe(no_mangle)]\n\
pub extern \"C\" fn total(count: u32) -> u32 {\n\
    let mut sum = 0_u32;\n\
    for step in 0..count {\n\
        sum = sum.wrapping_add(step);\n\
    }\n\
    sum\n\
}\n\
#[panic_handler]\n\
fn panicked(_: &core::panic::PanicInfo) -> ! {\n\
    loop {}\n\
}\n";

/// Asks `rustc` for the LLVM IR of [`SUBJECT`] and answers its bytes.
///
/// Everything is written into cargo's own scratch directory under the target
/// directory, so nothing lands in the source tree. A machine without `rustc`
/// fails here, which is the honest answer for a test whose whole subject is a
/// compiler's output.
fn rustc_llvm_ir() -> Vec<u8> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(&dir).expect("cargo's scratch directory is writable");
    let source = dir.join("rustc_ir_subject.rs");
    fs::write(&source, SUBJECT).expect("the subject is writable");
    let status = std::process::Command::new("rustc")
        .arg("--crate-type=lib")
        .arg("--crate-name=subject")
        .arg("--emit=llvm-ir")
        .arg("-Copt-level=3")
        .arg("--out-dir")
        .arg(&dir)
        .arg(&source)
        .status()
        .expect("rustc runs on this machine");
    assert!(status.success(), "rustc refused the subject module");
    fs::read(dir.join("subject.ll")).expect("rustc wrote the IR")
}

/// Lowers LLVM IR this test asked `rustc` for, and reads back which half
/// answered.
///
/// The input is produced here, so the test needs nothing set in the
/// environment to do its work: an absent variable answering "passed" is how a
/// green result gets reported for a lowering nobody ran.
///
/// Both halves of the name are assertions. A lowering answers records, and a
/// refusal says what is missing through `tracing`, which is where
/// `wasm_direct_core` carries a reason. An answer that is neither is the one
/// outcome this refuses.
#[test]
fn real_compiler_output_lowers_or_says_why() {
    let _already_installed =
        ::tracing::subscriber::set_global_default(Listener);
    let _drained = taken();
    let ir = rustc_llvm_ir();
    let frontend = LlvmFrontend::new(LlvmFrontendOptions::default());
    match frontend.translate(&ir) {
        Ok(program) => {
            let bytes = Program::encoded(&program)
                .expect("the program carries its own encoding")
                .to_vec();
            let shaped = shape(&bytes).expect("the lowered image reads back");
            assert!(
                !shaped.records.is_empty(),
                "the frontend answered an image holding no record at all",
            );
        }
        Err(error) => {
            let said = taken();
            assert!(
                !said.is_empty(),
                "the frontend refused real compiler output without saying \
                 why: {error:?}",
            );
        }
    }
    if let Ok(report) = std::env::var("POLYTIME_LLVM_REPORT") {
        write_report(report);
    }
}

/// Writes what every module named by `POLYTIME_POLY` and `POLYTIME_LLVM_IR`
/// answers into the file `report` names.
///
/// A reporting tool the test above reaches when a caller asks for it by naming
/// the file. It asserts nothing: what it produces is a table for a reader, and
/// the assertions are the ones above it.
fn write_report(report: String) {
    let source = std::env::var("POLYTIME_LLVM_IR").unwrap_or_default();
    let _already_installed =
        ::tracing::subscriber::set_global_default(Listener);
    let mut answer = String::new();
    let filter = std::env::var("POLYTIME_POLY_FILTER").unwrap_or_default();
    for entry in std::env::var("POLYTIME_POLY")
        .unwrap_or_default()
        .split(':')
        .filter(|entry| !entry.is_empty())
    {
        let bytes = match fs::read(PathBuf::from(entry)) {
            Err(error) => {
                let _recorded =
                    writeln!(answer, "{entry}\tunreadable\t{error}");
                continue;
            }
            Ok(bytes) => bytes,
        };
        let view = match ::polyasm_format::decode_container(&bytes) {
            Err(error) => {
                let _recorded =
                    writeln!(answer, "{entry}\tundecodable\t{error:?}");
                continue;
            }
            Ok(view) => view,
        };
        let sections = match ::polyasm_format::decode_sections(view.payload()) {
            Err(error) => {
                let _recorded =
                    writeln!(answer, "{entry}\tno sections\t{error:?}");
                continue;
            }
            Ok(sections) => sections,
        };
        match link(Linkable {
            sections: &sections,
            header: view.header(),
            heap_end: None,
        }) {
            Err(error) => {
                let _recorded =
                    writeln!(answer, "{entry}\tunlinkable\t{error:?}");
            }
            Ok(linked) => {
                let works = linked
                    .lifecycle
                    .as_ref()
                    .map(|table| table.works.len())
                    .unwrap_or_default();
                let _recorded = writeln!(
                    answer,
                    "{entry}\tlinked\tbytes={}\trecords={}\tworks={works}\timports={}\tdata={}",
                    bytes.len(),
                    linked.functions.len(),
                    linked.imports.len(),
                    linked.data.len()
                );
                match decode(&linked.functions) {
                    Err(error) => {
                        let _recorded =
                            writeln!(answer, "\tundecodable\t{error:?}");
                    }
                    Ok(program) => {
                        let _recorded = writeln!(
                            answer,
                            "\tdecoded\tentry_record_present={}",
                            program.function_by_record(0).is_some()
                        );
                    }
                }
            }
        }
        for section in &sections {
            let Ok(image) = ::polyasm_format::executable::decode(section)
            else {
                continue;
            };
            let mut traps = 0_usize;
            for function in image.functions() {
                let Ok(frames) = ::polyasm_format::executable::instructions(
                    function.code(),
                    function.code_size(),
                ) else {
                    continue;
                };
                let held: Vec<_> = frames.collect();
                if held.len() == 1
                    && held[0].opcode()
                        == ::polyasm_format::executable::Opcode::Trap
                {
                    traps += 1;
                }
                if filter.is_empty() || !function.name().contains(&filter) {
                    continue;
                }
                let _recorded =
                    writeln!(answer, "\t{}\t{}", function.name(), held.len());
            }
            let _recorded = writeln!(answer, "\ttrapping_records\t{traps}");
        }
    }

    for entry in source.split(':').filter(|entry| !entry.is_empty()) {
        let path = PathBuf::from(entry);
        let bytes = match fs::read(&path) {
            Err(error) => {
                let _recorded =
                    writeln!(answer, "{entry}\tunreadable\t{error}");
                continue;
            }
            Ok(bytes) => bytes,
        };
        let frontend = LlvmFrontend::new(LlvmFrontendOptions::default());
        let _drained = taken();
        match frontend.image(&bytes) {
            Err(error) => {
                let _recorded =
                    writeln!(answer, "{entry}\trefused\t{error}\t{}", taken());
            }
            Ok(image) => {
                if let Ok(out) = std::env::var("POLYTIME_LLVM_POLY_OUT") {
                    fs::write(out, &image).expect(
                        "the image is written where POLYTIME_LLVM_POLY_OUT names",
                    );
                }
                match shape(&image) {
                    Err(error) => {
                        let _recorded = writeln!(
                            answer,
                            "{entry}\tunreadable\t{error}\t{}",
                            taken()
                        );
                    }
                    Ok(shape) => {
                        let total: u32 = shape
                            .records
                            .iter()
                            .map(|record| record.instructions)
                            .sum();
                        let stubs = shape
                            .records
                            .iter()
                            .filter(|record| record.instructions == 1)
                            .count();
                        let _recorded = writeln!(
                            answer,
                            "{entry}\tlowered\tbytes={}\trecords={}\tinstructions={total}\tone_instruction_records={stubs}\timports={}",
                            image.len(),
                            shape.records.len(),
                            shape.imports.len()
                        );
                        let _drained = taken();
                        PAIRS.with_borrow(|held| {
                            let mut counted: Vec<(String, usize)> = Vec::new();
                            for (record, cause) in held.iter() {
                                let _recorded =
                                    writeln!(answer, "STUB\t{record}\t{cause}");
                                match counted
                                    .iter_mut()
                                    .find(|(text, _)| text == cause)
                                {
                                    Some((_, count)) => *count += 1,
                                    None => counted.push((cause.clone(), 1)),
                                }
                            }
                            counted.sort_by(|left, right| right.1.cmp(&left.1));
                            for (cause, count) in counted {
                                let _recorded = writeln!(
                                    answer,
                                    "REASON\t{count}\t{cause}"
                                );
                            }
                        });
                        for record in &shape.records {
                            let _recorded = writeln!(
                                answer,
                                "\t{}\t{}\tloads={}\tstores={}\tmoves={}\tconstants={}\tcalls={}\tframes={}\tstack={}",
                                record.name,
                                record.instructions,
                                record.loads,
                                record.stores,
                                record.moves,
                                record.constants,
                                record.bound_calls + record.host_calls,
                                record.frame_pushes,
                                record.stack_bytes
                            );
                        }
                    }
                }
            }
        }
    }
    fs::write(report, answer)
        .expect("the report is written where POLYTIME_LLVM_REPORT names");
}
