//! Lowering real `rustc --emit=llvm-ir` output rather than a hand-written
//! fixture.
//!
//! A fixture says what the selection does with the shapes someone chose for
//! it. This says what it does with the shapes a compiler chose, which is the
//! only question that decides whether the frontend can stand where cg_clif
//! stands. It reads whatever modules `POLYTIME_LLVM_IR` names, lowers each,
//! and leaves the answer -- the refusal and the reason it was given, or a
//! record-by-record instruction count -- in the file `POLYTIME_LLVM_REPORT`
//! names, so that nothing has to be said on a stream.

use std::{
    fmt::{Debug, Write as _},
    fs,
    path::PathBuf,
    sync::{Mutex, OnceLock},
};

use ::polytime_frontend_llvm::{
    LlvmFrontend, analysis::shape, options::LlvmFrontendOptions,
};
use ::polytime_portable::portable::{decode::decode, link::link};
use ::tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Id, Record},
};

/// Whatever the first refusal said about itself.
///
/// `wasm_direct_core` carries a refusal's reason in a `tracing` event rather
/// than in the error, so the reason is only reachable by listening. The first
/// event after a reset is the innermost refusal; everything after it is the
/// same failure being reported again by whoever the error passed through, so
/// this keeps the first and drops the rest.
static REASON: OnceLock<Mutex<Vec<(String, usize)>>> = OnceLock::new();

fn reason() -> &'static Mutex<Vec<(String, usize)>> {
    REASON.get_or_init(Mutex::default)
}

/// Whatever has been said since the last record was stubbed.
///
/// A refusal is wrapped as it travels outward, and each layer that carries it
/// says so, so the last thing said before a stub is the outermost report and
/// not the reason. The first thing said after the previous stub is the
/// innermost refusal, which is the one that names what is missing.
static PENDING: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

fn pending() -> &'static Mutex<Vec<String>> {
    PENDING.get_or_init(Mutex::default)
}

/// Every stubbed record paired with the refusal that stubbed it.
static PAIRS: OnceLock<Mutex<Vec<(String, String)>>> = OnceLock::new();

fn pairs() -> &'static Mutex<Vec<(String, String)>> {
    PAIRS.get_or_init(Mutex::default)
}

struct Listener;

struct Capture(String);

impl Visit for Capture {
    fn record_debug(&mut self, _: &Field, value: &dyn Debug) {
        let _ = write!(self.0, "{value:?}");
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
            let cause = pending()
                .lock()
                .ok()
                .and_then(|mut seen| {
                    let first = seen.first().cloned();
                    seen.clear();
                    first
                })
                .unwrap_or_default();
            if let Ok(mut held) = pairs().lock() {
                held.push((capture.0.clone(), cause));
            }
            return;
        }
        if let Ok(mut seen) = pending().lock()
            && seen.len() < 8
        {
            seen.push(capture.0.clone());
        }
        if let Ok(mut held) = reason().lock() {
            let room = held.len() < 512;
            match held.iter_mut().find(|(text, _)| *text == capture.0) {
                Some((_, count)) => *count += 1,
                None if room => held.push((capture.0, 1)),
                None => {}
            }
        }
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

fn taken() -> String {
    match reason().lock() {
        Err(_) => String::new(),
        Ok(mut held) => {
            let mut seen = std::mem::take(&mut *held);
            seen.sort_by(|left, right| right.1.cmp(&left.1));
            seen.iter()
                .map(|(text, count)| format!("{count}\t{text}"))
                .collect::<Vec<_>>()
                .join("\n")
        }
    }
}

#[test]
fn real_compiler_output_lowers_or_says_why() {
    let Ok(report) = std::env::var("POLYTIME_LLVM_REPORT") else {
        return;
    };
    let source = std::env::var("POLYTIME_LLVM_IR").unwrap_or_default();
    let _ = ::tracing::subscriber::set_global_default(Listener);
    let mut answer = String::new();
    let filter = std::env::var("POLYTIME_POLY_FILTER").unwrap_or_default();
    for entry in std::env::var("POLYTIME_POLY")
        .unwrap_or_default()
        .split(':')
        .filter(|entry| !entry.is_empty())
    {
        let bytes = match fs::read(PathBuf::from(entry)) {
            Err(error) => {
                let _ = writeln!(answer, "{entry}\tunreadable\t{error}");
                continue;
            }
            Ok(bytes) => bytes,
        };
        let view = match ::polyasm_format::decode_container(&bytes) {
            Err(error) => {
                let _ = writeln!(answer, "{entry}\tundecodable\t{error:?}");
                continue;
            }
            Ok(view) => view,
        };
        let sections = match ::polyasm_format::decode_sections(view.payload()) {
            Err(error) => {
                let _ = writeln!(answer, "{entry}\tno sections\t{error:?}");
                continue;
            }
            Ok(sections) => sections,
        };
        match link(&sections, view.header()) {
            Err(error) => {
                let _ = writeln!(answer, "{entry}\tunlinkable\t{error:?}");
            }
            Ok(linked) => {
                let works = linked
                    .lifecycle
                    .as_ref()
                    .map(|table| table.works().len())
                    .unwrap_or_default();
                let _ = writeln!(
                    answer,
                    "{entry}\tlinked\tbytes={}\trecords={}\tworks={works}\timports={}\tdata={}",
                    bytes.len(),
                    linked.functions.len(),
                    linked.imports.len(),
                    linked.data.len()
                );
                match decode(&linked.functions) {
                    Err(error) => {
                        let _ = writeln!(answer, "\tundecodable\t{error:?}");
                    }
                    Ok(program) => {
                        let _ = writeln!(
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
                let _ =
                    writeln!(answer, "\t{}\t{}", function.name(), held.len());
            }
            let _ = writeln!(answer, "\ttrapping_records\t{traps}");
        }
    }

    for entry in source.split(':').filter(|entry| !entry.is_empty()) {
        let path = PathBuf::from(entry);
        let bytes = match fs::read(&path) {
            Err(error) => {
                let _ = writeln!(answer, "{entry}\tunreadable\t{error}");
                continue;
            }
            Ok(bytes) => bytes,
        };
        let frontend = LlvmFrontend::new(LlvmFrontendOptions::default());
        let _ = taken();
        match frontend.image(&bytes) {
            Err(error) => {
                let _ =
                    writeln!(answer, "{entry}\trefused\t{error}\t{}", taken());
            }
            Ok(image) => {
                if let Ok(out) = std::env::var("POLYTIME_LLVM_POLY_OUT") {
                    let _ = fs::write(out, &image);
                }
                match shape(&image) {
                    Err(error) => {
                        let _ = writeln!(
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
                        let _ = writeln!(
                            answer,
                            "{entry}\tlowered\tbytes={}\trecords={}\tinstructions={total}\tone_instruction_records={stubs}\timports={}",
                            image.len(),
                            shape.records.len(),
                            shape.imports.len()
                        );
                        let _ = taken();
                        if let Ok(held) = pairs().lock() {
                            let mut counted: Vec<(String, usize)> = Vec::new();
                            for (record, cause) in held.iter() {
                                let _ =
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
                                let _ = writeln!(
                                    answer,
                                    "REASON\t{count}\t{cause}"
                                );
                            }
                        }
                        for record in &shape.records {
                            let _ = writeln!(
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
    let _ = fs::write(report, answer);
}
