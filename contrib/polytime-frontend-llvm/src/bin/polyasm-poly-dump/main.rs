//! The steps one emitted `.poly` carries for one named record.
//!
//! # Why this stands beside the emitter
//!
//! A fault in a run names a machine instruction, and a machine instruction is
//! two translations away from what this frontend wrote: the lowering writes
//! steps into a container, and a machine reads that container and emits bytes.
//! When a body's bytes are missing an addition, exactly one of those two lost
//! it, and the only place that question is settled is the container itself.
//!
//! Reading it is not a judgement about a lowering, so this says nothing about
//! whether a body is right. It answers what the image holds, which is the
//! denominator every claim about a dropped step is measured against.
//!
//! # Why a step row carries its immediate and its auxiliary word
//!
//! A row used to be its ordinal, its opcode and the registers it names, and
//! two frame stores to two different slots of the same frame were the same
//! four characters. Every question about the frame that asks *which* slot was
//! therefore unanswerable off this: how many evictions are read exactly once,
//! how many slots one body writes, and whether a load and a store are the two
//! halves of one accumulate or two unrelated rows sharing a base register.
//! Counting them by register instead made the register a stand-in for the
//! slot, which is a ceiling on the count and never its floor.
//!
//! So the two words the schema fills are written beside the registers rather
//! than dropped. They are appended and not inserted, because the readers of
//! this file split it on tabs and read the opcode and the register list by
//! position.
//!
//! # Why it writes a file rather than a stream
//!
//! A record of a large guest is thousands of steps, and the caller is a script
//! that reads it more than once — once to count and once to read around a
//! site. A file is read twice; a stream is read once.

use ::std::{fmt::Write as _, fs, path::PathBuf, process::ExitCode};

use ::clap::Parser;
use ::polyasm_format::{
    bank::Bank, decode_container, decode_sections, executable::Opcode,
    register::RegisterSet, saved,
};
use ::polytime_core::portable::{
    decode::{Instruction, decode},
    link::{Linkable, link},
};
use ::polytime_frontend_llvm::Result;
use ::wasm_direct_core::error::bail;

/// What one record promised its caller and what its steps actually name.
///
/// The two are asked of the same record because only their difference is a
/// reading: a promise is a store at entry and a load at exit for every bit of
/// it, and a bit standing for a register no step of the body names is those
/// two accesses written for nothing. Counting the promise alone says how big
/// the bank is; counting the naming alone says how crowded the body is.
struct Promised {
    /// The registers the record's frame save promises to give back.
    preserved: RegisterSet,

    /// The registers some step of the record names in an integer slot.
    named: RegisterSet,

    /// The registers some step names in a slot of one of the other two files.
    ///
    /// A frame save promises the integer file and nothing else, so a register
    /// standing here and not above is one this record's promise pays for and
    /// no integer step of it ever reads: the number is shared between the
    /// three files and the promise is not.
    elsewhere: RegisterSet,
}

impl Promised {
    /// Answers the promised registers no step of the record names.
    ///
    /// A register a step names might only be read and never written, so this
    /// is the floor of what the promise wastes and never the ceiling. The
    /// floor is what a change to the frontend has to move for the change to
    /// have moved anything at all.
    fn unused(&self) -> RegisterSet {
        let mut left = RegisterSet::EMPTY;
        for register in self.preserved.iter() {
            if !self.named.contains(register) {
                left = left.with(register);
            }
        }
        left
    }

    /// Answers the unused promise that stands for a register another file
    /// holds a value in.
    ///
    /// The reading that separates a promise nobody wanted from a promise made
    /// for the wrong file: one is a seat the selection never filled, the other
    /// is a seat it filled in a file this word does not speak for.
    fn misfiled(&self) -> RegisterSet {
        let mut left = RegisterSet::EMPTY;
        for register in self.unused().iter() {
            if self.elsewhere.contains(register) {
                left = left.with(register);
            }
        }
        left
    }
}

/// Answers the frame-save word one step carries, and nothing for any other
/// step.
///
/// The word is the operand block read whole rather than slot by slot: the
/// frame rows declare no register slot at all, so a reader walking their
/// banks walks an empty list and learns nothing about what they preserve.
fn frame_mask(step: &Instruction) -> Option<u32> {
    if step.opcode != Opcode::PushFrameSave {
        return None;
    }
    Some(step.aux)
}

/// Answers every integer register one step names in a slot of its own.
///
/// Which slots those are is asked of the registry rather than counted off the
/// spelling of the opcode: a row that writes an integer and reads two floats
/// names one register of this file and two of another, and a reader that took
/// the leading bytes would name three.
fn slot_registers(step: &Instruction) -> Filed {
    let mut held = Filed {
        integer: RegisterSet::EMPTY,
        elsewhere: RegisterSet::EMPTY,
    };
    for (slot, file) in step.regs.iter().zip(step.opcode.banks().slots()) {
        let (Some(register), Some(file)) = (slot, file) else {
            continue;
        };
        match file {
            Bank::Integer => held.integer = held.integer.with(*register),
            Bank::Float | Bank::Vector => {
                held.elsewhere = held.elsewhere.with(*register);
            }
        }
    }
    held
}

/// The registers one step names, split by whether a frame save speaks for
/// the file the slot belongs to.
struct Filed {
    /// Registers named in a slot of the integer file.
    integer: RegisterSet,

    /// Registers named in a slot of the floating-point or vector file.
    elsewhere: RegisterSet,
}

/// What one run of the dump is asked for.
#[derive(Debug, Parser)]
#[command(name = "polyasm-poly-dump")]
struct Arguments {
    /// The emitted container to read.
    #[arg(value_name = "IMAGE")]
    image: PathBuf,

    /// Which records are written, by a fragment of their name.
    #[arg(long, short, value_name = "FRAGMENT")]
    function: String,

    /// Where the steps are written.
    #[arg(long, short, value_name = "PATH")]
    output: PathBuf,
}

/// Answers every matching record's steps, and how many records were read.
///
/// The count travels beside the text because a body that matched nothing and
/// a container that decoded nothing spell the same empty answer, and only the
/// count separates them.
fn dumped(arguments: &Arguments) -> Result<(usize, usize, String)> {
    let bytes = match fs::read(&arguments.image) {
        Err(error) => bail!(
            NotFound,
            "{} does not read: {error}",
            arguments.image.display()
        ),
        Ok(bytes) => bytes,
    };
    let view = match decode_container(&bytes) {
        Err(error) => bail!(
            InvalidData,
            "{} is no container: {error}",
            arguments.image.display()
        ),
        Ok(view) => view,
    };
    let sections = match decode_sections(view.payload()) {
        Err(error) => bail!(
            InvalidData,
            "{} carries no section table: {error}",
            arguments.image.display()
        ),
        Ok(sections) => sections,
    };
    let mut seen = 0;
    let mut matched = 0;
    let mut held = String::new();
    let linked = match link(Linkable {
        sections: &sections,
        header: view.header(),
        heap_end: ::polytime_core::geometry::stack_base(),
    }) {
        Err(error) => bail!(InvalidData, "the image does not link: {error}"),
        Ok(linked) => linked,
    };
    let program = match decode(&linked.functions) {
        Err(error) => bail!(InvalidData, "the image does not decode: {error}"),
        Ok(program) => program,
    };
    {
        for function in &linked.functions {
            seen += 1;
            let name = &function.name;
            if !name.contains(&arguments.function) {
                continue;
            }
            matched += 1;
            let mut written = writeln!(
                held,
                "=== {name} code_size={} ===",
                function.code_size
            )
            .map_err(|_| ());
            let mut promise = Promised {
                preserved: RegisterSet::EMPTY,
                named: RegisterSet::EMPTY,
                elsewhere: RegisterSet::EMPTY,
            };
            let body = match program.body_of(function.record) {
                None => &[][..],
                Some((_, steps)) => steps,
            };
            for (index, step) in body.iter().enumerate() {
                let mut slots = String::new();
                for slot in step.regs.iter().flatten() {
                    let one = write!(slots, " {slot:?}").map_err(|_| ());
                    written = written.and(one);
                }
                if let Some(mask) = frame_mask(step)
                    && let Some(bank) = saved::banked(mask)
                {
                    promise.preserved = promise.preserved.union(bank);
                }
                let filed = slot_registers(step);
                promise.named = promise.named.union(filed.integer);
                promise.elsewhere = promise.elsewhere.union(filed.elsewhere);
                let row = writeln!(
                    held,
                    "{index}\t{:?}\t{slots}\t{}\t{}",
                    step.opcode, step.immediate, step.aux
                )
                .map_err(|_| ());
                written = written.and(row);
            }
            let unused = promise.unused();
            let mut names = String::new();
            for register in unused.iter() {
                let one = write!(names, " {register:?}").map_err(|_| ());
                written = written.and(one);
            }
            let promise_row = writeln!(
                held,
                "promise\t{}\tpreserved\t{}\tunused\t{}\tmisfiled\t{}\t\
                 unused_names\t{names}",
                name,
                promise.preserved.count(),
                unused.count(),
                promise.misfiled().count()
            )
            .map_err(|_| ());
            written = written.and(promise_row);
            if written.is_err() {
                bail!(Other, "{name} does not render");
            }
        }
    }
    Ok((seen, matched, held))
}

/// Reads what is named and leaves the steps where they are asked for.
fn main() -> ExitCode {
    let arguments = Arguments::parse();
    let (seen, matched, held) = match dumped(&arguments) {
        Err(error) => {
            let refusal = format!("{error}\n");
            match fs::write(&arguments.output, refusal) {
                Err(_) => return ExitCode::from(2),
                Ok(()) => return ExitCode::FAILURE,
            }
        }
        Ok(answer) => answer,
    };
    let text = format!("records\t{seen}\nmatched\t{matched}\n{held}");
    match fs::write(&arguments.output, text) {
        Err(_) => ExitCode::from(2),
        Ok(()) if matched == 0 => ExitCode::FAILURE,
        Ok(()) => ExitCode::SUCCESS,
    }
}
