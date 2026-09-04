//! Gates on the shapes a step is allowed to leave behind.
//!
//! **A rule that is only a sentence is a rule every crate has to remember,
//! and remembering fails.** These read this crate's own source at test time
//! and refuse a step that raises either count.
//!
//! # What is counted, and why nothing is judged
//!
//! Each gate counts one spelling and stops. An earlier version of the first
//! one asked whether a constructor *hid its field names*, which sounds like
//! the same question and is not: it needs somebody to decide, so its answer
//! goes stale the moment the deciding stops. `fn new` is countable. A count
//! is either right or a compile away from being right, and no reader has to
//! agree with it.
//!
//! # Why the counts are pinned rather than required to be zero
//!
//! Some of what they count is not yet wrong-shaped, it is only unfinished.
//! Demanding zero today would mean either a green that lies or a step that
//! cannot land. A pinned number says exactly what is left, refuses anything
//! more, and **has to be lowered by hand every time something is removed** —
//! so the number is never quietly true.

use std::{ffi::OsStr, fs, path::PathBuf};

/// Every Rust source file of this crate, found rather than listed.
///
/// Walked from the manifest directory, because a written-out list of modules
/// is the hand table these gates exist to catch: it stops naming a file the
/// moment one is added, and a gate that reads no file answers zero.
fn sources() -> Vec<(String, String)> {
    let mut pending =
        vec![PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")];
    let mut found = Vec::new();
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).expect("the crate has sources") {
            let path = entry.expect("a source entry reads").path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension() == Some(OsStr::new("rs")) {
                let named = path.display().to_string();
                found.push((
                    named,
                    fs::read_to_string(&path).expect("a source reads"),
                ));
            }
        }
    }
    assert!(
        found.len() >= 25,
        "the walk found {} source files, which is fewer than this crate has, \
         so every count below is answering about the wrong thing",
        found.len(),
    );
    found
}

/// How many `fn new` this crate spells.
///
/// The owner's rule, which is one sentence: **`::new` is forbidden.** The
/// reason given is that argument order is a thing callers forget, and a
/// constructor is where the names that would have said the order are not
/// written down.
///
/// Counted at every visibility, because a private one is the same shape and
/// becomes public the first time something outside needs it.
///
/// The coordinator's reading of *why they keep coming back*, recorded here as
/// his and not as a rule: a step that binds a run of same-typed parameters
/// into a struct writes a constructor to go with the struct in the same edit,
/// so the field names it has just given the caller are hidden again before
/// the step ends. That is an observation about the shape of a repair. What is
/// gated is the count.
///
/// The gate is zero and no longer pinned. `AbiParam` took four arguments and
/// now takes a literal over public fields, `InstructionStream::new` is named
/// `try_encoded` for what it checks, and `Image::new` is `Image::empty` for
/// what it answers; nothing is left for a pin to describe.
#[test]
fn no_step_adds_a_new() {
    let mut named = Vec::new();
    for (path, source) in sources() {
        for _ in 0..source.matches("fn new(").count() {
            named.push(path.clone());
        }
    }
    let spelled = named.len();

    assert_eq!(
        spelled,
        0,
        "this crate spells {spelled} `fn new`, and the gate is zero. \
         `::new` is forbidden: make the fields public and let the caller \
         write the literal, and name a checked construction `try_*` for what \
         it checks. Where they are: {named:?}",
    );
}

/// How many public signatures put two parameters of one type side by side.
///
/// Two adjacent parameters of one type accept each other's values in
/// silence — the compiler has nothing to check the order against, and the
/// program that results is well-formed and wrong.
///
/// Counted with the parameter list flattened, because a signature written
/// across several lines is the same signature and a counter that read lines
/// would answer zero for exactly the longest ones.
///
/// The gate is zero and no longer pinned. It stood at six while `two`,
/// `three` and `four` handed over runs of [`Bank`], `carried` handed over two
/// `u32`, and `Function::defined` and `Function::syscall` handed over a
/// `Vec<AbiParam>` beside a `Vec<AbiParam>`; all six now take one named
/// struct, so there is nothing left for a pin to describe.
///
/// [`Bank`]: polyasm_format::bank::Bank
#[test]
fn no_step_adds_a_signature_with_two_adjacent_parameters_of_one_type() {
    let mut named = Vec::new();
    for (_, source) in sources() {
        let flattened = source.split_whitespace().collect::<Vec<_>>().join(" ");
        let signatures = flattened
            .split("pub fn ")
            .skip(1)
            .chain(flattened.split("pub const fn ").skip(1));
        for signature in signatures {
            let Some(open) = signature.find('(') else {
                continue;
            };
            let Some(close) = signature[open..].find(')') else {
                continue;
            };
            let mut previous = String::new();
            let mut hit = false;
            for parameter in signature[open + 1..open + close].split(", ") {
                let Some((_, kind)) = parameter.split_once(": ") else {
                    previous.clear();
                    continue;
                };
                if kind == previous {
                    hit = true;
                }
                previous = kind.to_owned();
            }
            if hit {
                named.push(signature[..open].to_owned());
            }
        }
    }
    let silent = named.len();

    assert!(
        silent == 0,
        "this crate holds {silent} signatures with two adjacent parameters \
         of one type, and the gate is none: {named:?}",
    );
}
