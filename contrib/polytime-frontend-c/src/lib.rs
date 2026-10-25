//! C and C++ frontend: `source -> PolyASM IR -> target`, both directions
//! under the Frontend impls of C and C++.
//!
//! It is reached through [`::polytime_core::frontend::Frontend`] alone, and
//! [`CFrontend`] and [`CxxFrontend`] are the items it exposes: every setting
//! is a field of those structs, built through their `clap` derive, through
//! [`Default`], or through [`From`], which reads a C frontend's settings into
//! the C++ one.
//!
//! As a source it reads C and C++ into PolyASM IR. C++ is a language a
//! frontend gains nothing by re-parsing: overload resolution, template
//! instantiation, implicit conversion sequences, record layout, name
//! mangling and constant folding are the language, and clang does all of
//! them by the time it writes LLVM bitcode. So each translation runs clang
//! over the unit and hands the bitcode to `polytime-frontend-llvm`, whose
//! Frontend impl lowers LLVM IR into PolyASM IR: a unit read here and the
//! bitcode clang writes from the same unit answer one program, record for
//! record and directive for directive, and the `--c-bitcode` setting keeps
//! that bitcode in a file the LLVM frontend reads on its own. The two
//! frontends differ in one
//! thing, which language clang is told to read the buffer as and which
//! standard, because the constructs C++ adds are LLVM functions and calls
//! once clang has written them. A `.poly` container is PolyASM IR already,
//! and is read as the program it spells.
//!
//! As a target it carries PolyASM IR on into C code. The `--c-target`
//! setting turns it on: the target direction writes every record as one C
//! function over the one machine state every record reads and writes, and the
//! answer carries the code as the container's C section beside its PolyASM
//! IR. The form the code takes is the backend's, and the machine a runtime
//! composes this frontend with is the target itself.
//!
//! Clang stops at a unit it reads as ill-formed, the LLVM frontend stops at
//! bitcode it holds no PolyASM spelling for, and the target direction stops
//! at a row it holds no C spelling for; each stop ends the translation with
//! the message its owner wrote. Errors are `wasm_direct_core`'s, every tuning
//! choice is a field of the frontend, and everything said goes through
//! `::wasm_direct_core::tracing`.

#![expect(
    internal_features,
    reason = "`rustc_attrs` gives the declarative macros of this crate the \
              mixed-site hygiene that keeps the names of their items at the \
              call site"
)]
#![feature(decl_macro)]
#![feature(macro_attr)]
#![feature(rustc_attrs)]
#![no_std]

extern crate alloc;
extern crate std;

mod consts;
mod frontend;
mod options;
mod target;

pub use self::frontend::{CFrontend, CxxFrontend};
