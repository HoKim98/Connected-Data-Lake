//! The C and C++ frontends for PolyASM.
//!
//! # What a frontend is here
//!
//! `source -> IR -> target`, and the arrow in the middle is
//! [`::polyasm_format::ir::Program`]. This crate reads C or C++ and builds
//! [`CIr`], which implements that trait; it emits zero bytes, allocates zero
//! target registers and knows zero machines. What it owns is the part of the
//! problem that is a frontend's: mapping a C object onto PolyASM's register
//! set and frame, and mapping a C operator onto PolyASM's instruction
//! vocabulary.
//!
//! # Why clang parses and this crate lowers
//!
//! C++ is a language a frontend gains nothing by re-parsing. Overload
//! resolution, template instantiation, implicit conversion sequences, record
//! layout, name mangling and constant folding are the language, and clang does
//! all of them by the time it answers an AST. So [`clang`] reads that AST
//! through the index API (opened at run time from [`Options::libclang`], with
//! zero link-time ties), and [`lower`] turns it into [`CIr`]. Everything
//! between the two reads clang's own answers: a type's width is
//! `clang_Type_getSizeOf`, a field's offset is `clang_Cursor_getOffsetOfField`,
//! and `sizeof` is `clang_Cursor_Evaluate`.
//!
//! # The two frontends
//!
//! [`CFrontend`] and [`CxxFrontend`] differ in one thing: which language clang
//! is told to read the buffer as, and which standard. They share every other
//! line, because C is the subset of C++ this lowering handles and the
//! constructs C++ adds (namespaces, overloads, references, non-virtual member
//! functions, templates) reduce to constructs C has once clang
//! resolves them.
//!
//! # Where a translation ends
//!
//! A frontend lowers exactly the constructs PolyASM spells. A construct
//! outside that set ends the translation at the site that wrote it, with its
//! line: a virtual call, an exception, an aggregate passed or returned by
//! value, a bit-field, a `long double`, a vector type, and an indirect call.

#![feature(macro_attr)]
#![no_std]

extern crate alloc;
extern crate std;

mod consts;

pub mod clang;
pub mod frontend;
pub mod global;
pub mod ir;
pub mod layout;
pub mod lower;
pub mod options;
pub mod shape;

pub use ::polyasm_format::ir::{Program, Record, Site as ProgramSite};
pub use ::polyasm_format::operands::OpCode;
pub use ::wasm_direct_core::result::Result;

pub use self::{
    consts::{LANGUAGE_C, LANGUAGE_CXX},
    frontend::{CFrontend, CxxFrontend, Frontend, Language},
    ir::{Body, CIr, Site},
    options::Options,
    shape::Shape,
};
