//! The trait interfaces every other polytime crate meets through.
//!
//! Four boundaries live here, one per arrow of
//! `.poly -> Frontend -> Plugins -> Backend -> Machine -> emit`. A
//! [`frontend::Frontend`] turns source into PolyASM IR, a [`plugin::Plugin`]
//! verifies that IR and may rewrite it, a [`backend::Backend`] turns it into
//! ahead-of-time, just-in-time or interpreted execution, and a
//! [`machine::Machine`] turns it into machine-dependent IR and emits. The
//! first three never name one another, so a lowering cannot reach into a
//! plugin and a plugin cannot reach into a code generator; a plugin may not
//! name [`machine::Machine`] at all, and meets the target through
//! [`capability::Capabilities`] alone.
//!
//! The plugin boundary is two traits rather than one, because verifying and
//! rewriting are different jobs. [`plugin::Guard`] is the read half and names
//! no IR; `plugin::Plugin<Ir>: Guard` adds the rewrite. Every
//! [`backend::Backend`] method takes a `Guard`, since no backend rewrites
//! anything, and only the code that assembles plugins ever names the IR type.
//!
//! Two of those boundaries have a second name beside them.
//! [`environment::Environment`] is the half of [`machine::Machine`] that is a
//! running guest's state rather than instruction writing, and it exists so
//! that a backend which interprets can say in its signature that it emits
//! nothing. [`placement::Placement`] is which machine one record runs on,
//! because one image is meant to reach every device that is present and the
//! unit of that choice is a body rather than a program.
//!
//! Every boundary is answered by a no-op implementation here as well as by a
//! real one elsewhere, so a runtime that has not turned something on names
//! the no-op rather than asking with a `cfg` whether it exists. Where that
//! implementation carries no state it is the unit type itself, because `()`
//! already means "nothing", and inventing a `Noop*` name beside it would be a
//! second spelling for the same thing.
//!
//! Every boundary also carries `&mut T` and `Box<T>` implementations, which
//! are what keep `dyn` a means of storage rather than one of passing: a
//! collection of unlike stages is held as trait objects, and each one is
//! still handed on by generic parameter and monomorphised.
//!
//! One concrete type lives here beside the traits. [`ir::Image`] is a
//! finished `.poly` container read as the [`::polyasm_format::ir::Program`]
//! it spells, and it is shared because every frontend that ends with a
//! container needs exactly it -- a copy per frontend would be a second
//! reading of the container format.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`,
//! and anything said is said through `tracing` behind the `tracing` and
//! `tracing-debug` features. Nothing here prints.

#![no_std]

extern crate alloc;

pub mod consts;
mod global;

pub mod backend;
pub mod capability;
pub mod environment;
pub mod frontend;
pub mod ir;
pub mod machine;
pub mod placement;
pub mod plugin;

pub use ::wasm_direct_core::result::Result;
