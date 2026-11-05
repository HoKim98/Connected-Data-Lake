//! The trait interfaces every other polytime crate meets through.
//!
//! Four boundaries live here, one per arrow of
//! `.poly -> Frontend -> Plugins -> Backend -> Machine -> emit`. A
//! [`frontend::Frontend`] turns source into PolyASM IR, a [`plugin::Plugin`]
//! checks that IR and rewrites it where it chooses to, a
//! [`backend::Backend`] turns it into ahead-of-time, just-in-time or
//! interpreted execution, and a [`machine::Machine`] turns it into
//! machine-dependent IR and emits. The first three name one another nowhere,
//! so a lowering stays outside every plugin and a plugin stays outside every
//! code generator; a plugin names [`machine::Machine`] nowhere at all, and
//! meets the target through [`capability::Capabilities`] alone.
//!
//! The plugin boundary is two traits rather than one, because checking and
//! rewriting are different jobs. [`plugin::Guard`] is the read half and names
//! no IR; `plugin::Plugin<Ir>: Guard` adds the rewrite. Every
//! [`backend::Backend`] method takes a `Guard`, since no backend rewrites
//! anything, and only the code that assembles plugins ever names the IR type.
//!
//! Two of those boundaries have a second name beside them.
//! [`environment::Environment`] is a running guest's state (its memory, its
//! registers, entering a body and reaching the host), and [`machine::Machine`]
//! is that trait plus emission, in that direction, so a backend which
//! interprets takes the supertrait and says in its signature that it emits
//! nothing. `capabilities` is declared on the supertrait alone and inherited,
//! because declaring it on both would leave every call site with two
//! candidates. [`placement::Placement`] is which machine one record runs on,
//! because one image is meant to reach every device that is present and the
//! unit of that choice is a body.
//!
//! Every boundary is answered by a no-op implementation here as well as by a
//! real one elsewhere, so a runtime that leaves something off names the
//! no-op, with no `cfg` asking whether it exists. Where that implementation
//! carries no state it is the unit type itself, because `()` means "nothing",
//! and inventing a `Noop*` name beside it would be a second spelling for the
//! same thing.
//!
//! Every concrete component lives in the crate of its kind and implements the
//! one trait that kind meets: a `polytime-frontend-*` crate implements
//! [`frontend::Frontend`], a `polytime-plugin-*` crate [`plugin::Plugin`], a
//! `polytime-backend-*` crate [`backend::Backend`], a `polytime-machine-*`
//! crate [`machine::Machine`], and `polylogy_graph::placement` holds every
//! [`placement::Placement`] policy. `polytime::Runtime` composes one of each.
//!
//! Every boundary also carries `&mut T` and `Box<T>` implementations, which
//! are what keep `dyn` a means of storage rather than one of passing: a
//! collection of unlike stages is held as trait objects, and each one is
//! still handed on by generic parameter and monomorphised.
//!
//! One concrete type lives here beside the traits. [`ir::Image`] is a finished
//! `.poly` container read as the [`::polyasm_format::ir::Program`] it spells,
//! and it is shared because every frontend that ends with a container needs
//! exactly it, a copy per frontend would be a second reading of the container
//! format.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`,
//! and anything said is said through `::wasm_direct_core::tracing`. Nothing
//! here prints.

#![feature(const_trait_impl)]
#![feature(decl_macro)]
#![feature(macro_attr)]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod backend;
pub mod capability;
pub mod consts;
pub mod elementary;
pub mod environment;
pub mod frontend;
pub mod geometry;
mod global;
pub mod ir;
pub mod machine;
pub mod observe;
pub mod operator;
pub mod packet;
pub mod placement;
pub mod plugin;
pub mod portable;
pub mod vector;
pub mod warm;

pub use ::wasm_direct_core::result::Result;
