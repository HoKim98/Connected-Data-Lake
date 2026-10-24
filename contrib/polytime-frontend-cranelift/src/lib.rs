//! Cranelift frontend: `source -> PolyASM IR -> target`, under one Frontend
//! impl.
//!
//! A frontend governs everything from source to target: source → PolyASM IR
//! → target. As a source, it reads its own language into PolyASM IR: here
//! Cranelift IR → PolyASM IR. As a target, it carries PolyASM IR all the way
//! to the target, in the form the Backend defines, for the Machine: here
//! PolyASM IR → Cranelift → target. Cranelift lives inside this crate's
//! Frontend impl alone.
//!
//! [`CraneliftFrontend`] is the one item this crate exposes, the struct that
//! implements [`::polytime_core::frontend::Frontend`]. Every setting is a
//! field of that struct, built through its `clap` derive or through
//! [`Default`], and the compiler builds it through [`From`] over the ISA it
//! compiles with. The runtime, the runners and the compiler reach this crate
//! through that struct, its trait and `polytime::Runtime` alone.
//!
//! As a source it reads Cranelift IR in two spellings. The Rust compiler's
//! Cranelift lane hands every function of a codegen unit to this frontend as
//! Cranelift IR, through Cranelift's own module trait under the `hosted`
//! feature: each body compiles to Pulley bytes, the bytes are reframed into
//! PolyASM rows, and each crate's rows become one relocatable `POBJ` object.
//! At final publication the compiler translates the run of those objects
//! through the Frontend impl inside its own process, and the link answers one
//! `.poly` image. Under the `polysrc` feature it also reads the textual source
//! language: one unit becomes records and statements, raised into Cranelift
//! IR through `cranelift-frontend`'s SSA construction, so a guest local is a
//! `Variable` rather than a frame cell, and handed to Cranelift's own mid-end,
//! whose alias analysis, value numbering and loop-invariant motion decide
//! what survives. What survived becomes PolyASM instruction records, and the
//! records become the container a `.poly` file is. A `.poly` container is
//! taken as the PolyASM IR it already is.
//!
//! As a target it carries PolyASM IR all the way to the target's machine
//! code, under the `polysrc` feature. The `--cranelift-target` setting names
//! the target: [`target`] lowers every record into one Cranelift function,
//! compiles each one on every thread the host offers, and Cranelift's own
//! module and object writer answer one object, which the container carries
//! as one target section beside its PolyASM IR. A Pulley target, `pulley32`
//! or `pulley64`, carries every record through Cranelift's Pulley ISA into
//! Pulley bytecode instead, which the container carries as its one Pulley
//! section. The ahead-of-time, just-in-time or Pulley form that code takes is
//! the backend's, and the machine a runtime composes this frontend with is
//! the target itself.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`,
//! and the interchange link states its stops as the messages the compiler
//! reports. Every tuning choice is a field of [`CraneliftFrontend`], with zero
//! literals standing in for one.

#![cfg_attr(
    feature = "polysrc",
    expect(
        internal_features,
        reason = "`rustc_attrs` gives the declarative macros of this crate \
                  the mixed-site hygiene that keeps the names of their items \
                  at the call site"
    )
)]
#![cfg_attr(feature = "polysrc", feature(decl_macro))]
#![cfg_attr(feature = "polysrc", feature(rustc_attrs))]
#![feature(const_trait_impl)]
#![feature(macro_attr)]
#![no_std]

extern crate alloc;
extern crate std;

mod consts;
mod global;
mod interchange;

#[cfg(feature = "polysrc")]
mod build;
#[cfg(feature = "polysrc")]
mod lower;
#[cfg(feature = "polysrc")]
mod options;
#[cfg(feature = "polysrc")]
mod source;
#[cfg(feature = "polysrc")]
mod target;
#[cfg(feature = "polysrc")]
mod translate;

#[cfg(all(feature = "polysrc", not(feature = "hosted")))]
use ::alloc::format;
#[cfg(feature = "polysrc")]
use ::alloc::{string::String, vec::Vec};
use ::polyasm_format::syscall::PointerWidth;
use ::polytime_core::{
    Result,
    frontend::Frontend,
    ir::{Image, LinkedBytes},
};

#[cfg(feature = "polysrc")]
use self::options::CraneliftFrontendOptions;
use crate::consts::LANGUAGE;

/// The Cranelift implementation of the source-to-target boundary.
///
/// Its source is Cranelift IR. A run of `POBJ` objects written back to back,
/// the local crate's first and every dependency's after it, is exactly what
/// the compiler holds when it publishes an executable or a `cdylib`, and the
/// link merges them into one PolyASM program. A textual source unit, under
/// the `polysrc` feature, is raised through Cranelift into one.
///
/// Under the `hosted` feature it is also the Cranelift module the compiler
/// defines one codegen unit into: its `cranelift_module::Module`
/// implementation lowers every function and data object, its [`Extend`]
/// implementation merges the codegen units of one crate, and its [`TryFrom`]
/// implementation answers the records the crate's object carries. A compile
/// starts from the ISA through [`From`].
///
/// Every other field is a setting, read through the `clap` derive (each with
/// a long flag, an environment variable and a default) or through
/// [`Default`].
#[cfg_attr(not(feature = "hosted"), derive(Clone, Debug))]
#[cfg_attr(
    all(feature = "polysrc", not(feature = "hosted")),
    derive(::clap::Args)
)]
pub struct CraneliftFrontend {
    /// How a textual source unit is raised through Cranelift into PolyASM
    /// IR.
    #[cfg(feature = "polysrc")]
    #[cfg_attr(not(feature = "hosted"), command(flatten))]
    options: CraneliftFrontendOptions,

    /// The target PolyASM IR is carried to, as Cranelift names an ISA or a
    /// triple; absent, the frontend answers PolyASM IR alone.
    #[cfg(feature = "polysrc")]
    #[cfg_attr(
        not(feature = "hosted"),
        arg(
            id = "cranelift-target",
            long = "cranelift-target",
            env = "POLYTIME_CRANELIFT_TARGET"
        )
    )]
    pub target: Option<String>,

    /// The Cranelift optimization level target code is compiled at.
    #[cfg(feature = "polysrc")]
    #[cfg_attr(
        not(feature = "hosted"),
        arg(
            id = "cranelift-target-opt-level",
            long = "cranelift-target-opt-level",
            env = "POLYTIME_CRANELIFT_TARGET_OPT_LEVEL",
            default_value = crate::consts::target::OPT_LEVEL
        )
    )]
    pub target_opt_level: String,

    /// The ISA flags target code is compiled with, each `name=value`.
    #[cfg(feature = "polysrc")]
    #[cfg_attr(
        not(feature = "hosted"),
        arg(
            id = "cranelift-target-flags",
            long = "cranelift-target-flags",
            env = "POLYTIME_CRANELIFT_TARGET_FLAGS",
            value_delimiter = ',',
            default_values = crate::consts::target::ISA_FLAGS
        )
    )]
    pub target_flags: Vec<String>,

    /// The extent the heap boundary records are placed against when the
    /// linked image is read back, and `None` where the loader states it.
    #[cfg_attr(all(feature = "polysrc", not(feature = "hosted")), arg(skip))]
    pub heap_end: Option<u64>,
    /// Whether the link publishes a library of callable roots whose program
    /// entry is optional, as a `cdylib` does, in place of a program entered
    /// at the compiler-selected entry symbol.
    #[cfg_attr(all(feature = "polysrc", not(feature = "hosted")), arg(skip))]
    pub library: bool,
    /// The pointer width the objects were compiled at.
    #[cfg_attr(
        all(feature = "polysrc", not(feature = "hosted")),
        arg(skip = crate::consts::interchange::WIDTH)
    )]
    pub width: PointerWidth,
    /// The ISA every function of a codegen unit compiles through.
    #[cfg(feature = "hosted")]
    isa: ::alloc::sync::Arc<dyn ::cranelift_codegen_rustc::isa::TargetIsa>,
    /// The namespace a codegen unit's anonymous declarations are named in.
    #[cfg(feature = "hosted")]
    pub namespace: ::alloc::string::String,
    /// The symbols the compiler instantiated for one item.
    #[cfg(feature = "hosted")]
    pub compiler_functions:
        ::alloc::collections::BTreeSet<::alloc::string::String>,
    /// What each function was in the source, by symbol.
    #[cfg(feature = "hosted")]
    pub callable_kinds: ::alloc::collections::BTreeMap<
        ::alloc::string::String,
        ::polyasm::object::CallableKind,
    >,
    /// The host-call symbols, which a call reaches through the host-call
    /// relocation.
    #[cfg(feature = "hosted")]
    pub host_functions: ::alloc::collections::BTreeSet<::alloc::string::String>,
    /// What the codegen unit lowered, and the crate image every unit merged
    /// into.
    #[cfg(feature = "hosted")]
    lowered: interchange::module::Lowered,
}

impl Frontend for CraneliftFrontend {
    /// The linked container, read as a program.
    ///
    /// The type is `polytime-core`'s, the one every frontend ending in a
    /// container answers, so one reading of the container format serves them
    /// all.
    type Output = Image;

    /// Names the language this frontend accepts.
    #[inline]
    fn language(&self) -> Option<&str> {
        Some(LANGUAGE)
    }

    /// Translates one source unit into the program its `.poly` container
    /// spells.
    ///
    /// A run of `POBJ` objects is linked, a `.poly` container is taken as it
    /// stands, and any other source is a textual unit, raised through
    /// Cranelift under the `polysrc` feature. Where a target is named, the
    /// PolyASM IR is carried on through Cranelift into that target's code.
    /// The container is read back through `polytime-core`'s one reading of
    /// the format.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the source fails to parse, an object is malformed,
    /// the link stops, or the container fails to read back.
    #[::wasm_direct_core::tracing::instrument(
        name = "cranelift_translate",
        level = Level::INFO,
        skip(self, source),
        err(Display),
    )]
    fn translate(&self, source: &[u8]) -> Result<Self::Output> {
        let (bytes, heap_end) = if source.starts_with(&::polyasm::object::MAGIC)
        {
            (self.linked(source)?, self.heap_end)
        } else if source.starts_with(&::polyasm_format::POLY_MAGIC) {
            (source.to_vec(), self.heap_end.or(Self::contained(source)?))
        } else {
            cfg_select! {
                feature = "polysrc" => self.raised(source)?,
                _ => {
                    ::wasm_direct_core::error::bail!(
                        InvalidData,
                        "the source opens with zero `POBJ` objects, and the \
                         textual source stands under the `polysrc` feature"
                    )
                }
            }
        };
        #[cfg(feature = "polysrc")]
        let bytes = match &self.target {
            Some(target) => self.targeted(bytes, target)?,
            None => bytes,
        };
        Image::try_linked(LinkedBytes { bytes, heap_end })
    }
}

impl CraneliftFrontend {
    /// Answers the heap boundary a `.poly` source is linked against: the
    /// stack base of the pointer width the container is spelled at.
    fn contained(source: &[u8]) -> Result<Option<u64>> {
        let container =
            match ::polytime_core::portable::container::decode(source) {
                Err(error) => {
                    ::wasm_direct_core::error::bail!(
                        InvalidData,
                        "the source holds no container: {error}"
                    )
                }
                Ok(container) => container,
            };
        match ::polytime_core::portable::link::pointer_width(
            &container.sections,
        ) {
            Err(error) => {
                ::wasm_direct_core::error::bail!(
                    InvalidData,
                    "the source names no pointer width: {error}"
                )
            }
            Ok(width) => Ok(::polytime_core::geometry::stack_base_for(width)),
        }
    }
}
