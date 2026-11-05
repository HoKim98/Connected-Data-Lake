#![feature(rustc_private)]
#![allow(internal_features)]

extern crate rustc_abi;
extern crate rustc_ast;
extern crate rustc_attr_ir;
extern crate rustc_attr_parsing;
extern crate rustc_codegen_ssa;
extern crate rustc_codegen_llvm;
extern crate rustc_data_structures;
extern crate rustc_driver;
extern crate rustc_errors;
extern crate rustc_hir;
extern crate rustc_index;
extern crate rustc_interface;
extern crate rustc_middle;
extern crate rustc_metadata;
extern crate rustc_mir_dataflow;
extern crate rustc_mir_transform;
extern crate rustc_session;
extern crate rustc_span;
extern crate rustc_structures;
extern crate rustc_target;
extern crate rustc_trait_selection;

pub mod clif;
pub mod abi;
pub mod backend;
pub mod analysis;
pub mod checks;
pub mod codegen;
pub mod context;
pub mod driver;
pub mod image;
pub mod llvm;
pub mod ssa;
pub mod gist;
pub mod markers;
pub mod mir;
pub mod mono;
pub mod intrinsics;
pub mod providers;
pub mod target;
pub mod session;
pub mod sym;
pub mod sysroot;

pub mod prelude {
    pub use crate::context::TyCtxtExt;
    pub use crate::session::SessionExt;
}
