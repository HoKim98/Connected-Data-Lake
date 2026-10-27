#![feature(const_default)]
#![feature(const_trait_impl)]
#![feature(derive_const)]
#![feature(gca_const_items)]
#![feature(gca_min_const_items)]
#![feature(type_alias_impl_trait)]

//! Shared CXL ePipe provider owned by the demo runner package.

pub mod consts;
#[cfg(feature = "epipe-provider")]
pub mod edma_mmap;
#[cfg(feature = "epipe-provider")]
pub mod epipe_cxl;
pub mod rejection;
