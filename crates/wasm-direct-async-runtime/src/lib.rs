#![allow(internal_features, reason = "We use atomic_internals")]
#![feature(allocator_api)]
#![feature(atomic_internals)]
#![feature(box_as_ptr)]
#![feature(const_cmp)]
#![feature(const_convert)]
#![feature(const_default)]
#![feature(const_ops)]
#![feature(const_trait_impl)]
#![feature(downcast_unchecked)]
#![feature(generic_atomic)]
#![feature(ptr_as_ref_unchecked)]
#![feature(thread_id_value)]
#![feature(thread_spawn_hook)]
#![feature(unsafe_cell_access)]
#![feature(vec_into_raw_parts)]

#[cfg(not(target_pointer_width = "64"))]
compile_error!("Only 64-bit processors are supported for now");

pub mod affinity;
pub mod boxed;
pub mod buf;
pub mod chunk;
#[cfg(feature = "dma")]
pub mod dma;
pub mod fd;
pub mod fs;
pub mod future;
pub mod mmap;
#[cfg(feature = "dma")]
pub mod net;
pub mod ops;
pub mod pipe;
mod primitive;
pub mod seed;
pub mod signal;
