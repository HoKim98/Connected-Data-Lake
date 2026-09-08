//! PolyASM kernels and fragment programs for native and browser `wgpu` engines.
//!
//! The default build only emits WGSL and needs `core` and `alloc`.
//! `engine` adds the user's wgpu device integration; the host keeps ownership
//! of submission, buffers and surfaces. Every instruction is lowered by its
//! own typed, inline emitter method. Shader-specific operations absent from
//! PolyASM are refused rather than inferred from ordinary memory operations.

#![feature(const_trait_impl)]
#![no_std]

extern crate alloc;
#[cfg(any(feature = "engine", feature = "std"))]
extern crate std;

mod arch;
pub mod artifact;
#[cfg(feature = "engine")]
pub mod engine;

pub use self::artifact::{
    Compute, ComputeShader, ExecutionStatus, Fragment, FragmentColor,
    FragmentShader, Invocation, LinearMemory, Register, RegisterFile,
    RgbaReturn, Selected,
};
pub type NativeEmitter = self::arch::wgsl::ShaderEmitter;
pub type NativeMachine = self::arch::wgsl::ShaderMachine;
pub use ::polytime_core::Result;
