//! PolyASM rendering for an existing wgpu engine or a native/browser window.
//!
//! The application supplies a compiled [`FragmentShader`]. Enable `render` to
//! draw into an existing texture, or `window` to open a window or browser
//! canvas.

#![no_std]

pub use ::polytime::machine_shader::{
    ComputeShader, FragmentShader, Invocation,
};
#[cfg(feature = "render")]
pub use ::polyverse_render as render;
#[cfg(feature = "window")]
pub use ::polyverse_window as window;
