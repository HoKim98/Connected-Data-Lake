//! Execution of compiled artifacts in QEMU or a native host process.
//!
//! Emission stays with the machine that owns the instruction set. This crate
//! owns the process boundary: Linux user emulation, complete system boot,
//! deadlines, captured output and child cleanup. It never substitutes for a
//! machine's emitter, a plugin, or a guard.
//!
//! The Linux launcher uses `core`, `alloc` and `wasm-direct-core` alone. No
//! `std` feature is needed to run a guest. Other hosts can construct commands
//! and hand them to their own process transport.

#![no_std]

extern crate alloc;

pub mod command;
pub mod engine;
pub mod options;
mod sys;
pub mod system;
pub mod user;

pub use ::wasm_direct_core::result::Result;

pub use self::{
    command::{Command, Output, Status},
    engine::{Engine, LinuxTransport, Qemu, Transport},
    options::{Architecture, Limits},
    system::{Acceleration, Boot, System},
    user::User,
};
