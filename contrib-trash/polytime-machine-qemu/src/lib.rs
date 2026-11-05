//! QEMU machine: is the target `qemu`, under the Machine impl of
//! [`QemuMachine`] and the Environment impl of [`Launched`].
//!
//! Execution of compiled artifacts in QEMU or a native host process.
//!
//! Emission stays with the machine that owns the instruction set. This crate
//! owns the process boundary: Linux user emulation, complete system boot,
//! deadlines, captured output and child cleanup. Emitters, plugins and guards
//! stay with the crates that own them. [`Launched`] is that boundary under
//! `polytime_core::environment::Environment`: entering the executable runs it
//! once and its exit code lands in register zero. [`QemuMachine`] holds it
//! beside the machine that writes the executable and is one
//! `polytime_core::machine::Machine`: the inner machine writes, the engine
//! runs, and `polytime_core::machine::Composition` delegates each half to its
//! owner.
//!
//! The Linux launcher uses `core`, `alloc` and `wasm-direct-core` alone, so a
//! guest runs without the `std` feature. Other hosts construct commands and
//! hand them to their own process transport.

#![no_std]

extern crate alloc;

mod command;
mod engine;
mod environment;
mod machine;
mod options;
mod sys;
mod system;
mod user;

use ::wasm_direct_core::result::Result;

pub use self::command::{Command, Output, Status};
pub use self::engine::{Engine, Qemu, Transport};
pub use self::environment::{Launched, Launching};
pub use self::machine::QemuMachine;
pub use self::options::{Architecture, Limits};
pub use self::system::{Acceleration, Boot, System};
pub use self::user::User;
