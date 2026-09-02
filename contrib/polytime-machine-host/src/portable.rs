//! What a running guest reaches, on the machine that runs it.
//!
//! `DESIGN.md` settles the direction as `trait Machine<P>: Environment`, so the
//! half of a machine that is a running guest's state (the memory it addresses
//! and the host operations it reaches) belongs to the machine and not to a
//! crate above it. These two modules came from `polytime-portable` and
//! `polytime` when both left the workspace, and this is the seat they
//! are given.
//!
//! The linker and the instruction decoder did **not** come here. They are
//! `polytime-core`'s, because every stage that reads a `.poly` needs them and
//! only a machine needs these.

pub mod hostcall;
pub mod memory;
pub mod stepped;

pub use self::{
    hostcall::{call_host, supports_host},
    stepped::Stepped,
};
