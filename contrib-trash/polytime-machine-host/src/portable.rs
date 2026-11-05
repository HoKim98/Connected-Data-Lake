//! What a running guest reaches, on the machine that runs it.
//!
//! `DESIGN.md` settles the direction as `trait Machine<P>: Environment`, so the
//! half of a machine that is a running guest's state (the memory it addresses
//! and the host operations it reaches) belongs to the machine, below every
//! crate above it. These two modules are that half, seated here.
//!
//! The linker and the instruction decoder live in `polytime-core`, because
//! every stage that reads a `.poly` needs them and only a machine needs these.

pub(crate) mod hostcall;
pub mod memory;
pub mod stepped;

pub(crate) use self::hostcall::{call_host, supports_host};
pub use self::stepped::{
    Linear, Stepped, SteppedMachine, Window, Windowing, guest_pages, window,
};
