//! An X11 client for wasm-direct guests (polyasm32 and every target that
//! `wasm-direct-core` builds for).
//!
//! The guest reaches the X server through the wasm-direct socket host calls
//! (`connect_unix`, `connect_tcp`, `send`, `recv`) and hands in the display
//! name and the Xauthority path from its own input (`-display` / `-xauth` style
//! values). Local display names use `/tmp/.X11-unix/XN`.
//! An `ssh -Y` login gives the shell `DISPLAY=localhost:1N.0`, which sshd
//! serves on TCP 127.0.0.1:(6000+1N) and forwards to the user's PC; the
//! launcher writes that name into the guest's input, so one
//! `wasm-direct run` draws straight onto that screen.
//!
//! - [`Display::discover`]: the display name, its socket path or TCP address
//!   and the MIT-MAGIC-COOKIE-1 from the Xauthority file.
//! - [`Session::open`]: connection setup and one window ([`WindowSpec`]).
//! - [`Session::present_indexed`] / [`Session::present_rgba`]: frames.
//! - [`Session::step`]: one sync round trip and the [`Event`]s it brought.
//! - [`Session::close`]: closes the socket; the server then frees the window.
//! - [`keysym`]: X11 keysym constants.
//!
//! Frames travel as changed rows (PutImage) into a pixmap of the frame
//! size, and RENDER scales that pixmap onto the window with the nearest
//! filter. Other servers receive CPU-scaled stripes straight into the
//! window. Every [`Session::step`] sends one GetInputFocus request and
//! reads up to the reply of the one before it, which paces frames to the
//! link.
//!
//! Every fallible call answers [`wasm_direct_core::result::Result`], and
//! every failure is a [`wasm_direct_core::error::Error`] whose words go to
//! the log of `wasm-direct-core`.

#![no_std]

mod consts;

// Connection
pub mod clipboard;
pub mod desktop;
pub mod display;
pub mod drag;
pub mod wire;

// Window
pub mod input;
pub mod keysym;
pub mod observe;
pub mod session;
pub mod tray;

// Re-exports
pub use self::{
    display::{Display, DisplayName, read_all},
    session::{Event, Session, Stats, WindowSpec},
};
