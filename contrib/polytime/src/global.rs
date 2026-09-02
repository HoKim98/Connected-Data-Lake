//! The statics this crate owns, of which there are none.
//!
//! [`crate::Runtime`] holds its four boundaries by value and hands each one
//! on by generic parameter, so a combination is reached through the value the
//! caller built and never through ambient state. That is what lets two
//! combinations run in one process without either seeing the other, and a
//! `static` here would take that back: process-wide state is shared by every
//! caller, so one measurement would be able to change what another one
//! measured.
//!
//! The module stands although it is empty because the workspace convention
//! places every `static` in exactly one file per crate. A static that appears
//! in this crate later appears here, so a reader looking for one never has to
//! establish that the file was simply never written.
