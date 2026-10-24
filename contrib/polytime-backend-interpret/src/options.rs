//! Every choice this backend lets a caller make.
//!
//! What a pass does to a body is
//! [`::polytime_backend_jit::analysis::ShapeOptions`]' to decide and is
//! flattened into [`crate::InterpretBackend`] rather than restated, so two
//! backends in one binary name the same flag for the same decision. What is
//! left is this backend's alone, and every choice is a field of
//! [`crate::InterpretBackend`]. This module holds the policy a prepared
//! program keeps from those fields.
//!
//! Every ceiling stays outside them. How many steps a run takes and how deep a
//! call goes are checks, so they belong to a
//! [`::polytime_core::plugin::Plugin`], which a measurement leaves unassembled;
//! a backend that carried one would carry a check into every run.

use ::polytime_backend_jit::analysis::ShapeOptions;

/// The policy one interpreted run is asked for, kept from the fields of
/// [`crate::InterpretBackend`] when a program is prepared.
#[derive(Clone, Debug)]
pub(crate) struct InterpretOptions {
    /// What the passes are asked to decide before anything is stepped.
    pub(crate) shape: ShapeOptions,

    /// How many registers one host call is handed.
    pub(crate) host_arguments: u32,
}
