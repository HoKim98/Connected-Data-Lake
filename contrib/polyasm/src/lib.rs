//! The properties a guest asks of its bodies, the `Always` traits that state
//! them, and the markers that ask the compiler for them.
//!
//! PolyASM is the CISC form of WebAssembly. Each property names attributes a
//! Plugin establishes of a record from its PolyASM IR alone, so a property
//! holds alike on every machine. A guest hands a function item, a closure or an
//! expression to a marker; the PolyASM compiler derives `Always` or `NotAlways`
//! from the body and stops the build at a marker whose body departs from its
//! property. A marker adds zero instructions to the body, and [`property`]
//! holds the runtime heterogeneous offload hints.

#![cfg_attr(target_abi = "polyasm", feature(lang_items))]
#![expect(internal_features, reason = "the compiler finds the markers")]
#![feature(auto_traits)]
#![feature(const_destruct)]
#![feature(const_trait_impl)]
#![feature(fn_traits)]
#![feature(rustc_attrs)]
#![feature(tuple_trait)]
#![feature(unboxed_closures)]
#![no_std]

#[cfg(target_abi = "polyasm")]
mod assert;
pub mod property;

use ::core::marker::Destruct;

use ::polytime_core::ir::Attributes;

/// One property of a body, named by the attributes a Plugin establishes of
/// each record the body lowers to.
pub trait Property {
    /// The attributes of this property.
    const ATTRIBUTES: Attributes;
}

macro_rules! properties {
    ($($(#[$meta:meta])* $name:ident => $attributes:ident,)+) => {$(
        $(#[$meta])*
        pub struct $name;

        impl Property for $name {
            const ATTRIBUTES: Attributes = Attributes::$attributes;
        }
    )+};
}

properties! {
    /// Every access of the body stays inside linear memory.
    BoundedMemory => BOUNDED_MEMORY,
    /// Every run of the body stays inside a cost.
    BoundedCost => BOUNDED_COST,
    /// Every run of the body ends within a count of steps.
    BoundedSteps => BOUNDED_STEPS,
    /// Every loop of the body carries a bound.
    BoundedLoops => BOUNDED_LOOPS,
}

cfg_select! {
    target_abi = "polyasm" => {
        /// A body that holds `P` on every path, which the PolyASM compiler
        /// derives for each function item and closure from the body.
        ///
        /// # Safety
        ///
        /// An implementor holds `P` on every path of its body.
        #[lang = "polyasm_always"]
        pub unsafe auto trait Always<P: Property> {}
    }
    _ => {
        /// A body that holds `P` on every path, which its implementor states;
        /// the PolyASM compiler alone derives it from a body.
        ///
        /// # Safety
        ///
        /// An implementor holds `P` on every path of its body.
        pub unsafe auto trait Always<P: Property> {}
    }
}

/// A body that breaks `P` at a concrete operation, which the PolyASM compiler
/// states for each function item and closure where it finds one.
///
/// # Safety
///
/// An implementor breaks `P` on a path of its body.
#[cfg_attr(target_abi = "polyasm", lang = "polyasm_compiler_counterexample")]
pub unsafe auto trait NotAlways<P: Property> {}

/// Asks the compiler for `Always<P>` of the function item or closure it takes.
#[rustc_diagnostic_item = "polyasm_require_always"]
pub const fn require_always<P: Property, F: Always<P> + [const] Destruct>(
    _function: F,
) {
}

/// Asks the compiler for `NotAlways<P>` of the function item or closure it
/// takes.
#[rustc_diagnostic_item = "polyasm_require_not_always"]
pub const fn require_not_always<P, F>(_function: F)
where
    P: Property,
    F: NotAlways<P> + [const] Destruct,
{
}

/// Asks the compiler for `P` of the steps of `value`, and answers `value`.
#[rustc_diagnostic_item = "polyasm_require_statement"]
pub const fn require_statement<P: Property, T>(value: T) -> T {
    value
}
