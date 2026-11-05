//! What a warm-up run hands a machine before its records are directed at it.
//!
//! A machine that compiles a record whole from the shapes its calls take (a
//! tensor engine lowering device stages) reads more than the program: the
//! argument words a record is entered with and the guest bytes they address
//! decide what it lowers. A warm-up steps the program first. Every stepped
//! instance reports to the observer an [`ObserverFactory`] makes for its
//! image, and every entry into a record the placement leaves to a machine
//! reaches that machine as one [`Warmed`] through
//! [`crate::machine::Machine::warmed`].

use ::alloc::boxed::Box;

use crate::{ir::Image, observe::Observer};

/// Makes the observer one stepped instance of an image reports to.
pub type ObserverFactory =
    Box<dyn Fn(&Image) -> Box<dyn Observer + Send> + Send + Sync>;

/// One entry into a record during a warm-up, as the machine the record is
/// placed on reads it.
///
/// The program travels with the entry, so a machine implementing
/// [`crate::machine::Machine`] for every program answers the call with the
/// program it names.
#[derive(Copy, Clone, Debug)]
pub struct Warmed<'a, P: ?Sized> {
    /// The program the record belongs to.
    pub program: &'a P,
    /// The record entered.
    pub record: u32,
    /// The integer argument registers as the record is entered.
    pub registers: &'a [u64],
    /// The guest stack pointer the record is entered with.
    pub stack: u64,
    /// The guest linear memory as the record is entered.
    pub linear: &'a [u8],
}
