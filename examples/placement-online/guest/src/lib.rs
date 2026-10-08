//! The online placement of one join over changing relations: each query runs
//! next to its data or at a replica, and the policy decides query by query
//! from the bytes earlier queries moved.
//!
//! [`scenario`] names the query streams: how the predicate moves and how many
//! rows each committed delta rewrites; it builds on every lane, PolyASM
//! included. With `std`, [`online`] serves the relations over loopback TCP
//! through the placement-cost service and replays every stream under the
//! fixed placements (pull, offload, sync) and the two horizons of
//! `polylogy_graph::placement::Rent` (myopic, credit), composed as the
//! placement of a `polytime::Runtime`. With `works`, the work this guest
//! publishes reads its settings from standard input.

#![cfg_attr(feature = "works", feature(type_alias_impl_trait))]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod consts;
#[cfg(feature = "std")]
pub mod online;
pub mod scenario;
#[cfg(feature = "works")]
pub mod work;
