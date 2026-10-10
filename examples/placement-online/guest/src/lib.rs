//! The bytes behind every placement of one join over changing relations.
//!
//! Each query of a stream first commits one delta and then reads the join.
//! [`scenario`] names the streams: how the minimum moves and how many rows
//! each delta rewrites. [`online`] replays every stream over the engine of
//! the placement-cost guest and answers, query by query, the bytes of the
//! delta, of the committed snapshot and of the joined rows: the prices a
//! placement weighs between answering at the data and refreshing a copy.
//! With `works`, [`work`] publishes the replay as `placement/online`.

#![cfg_attr(feature = "works", feature(type_alias_impl_trait))]
#![no_std]

extern crate alloc;

mod consts;
pub mod online;
pub mod scenario;
#[cfg(feature = "works")]
pub mod work;
