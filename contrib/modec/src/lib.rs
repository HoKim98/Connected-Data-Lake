//! Channel requests and response records over the wasm-direct eDMA rings.
#![cfg_attr(feature = "works", feature(type_alias_impl_trait))]
#![cfg_attr(not(target_abi = "polyasm"), feature(core_intrinsics))]
#![no_std]

extern crate alloc;

pub mod activity;
pub mod archive;
pub mod attachment;
pub mod audio;
pub mod channel;
#[cfg(feature = "commands")]
pub mod commands;
pub mod config;
#[cfg(any(
    all(
        not(any(target_arch = "powerpc", target_arch = "powerpc64")),
        target_os = "linux"
    ),
    target_os = "macos"
))]
mod consts;
pub mod discord;
pub mod email;
pub mod files;
pub mod journal;
pub mod mail;
pub mod mms;
pub mod model;
pub mod modem;
mod network;
pub mod policy;
pub mod process;
pub mod registry;
pub mod request;
pub mod response;
pub mod router;
pub mod routing_update;
pub mod safe_tools;
pub mod schema;
pub mod service;
pub mod settings;
mod storage;
mod sync;
pub mod template;
#[cfg(feature = "works")]
mod works;

pub use self::{
    journal::Journal,
    request::{Outcome, Request},
};
