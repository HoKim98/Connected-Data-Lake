//! The console of Connected Data Lake on wasm-direct-core.
#![no_std]

extern crate alloc;

// 교시: "다시 처음부터 만들어라"
pub mod arch;
pub mod assets;
pub mod command_state;
pub mod config;
pub mod controller;
pub mod controller_info;
pub mod disk;
pub mod document;
pub mod mount;
pub mod mount_state;
pub mod platform;
pub mod provider;
pub mod sample;
pub mod snapshot_ref;
pub mod storage;
pub mod tenant;
pub mod traffic;
pub mod user;
