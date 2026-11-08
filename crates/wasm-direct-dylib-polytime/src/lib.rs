//! The PolyASM lane of wasm-direct, which polytime instantiates the way
//! Wasmtime instantiates a WebAssembly module.

#![no_std]

extern crate alloc;
extern crate std;

mod consts;
mod lane;

pub use self::lane::{
    PolytimeEngine, PolytimeEngineBuilder, PolytimeLane, PolytimeLaneBuilder,
    PolytimeMode, PolytimeModule, PolytimeTemplate, PolytimeWork, open_native,
};
