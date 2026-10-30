//! Deterministic replica placement shared by the KV and relay guests.
#![no_std]

// 교시: "host 는 절대로 사용할 수 없고, 1:1:1 관계만 허용한다고 했을텐데?"
#[cfg(not(target_abi = "polyasm"))]
compile_error!("wasm-direct-shard requires the PolyASM guest target");

extern crate alloc;
#[cfg(feature = "clap")]
extern crate std;

pub mod consts;

#[cfg(feature = "service")]
mod discovery;
#[cfg(feature = "service")]
mod dns;
#[cfg(feature = "routing")]
mod routing;
#[cfg(feature = "client")]
mod service;

#[cfg(feature = "routing")]
pub use self::routing::{Member, Membership, MembershipError, NodeId};

#[cfg(feature = "service")]
pub use self::discovery::{Discovery, local_member};
#[cfg(feature = "client")]
pub use self::service::{Client, Config};
#[cfg(feature = "client")]
pub use wasm_direct_raft::{Application, Operation, Request};
