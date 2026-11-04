//! Owned Raft membership, log and transport messages for PolyASM guests.
#![no_std]

// 교시: "host 는 절대로 사용할 수 없고, 1:1:1 관계만 허용한다고 했을텐데?"
#[cfg(not(target_abi = "polyasm"))]
compile_error!("wasm-direct-raft requires the PolyASM guest target");

extern crate alloc;
#[cfg(feature = "clap")]
extern crate std;

pub mod consts;

pub type Index = u64;
pub type NodeId = u64;
pub type Term = u64;

#[cfg(feature = "serde")]
mod bytes;

#[cfg(feature = "service")]
mod engine;
#[cfg(feature = "consensus")]
mod journal;
#[cfg(feature = "consensus")]
mod membership;
#[cfg(feature = "consensus")]
mod message;
#[cfg(feature = "service")]
mod owner;
#[cfg(feature = "client")]
mod service;
#[cfg(feature = "service")]
mod storage;
#[cfg(feature = "service")]
mod transport;

#[cfg(feature = "consensus")]
pub use self::{
    journal::{AppendError, Entry, Journal, Position},
    membership::{Configuration, MembershipError},
    message::{Envelope, HardState, Message},
};

#[cfg(feature = "client")]
pub use self::service::{Application, Client, Config, Operation, Request};
#[cfg(feature = "service")]
pub use self::service::{Departure, Service};
#[cfg(feature = "placement")]
pub use self::service::{Partition, Placement, Replica};
