//! Shared records and eDMA operations of the host controller and gateway guest.
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod auth;
pub mod config;
mod consts;
pub mod control;
pub mod io;
pub mod identity;
pub mod model;
// 교시: "지금은 OpenID Connect (혹은 Keycloak) 만을 구현한다."
#[cfg(feature = "oidc")]
pub mod oidc;
pub mod storage;

pub use config::Config;
pub use model::{Document, Resource, ResourceKind, User};

pub mod desktop;
pub mod filesystem;

pub mod telemetry;
