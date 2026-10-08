//! The Kubernetes API of polylogy.
//!
//! A guest library that serves the Kubernetes REST surface from a
//! file-backed store and runs the control plane over it, with zero hardware
//! access: the polylogy node agent acts on what the store says through
//! polylogy-control.
//!
//! - [`registry`]: every served kind (GVK, plural, scope, short names,
//!   subresources, strategic merge keys), from the built-in table and from the
//!   CustomResourceDefinitions in the store.
//! - [`discovery`], [`openapi`], [`table`]: `/api`, `/apis` (per version and
//!   aggregated), OpenAPI v2 and v3, and server-side Table printing.
//! - [`store`]: `<state>/kube/{snapshot.json,journal.jsonl}` under `flock`; the
//!   journal sequence is the resource version.
//! - [`api`]: get, list, watch, create, update, patch (merge, JSON, strategic,
//!   apply), delete with finalizers, grace periods and propagation, the status,
//!   scale, binding, eviction, finalize and log subresources; failures answer
//!   `metav1.Status`.
//! - [`control`]: namespace termination, owner-reference garbage collection,
//!   node lifecycle, the `apps/v1` and `batch/v1` controllers, the volume
//!   binder with the local provisioner, and the scheduler with the elastic
//!   accelerator grant through `polylogy-graph` and the DeviceLease allocator.
//! - [`serve`]: the wasm-direct-http glue; the `works` feature adds the
//!   `#[offload]` route and the control-plane works.
#![cfg_attr(feature = "works", feature(type_alias_impl_trait))]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod api;
pub mod clock;
mod consts;
pub mod control;
pub mod defaults;
pub mod discovery;
pub mod io;
pub mod json;
pub mod openapi;
pub mod patch;
pub mod proto;
pub mod quantity;
pub mod registry;
pub mod select;
pub mod serve;
pub mod settings;
pub mod status;
pub mod store;
pub mod table;
pub mod watch;
#[cfg(feature = "works")]
mod works;

pub use self::{
    api::{Reply, Request, handle, owns},
    serve::serve,
    settings::Settings,
};
