//! The polylogy topology graph: machines, NUMA nodes and memory tiers, the
//! PCI tree with its ACS state, IOMMU groups, modules, class devices,
//! network interfaces, InfiniBand ports, switches, VMs, Kubernetes clusters
//! with their nodes and devices, routers and internet regions, merged from
//! fragments by discovered identity, with the placement model polylogy
//! leases accelerators by.
//!
//! Every edge carries a [`Line`]: solid where a physical link is observed,
//! dotted elsewhere. Every vertex carries a [`Realm`]: owned where polylogy
//! controls or observes it directly, foreign elsewhere. [`View::path`]
//! answers the way between two vertices hop by hop with its line, and
//! [`Graph::render`] draws the graph with dotted edges and dotted outlines.
//!
//! The crate holds the model alone and calls no host operation; the probe
//! fills it, the control plane acts on it, and a host build answers
//! placement for the offload runtime from the same source.
//!
//! It is also the placement crate of polytime: [`placement`] holds every
//! policy that implements `polytime_core::placement::Placement`, so a runtime
//! that decides which machine a record runs on composes one of them.
#![cfg_attr(feature = "works", feature(type_alias_impl_trait))]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod class;
mod consts;
pub mod edge;
pub mod graph;
pub mod id;
pub mod lease;
pub mod model;
pub mod path;
pub mod placement;
pub mod plan;
pub mod render;
pub mod request;
pub mod vertex;
#[cfg(feature = "works")]
mod works;

pub use self::{
    class::{AcceleratorClass, ExternalLock, LockProtocol, ModuleSpec},
    edge::{Edge, EdgeBody, EdgeKind, Line},
    graph::{DomainNode, Graph, Summary, View},
    lease::{
        Availability, Cards, Demand, Form, Holder, KubeRef, Lease, LeaseMode,
        LeasedDevice, PlacedDevice, Placement, PreviousBinding, VmHandle,
        Window,
    },
    model::{
        Calibration, Candidate, Hop, KRange, Link, Offload, OffloadEstimate,
        PathClass, Ring, Route, Workload, k_range, link_gbps,
        offload_efficiency, place, rank, ring,
    },
    path::{Path, PathHop},
    plan::{
        Alternative, Assignment, Cost, Costs, Group, Objective, PathKind, Plan,
        PlanDemand, Row, Shape, Table, TableCosts, Task, Tier, Transfer,
    },
    render::Format,
    vertex::{
        Body, Cluster, Internet, Kind, KubeDevice, NodeAddress, Origin, Realm,
        Router, Vertex, quantity_count,
    },
};
