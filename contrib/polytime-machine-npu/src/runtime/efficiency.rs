//! The offload efficiency of one leased card for one call, scored on the
//! polylogy graph a plan read.
//!
//! [`OffloadRoute::over`] takes a view of the namespace (a deployment's
//! graph and calibration) and any device vertex: the host vertex beside the
//! NUMA node of the calling thread and the route between them.
//! [`OffloadRoute::open`] reads the namespace of this node's configuration
//! with this runtime's classes once. Each call scores
//! `E = host / (device + transfer + launch)` through
//! `polylogy_graph::offload_efficiency`: the transfer term moves the call's
//! bytes over the route at the rate its links offer, capped by what the
//! route's calibration class measured, and [`OffloadRoute::observe`] folds
//! every timed transfer into that class.

use std::io;

use polylogy::Namespace;
use polylogy_graph::{Calibration, Graph, View, offload_efficiency};
pub use polylogy_graph::{Offload, OffloadEstimate};

use super::{backend, claim::polylogy};

/// The route from the host to one leased card and what it measured.
pub struct OffloadRoute {
    graph: Graph,
    device: String,
    host: String,
    host_numa: Option<u32>,
    /// `host_<turn class>`: the calibration class of the route.
    class: String,
    calibration: Calibration,
}

/// The NUMA node of the CPU the calling thread runs on.
fn current_numa() -> Option<u32> {
    let (mut cpu, mut node) = (0_u32, 0_u32);
    let answered = unsafe {
        libc::syscall(
            libc::SYS_getcpu,
            &mut cpu,
            &mut node,
            core::ptr::null_mut::<u8>(),
        )
    };
    (answered == 0).then_some(node)
}

impl OffloadRoute {
    /// The route to the card at graph vertex `device` over a view of the
    /// namespace and its calibration.
    pub fn over(
        graph: Graph,
        calibration: Calibration,
        device: &str,
    ) -> io::Result<Self> {
        let host_numa = current_numa();
        let view = View::new(&graph);
        let host = view.host_vertex(device, host_numa).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("polylogy graph: host vertex of {device}"),
            )
        })?;
        let route = view.route(host, device, false).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("polylogy graph: route {host} -> {device}"),
            )
        })?;
        let (host, class) = (host.to_owned(), format!("host_{}", route.class));
        drop(view);
        Ok(Self {
            graph,
            device: device.to_owned(),
            host,
            host_numa,
            class,
            calibration,
        })
    }

    /// The route to the card at graph vertex `device` over the namespace of
    /// this node's configuration.
    pub fn open(device: &str) -> io::Result<Self> {
        let classes = backend::classes();
        let (graph, calibration) = polylogy(move |_| async move {
            let namespace = Namespace::with_classes(&classes).await?;
            let calibration = namespace.node().calibration().await?;
            Ok((namespace.graph().clone(), calibration))
        })?;
        Self::over(graph, calibration, device)
    }

    /// The host vertex, the card vertex and the calibration class.
    pub fn describe(&self) -> String {
        format!("{} -> {} ({})", self.host, self.device, self.class)
    }

    /// One timed transfer of `bytes` over the route.
    pub fn observe(&mut self, bytes: u64, seconds: f64) {
        if bytes > 0 {
            self.calibration.observe(&self.class, bytes, seconds, None);
        }
    }

    /// The efficiency of one call.
    pub fn estimate(&self, offload: &Offload) -> Option<OffloadEstimate> {
        offload_efficiency(
            &View::new(&self.graph),
            &self.calibration,
            &self.device,
            self.host_numa,
            offload,
        )
    }
}
