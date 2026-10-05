//! The offload efficiency of one leased card for one call, scored on the
//! polylogy graph of this machine.
//!
//! [`OffloadRoute::open`] reads the namespace of this machine once: its
//! graph, the card's vertex, the host vertex beside the NUMA node of the
//! calling thread, the route between them and the node's calibration. Each
//! call scores `E = host / (device + transfer + launch)` through
//! `polylogy_graph::offload_efficiency`: the transfer term moves the call's
//! bytes over the route at the rate its links offer, capped by what the
//! route's calibration class measured, and [`OffloadRoute::observe`] folds
//! every timed transfer into that class.

use std::io;

use polylogy::Namespace;
use polylogy_graph::{Calibration, Graph, View, offload_efficiency};
pub use polylogy_graph::{Offload, OffloadEstimate};

use super::claim::{polylogy, rngd_class};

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
    let answered = unsafe { libc::syscall(libc::SYS_getcpu, &mut cpu, &mut node, core::ptr::null_mut::<u8>()) };
    (answered == 0).then_some(node)
}

impl OffloadRoute {
    /// The route to the card at graph vertex `device`.
    pub fn open(device: &str) -> io::Result<Self> {
        let (graph, calibration) = polylogy(move |_| async move {
            let namespace = Namespace::local(&[rngd_class(None)]).await?;
            let calibration = namespace.node().calibration().await?;
            Ok((namespace.graph().clone(), calibration))
        })?;
        let host_numa = current_numa();
        let view = View::new(&graph);
        let host = view.host_vertex(device, host_numa).ok_or_else(||
            io::Error::new(io::ErrorKind::NotFound, format!("polylogy graph: host vertex of {device}")))?;
        let route = view.route(host, device, false).ok_or_else(||
            io::Error::new(io::ErrorKind::NotFound, format!("polylogy graph: route {host} -> {device}")))?;
        let (host, class) = (host.to_owned(), format!("host_{}", route.class));
        Ok(Self { graph, device: device.to_owned(), host, host_numa, class, calibration })
    }

    /// The host vertex, the card vertex and the calibration class.
    pub fn describe(&self) -> String {
        format!("{} -> {} ({})", self.host, self.device, self.class)
    }

    /// One timed transfer of `bytes` over the route.
    pub fn observe(&mut self, bytes: u64, seconds: f64) {
        if bytes > 0 { self.calibration.observe(&self.class, bytes, seconds, None); }
    }

    /// The efficiency of one call.
    pub fn estimate(&self, offload: &Offload) -> Option<OffloadEstimate> {
        offload_efficiency(&View::new(&self.graph), &self.calibration, &self.device, self.host_numa, offload)
    }
}
