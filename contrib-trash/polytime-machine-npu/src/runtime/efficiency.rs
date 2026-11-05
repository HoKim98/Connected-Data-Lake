//! The route from the host to one leased card, read off the polylogy graph
//! of this node.
//!
//! [`open`] reads the namespace of this node's configuration with this
//! runtime's classes once and answers the placement crate's
//! [`OffloadRoute`] from the host vertex beside the NUMA node of the calling
//! thread to the card vertex. The route scores each call as
//! `E = host / (device + transfer + launch)` and folds every timed transfer
//! into its calibration class; `polylogy_graph::placement` owns that score.

use std::io;

use polylogy::Namespace;
use polylogy_graph::placement::OffloadRoute;

use super::{backend, claim::polylogy};

/// The NUMA node of the CPU the calling thread runs on.
fn current_numa() -> Option<u32> {
    let (mut cpu, mut node) = (0_u32, 0_u32);
    let answered = unsafe {
        polytime_core::linux_abi::syscall(
            polytime_core::linux_abi::SYS_getcpu,
            &mut cpu,
            &mut node,
            core::ptr::null_mut::<u8>(),
        )
    };
    (answered == 0).then_some(node)
}

/// The route to the card at graph vertex `device` over the namespace of
/// this node's configuration, from the host vertex beside the calling
/// thread's NUMA node.
pub(crate) fn open(device: &str) -> io::Result<OffloadRoute> {
    let classes = backend::classes();
    let (graph, calibration) = polylogy(move |_| async move {
        let namespace = Namespace::with_classes(&classes).await?;
        let calibration = namespace.node().calibration().await?;
        Ok((namespace.graph().clone(), calibration))
    })?;
    OffloadRoute::over(graph, calibration, device, current_numa())
        .map_err(|error| io::Error::other(error.to_string()))
}
