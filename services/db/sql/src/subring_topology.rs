use alloc::{format, string::String, vec::Vec};
use std::io;

use polylogy_graph::{
    edge::EdgeBody,
    graph::{Graph, View},
    vertex::{Body, MemoryTier, Vertex},
};
use serde::Serialize;

use crate::transport::RdmaConfiguration;

fn fault(message: impl core::fmt::Display) -> io::Error {
    io::Error::other(format!("{message}"))
}

/// Captures the local PCI, NUMA and memory graph through Polylogy's host
/// operations.
pub fn observe() -> io::Result<Graph> {
    use wasm_direct_core::{
        RuntimeBuilder, default::TryDefault, edma::EDMAKind,
    };
    let mut builder = RuntimeBuilder::try_default().map_err(fault)?;
    builder.edma.edma_kind = EDMAKind::Blocking;
    let runtime = builder.build_local().map_err(fault)?;
    let observation =
        runtime.block_on(polylogy_probe::observe()).map_err(fault)?;
    let mut graph = polylogy_probe::fragment::build(&observation);
    graph.normalize();
    Ok(graph)
}

#[derive(Serialize)]
pub struct ArenaPlacement {
    pub arena: usize,
    pub node: u32,
    pub distance: Option<u32>,
    pub tiers: Vec<MemoryTier>,
}

#[derive(Serialize)]
pub struct Placement {
    pub device: String,
    pub port: u8,
    pub pci: String,
    pub node: u32,
    pub arenas: Vec<ArenaPlacement>,
}

/// Orders explicitly placed arenas using the observed endpoint's PCI NUMA
/// affinity.
pub fn place(
    graph: &Graph,
    configurations: &[RdmaConfiguration<'_>],
    nodes: &[u16],
) -> io::Result<Vec<Placement>> {
    if nodes.is_empty() {
        return Err(fault(
            "Topology placement requires explicit arena NUMA nodes",
        ));
    }
    let view = View::new(graph);
    let mut placements = Vec::with_capacity(configurations.len());
    for configuration in configurations {
        let ports = graph.vertices.iter().filter(|vertex| matches!(&vertex.body,
            Body::IbPort(port) if port.device == configuration.device && port.port == u32::from(configuration.port)))
            .collect::<Vec<_>>();
        if ports.len() != 1 {
            return Err(fault(
                "Topology placement requires one observed RDMA port identity",
            ));
        }
        let pci = view
            .incoming(&ports[0].id)
            .filter(|edge| matches!(edge.body, EdgeBody::Exposes))
            .filter_map(|edge| view.vertex(&edge.from))
            .find(|vertex| vertex.pci().is_some())
            .ok_or_else(|| {
                fault("RDMA topology requires its exposing PCI function")
            })?;
        let (node, arenas) = pci_arenas(&view, pci, nodes)?;
        placements.push(Placement {
            device: configuration.device.into(),
            port: configuration.port,
            pci: pci.pci().expect("selected PCI function").bdf.clone(),
            node,
            arenas,
        });
    }
    Ok(placements)
}

fn pci_arenas(
    view: &View<'_>,
    pci: &Vertex,
    nodes: &[u16],
) -> io::Result<(u32, Vec<ArenaPlacement>)> {
    let machine = view
        .machine_of(&pci.id)
        .ok_or_else(|| fault("PCI placement requires its machine"))?;
    let local = view
        .numa_of(&pci.id)
        .ok_or_else(|| fault("PCI placement requires its NUMA affinity"))?;
    let Body::Numa(source) = &local.body else {
        return Err(fault("PCI affinity requires a NUMA vertex"));
    };
    let mut arenas = Vec::with_capacity(nodes.len());
    for (arena, &node) in nodes.iter().enumerate() {
        let target = view.children(&machine.id).iter().filter_map(|id| view.vertex(id))
            .find(|vertex| matches!(&vertex.body, Body::Numa(numa) if numa.node == u32::from(node) && numa.memory_bytes > 0))
            .ok_or_else(|| fault("Arena placement requires an observed memory-bearing NUMA node"))?;
        let distance = view.outgoing(&local.id).find_map(|edge| {
            if edge.to == target.id
                && let EdgeBody::NumaDistance { distance } = edge.body
            {
                return Some(distance);
            }
            None
        });
        let tiers = view
            .children(&target.id)
            .iter()
            .filter_map(|id| view.vertex(id))
            .filter_map(|vertex| {
                if let Body::Memory(memory) = &vertex.body {
                    Some(memory.tier)
                } else {
                    None
                }
            })
            .collect();
        arenas.push(ArenaPlacement {
            arena,
            node: u32::from(node),
            distance,
            tiers,
        });
    }
    arenas.sort_by_key(|arena| {
        (
            u8::from(arena.node != source.node),
            arena.distance.unwrap_or(u32::MAX),
            arena.arena,
        )
    });
    Ok((source.node, arenas))
}

pub(crate) fn place_pci(
    graph: &Graph,
    bdf: &str,
    nodes: &[u16],
) -> io::Result<(u32, Vec<ArenaPlacement>)> {
    let view = View::new(graph);
    let matches = view.select(bdf);
    if matches.len() != 1 {
        return Err(fault(
            "Storage placement requires one observed PCI function",
        ));
    }
    pci_arenas(&view, matches[0], nodes)
}
