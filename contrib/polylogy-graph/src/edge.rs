//! Edges: the relations between observed objects.

use alloc::string::String;

use serde::{Deserialize, Serialize};

use crate::vertex::LinkState;

/// One directed relation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    #[serde(flatten)]
    pub body: EdgeBody,
}

impl Edge {
    #[inline]
    pub fn new(from: String, to: String, body: EdgeBody) -> Self {
        Self { from, to, body }
    }

    /// The identity an edge merges by: both ends and the kind.
    #[inline]
    pub fn key(&self) -> (&str, &str, EdgeKind) {
        (&self.from, &self.to, self.body.kind())
    }
}

/// The kind of an edge, without its data.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Contains,
    PciLink,
    Acs,
    Affinity,
    NumaDistance,
    Fabric,
    Exposes,
    Lower,
    NetLink,
    Learned,
    Passthrough,
    Holds,
}

/// The data of an edge, tagged by its kind.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EdgeBody {
    /// `from` encloses `to`: machine → NUMA node → memory tier / root
    /// complex, root complex → root port, switch upstream port → its
    /// downstream ports, IOMMU group → member, switch → switch port.
    Contains,
    /// A PCIe link from the port above to the device below.
    PciLink {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        link: Option<LinkState>,
    },
    /// Peer traffic between two sibling downstream ports of one switch:
    /// `direct` when ACS lets it turn inside the switch.
    Acs { direct: bool },
    /// `from` sits local to the NUMA node `to`.
    Affinity,
    /// The SLIT distance from one NUMA node to another.
    NumaDistance { distance: u32 },
    /// A fabric between a root complex and its node, or between nodes.
    Fabric {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gbps: Option<f64>,
    },
    /// A function exposes a class device, a network interface or an IB port.
    Exposes,
    /// An upper network device stacks on a lower one (bond → member,
    /// VLAN → parent, IPoIB → IB port).
    Lower,
    /// A cable seen by LLDP between an interface and a switch port, or
    /// between two switch ports.
    NetLink {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        speed_mbps: Option<u64>,
    },
    /// A switch port's forwarding table holds the MAC of `to`.
    Learned {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vlan: Option<u32>,
    },
    /// A host function passed through into a VM.
    Passthrough {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guest_bdf: Option<String>,
    },
    /// `from` (a module, a VM, a lease) holds `to`.
    Holds {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        how: Option<String>,
    },
}

impl EdgeBody {
    #[inline]
    pub const fn kind(&self) -> EdgeKind {
        match self {
            Self::Contains => EdgeKind::Contains,
            Self::PciLink { .. } => EdgeKind::PciLink,
            Self::Acs { .. } => EdgeKind::Acs,
            Self::Affinity => EdgeKind::Affinity,
            Self::NumaDistance { .. } => EdgeKind::NumaDistance,
            Self::Fabric { .. } => EdgeKind::Fabric,
            Self::Exposes => EdgeKind::Exposes,
            Self::Lower => EdgeKind::Lower,
            Self::NetLink { .. } => EdgeKind::NetLink,
            Self::Learned { .. } => EdgeKind::Learned,
            Self::Passthrough { .. } => EdgeKind::Passthrough,
            Self::Holds { .. } => EdgeKind::Holds,
        }
    }
}
