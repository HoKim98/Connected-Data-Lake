//! Edges: the relations between observed objects, each drawn solid where a
//! physical link is observed and dotted elsewhere.

use alloc::{string::String, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::vertex::LinkState;

/// How firmly a relation stands: `Solid` where a physical link is observed
/// (a PCIe link from sysfs, an LLDP cable, a switch forwarding entry on an
/// edge port whose table holds that single station, a passthrough the host
/// set up, containment inside one machine), `Dotted` for every segment
/// polylogy infers or hears about through an API (a forwarding entry on an
/// uplink or a shared port included). A source that leaves the line unset
/// draws it dotted.
#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Line {
    Solid,
    #[default]
    Dotted,
}

impl Line {
    #[inline]
    pub const fn is_solid(self) -> bool {
        matches!(self, Self::Solid)
    }

    /// The firmer of two observations of one relation.
    #[inline]
    pub const fn firmer(self, other: Self) -> Self {
        if self.is_solid() || other.is_solid() {
            Self::Solid
        } else {
            Self::Dotted
        }
    }

    /// The Graphviz `style` the line draws with.
    #[inline]
    pub const fn style(self) -> &'static str {
        match self {
            Self::Solid => "solid",
            Self::Dotted => "dotted",
        }
    }
}

/// One directed relation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub line: Line,
    #[serde(flatten)]
    pub body: EdgeBody,
}

impl Edge {
    /// One relation drawn with the line its kind carries when a probe
    /// observes it ([`EdgeBody::observed_line`]).
    #[inline]
    pub fn new(from: String, to: String, body: EdgeBody) -> Self {
        let line = body.observed_line();
        Self {
            from,
            to,
            line,
            body,
        }
    }

    /// One relation with an explicit line.
    #[inline]
    pub const fn with_line(
        from: String,
        to: String,
        line: Line,
        body: EdgeBody,
    ) -> Self {
        Self {
            from,
            to,
            line,
            body,
        }
    }

    /// The same relation drawn dotted.
    #[inline]
    #[must_use]
    pub const fn dotted(mut self) -> Self {
        self.line = Line::Dotted;
        self
    }

    /// The same relation drawn solid.
    #[inline]
    #[must_use]
    pub const fn solid(mut self) -> Self {
        self.line = Line::Solid;
        self
    }

    /// The identity an edge merges by: both ends and the kind.
    #[inline]
    pub fn key(&self) -> (&str, &str, EdgeKind) {
        (&self.from, &self.to, self.body.kind())
    }
}

/// The kind of an edge, its data left aside.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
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
    Member,
    Route,
    Endpoint,
}

impl EdgeKind {
    /// The name the JSON form carries.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Contains => "contains",
            Self::PciLink => "pci_link",
            Self::Acs => "acs",
            Self::Affinity => "affinity",
            Self::NumaDistance => "numa_distance",
            Self::Fabric => "fabric",
            Self::Exposes => "exposes",
            Self::Lower => "lower",
            Self::NetLink => "net_link",
            Self::Learned => "learned",
            Self::Passthrough => "passthrough",
            Self::Holds => "holds",
            Self::Member => "member",
            Self::Route => "route",
            Self::Endpoint => "endpoint",
        }
    }

    /// Whether the relation carries traffic, which lets a network path cross
    /// it.
    #[inline]
    pub const fn carries(self) -> bool {
        matches!(
            self,
            Self::Contains
                | Self::PciLink
                | Self::Fabric
                | Self::Exposes
                | Self::Lower
                | Self::NetLink
                | Self::Learned
                | Self::Passthrough
                | Self::Member
                | Self::Route
                | Self::Endpoint
        )
    }

    /// Whether the relation reads the same both ways (a cable, a hop).
    #[inline]
    pub const fn symmetric(self) -> bool {
        matches!(
            self,
            Self::NetLink
                | Self::Route
                | Self::Fabric
                | Self::NumaDistance
                | Self::Acs
        )
    }
}

/// The data of an edge, tagged by its kind.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EdgeBody {
    /// `from` encloses `to`: machine → NUMA node → memory tier / root
    /// complex, root complex → root port, switch upstream port → its
    /// downstream ports, IOMMU group → member, switch → switch port, a
    /// Kubernetes node → the devices it advertises.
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
    /// A Kubernetes cluster → one of its nodes, as its API reports it.
    Member {
        /// Node roles from the `node-role.kubernetes.io/<role>` labels.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        roles: Vec<String>,
    },
    /// One L3 hop: `to` answered at hop `hop` past `from` (a machine, a
    /// router or an internet region), `rtt_us` after the probe left.
    Route {
        #[serde(default)]
        hop: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rtt_us: Option<u64>,
    },
    /// A Kubernetes cluster → the vertex answering its API server address
    /// (a node of the cluster, a router, or an internet region).
    Endpoint {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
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
            Self::Member { .. } => EdgeKind::Member,
            Self::Route { .. } => EdgeKind::Route,
            Self::Endpoint { .. } => EdgeKind::Endpoint,
        }
    }

    /// The line a probe draws the relation with when it observes it: solid
    /// for what sysfs, LLDP, a forwarding table or the host's own setup
    /// shows, dotted for what an API reports or a trace infers. The SNMP
    /// join draws a forwarding entry on an uplink or a shared port dotted
    /// through [`Edge::with_line`].
    #[inline]
    pub const fn observed_line(&self) -> Line {
        match self {
            Self::Member { .. }
            | Self::Route { .. }
            | Self::Endpoint { .. } => Line::Dotted,
            _ => Line::Solid,
        }
    }
}
