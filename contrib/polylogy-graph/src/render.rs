//! Renderings of a graph: Graphviz text, JSON and the domain tree.
//!
//! The Graphviz form draws an edge dotted where its line is dotted and a
//! vertex with a dotted outline where it sits outside polylogy's control or
//! where an edge names it and the graph holds it nowhere; the vertices of
//! one machine group into one box, dotted for a machine known only through
//! a cluster API.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec::Vec,
};

use serde::{Deserialize, Serialize};

use crate::{
    edge::{Edge, EdgeBody},
    graph::{Graph, View},
    lease::Availability,
    vertex::{Kind, Vertex},
};

/// A rendering of a graph.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// Graphviz `digraph` text.
    #[default]
    Dot,
    /// The graph as JSON.
    Json,
    /// The domain trees as indented text.
    Text,
}

impl Graph {
    /// The graph in one format.
    pub fn render(&self, format: Format) -> String {
        View::new(self).render(format)
    }
}

/// `text` inside Graphviz double quotes.
fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for char in text.chars() {
        match char {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            _ => out.push(char),
        }
    }
    out.push('"');
    out
}

const fn shape(kind: Kind) -> &'static str {
    match kind {
        Kind::Machine => "box3d",
        Kind::Numa | Kind::Memory => "folder",
        Kind::RootComplex => "house",
        Kind::PciPort => "invhouse",
        Kind::PciFunction | Kind::KubeDevice => "box",
        Kind::IommuGroup | Kind::Module | Kind::ClassDevice => "note",
        Kind::NetInterface | Kind::IbPort | Kind::SwitchPort => "cds",
        Kind::NetSwitch => "component",
        Kind::Vm => "box3d",
        Kind::Cluster => "tab",
        Kind::Router => "diamond",
        Kind::Internet => "ellipse",
    }
}

fn vertex_label(vertex: &Vertex) -> String {
    let state = match &vertex.availability {
        None => "",
        Some(Availability::Free) => "\nfree",
        Some(Availability::Held { .. }) => "\nheld",
        Some(Availability::Faulted { .. }) => "\nfaulted",
        Some(Availability::Degraded { .. }) => "\ndegraded",
    };
    format!("{}{state}", vertex.label())
}

fn edge_label(edge: &Edge) -> String {
    let kind = edge.body.kind().name();
    match &edge.body {
        EdgeBody::PciLink { link: Some(link) } => {
            format!("{kind} {}", link.text())
        }
        EdgeBody::NetLink {
            speed_mbps: Some(speed),
        } => format!("{kind} {speed} Mb/s"),
        EdgeBody::Learned { vlan: Some(vlan) } => format!("{kind} vlan {vlan}"),
        EdgeBody::Acs { direct } => {
            format!("{kind} {}", if *direct { "direct" } else { "redirect" })
        }
        EdgeBody::NumaDistance { distance } => format!("{kind} {distance}"),
        EdgeBody::Route { hop, rtt_us } => match rtt_us {
            Some(rtt) => format!("{kind} {hop} {rtt} us"),
            None => format!("{kind} {hop}"),
        },
        EdgeBody::Member { roles } if !roles.is_empty() => {
            format!("{kind} {}", roles.join(","))
        }
        _ => String::from(kind),
    }
}

impl View<'_> {
    /// The graph in one format.
    pub fn render(&self, format: Format) -> String {
        match format {
            Format::Dot => self.dot(),
            Format::Json => {
                ::serde_json::to_string(self.graph).unwrap_or_default()
            }
            Format::Text => {
                let mut text = String::new();
                for root in self.roots() {
                    if let Some(tree) = self.domain_tree(root) {
                        text.push_str(&tree.text());
                    }
                }
                text
            }
        }
    }

    fn dot(&self) -> String {
        let mut out = String::from(
            "digraph polylogy {\n  graph [rankdir=LR, compound=true, fontname=\"Helvetica\"];\n  node [fontname=\"Helvetica\", fontsize=10];\n  edge [fontname=\"Helvetica\", fontsize=8];\n",
        );
        let mut boxes: BTreeMap<&str, Vec<&Vertex>> = BTreeMap::new();
        let mut loose: Vec<&Vertex> = Vec::new();
        for vertex in &self.graph.vertices {
            match self.machine_of(&vertex.id) {
                Some(machine) => {
                    boxes.entry(&machine.id).or_default().push(vertex)
                }
                None => loose.push(vertex),
            }
        }
        let node = |out: &mut String, indent: &str, vertex: &Vertex| {
            let style = if vertex.realm.is_owned() {
                "solid"
            } else {
                "dotted"
            };
            out.push_str(&format!(
                "{indent}{} [label={}, shape={}, style={style}];\n",
                quoted(&vertex.id),
                quoted(&vertex_label(vertex)),
                shape(vertex.kind()),
            ));
        };
        for (index, (machine, members)) in boxes.iter().enumerate() {
            let owned = self
                .vertex(machine)
                .is_none_or(|machine| machine.realm.is_owned());
            let label =
                self.vertex(machine).map(Vertex::label).unwrap_or_default();
            out.push_str(&format!(
                "  subgraph cluster_{index} {{\n    label={};\n    style={};\n",
                quoted(&label),
                if owned { "solid" } else { "dotted" },
            ));
            for vertex in members {
                node(&mut out, "    ", vertex);
            }
            out.push_str("  }\n");
        }
        for vertex in loose {
            node(&mut out, "  ", vertex);
        }
        let unknown: BTreeSet<&str> = self
            .graph
            .edges
            .iter()
            .flat_map(|edge| [edge.from.as_str(), edge.to.as_str()])
            .filter(|end| self.vertex(end).is_none())
            .collect();
        for end in unknown {
            out.push_str(&format!(
                "  {} [style=dotted];
",
                quoted(end)
            ));
        }
        for edge in &self.graph.edges {
            let direction = if edge.body.kind().symmetric() {
                ", dir=none"
            } else {
                ""
            };
            out.push_str(&format!(
                "  {} -> {} [label={}, style={}{direction}];\n",
                quoted(&edge.from),
                quoted(&edge.to),
                quoted(&edge_label(edge)),
                edge.line.style(),
            ));
        }
        out.push_str("}\n");
        out
    }
}
