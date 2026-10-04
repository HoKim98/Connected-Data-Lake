//! The graph, its merge by id and alias, and the domain tree view.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};

use serde::{Deserialize, Serialize};

use crate::{
    class::AcceleratorClass,
    edge::{Edge, EdgeBody, EdgeKind},
    vertex::{Body, Kind, PortRole, Vertex},
};

/// Vertices and edges, as one fragment or as the merged whole.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Graph {
    #[serde(default)]
    pub vertices: Vec<Vertex>,
    #[serde(default)]
    pub edges: Vec<Edge>,
}

/// Vertex and edge counts per kind.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    pub vertices: usize,
    pub edges: usize,
    pub vertex_kinds: BTreeMap<String, usize>,
    pub edge_kinds: BTreeMap<String, usize>,
}

fn kind_name<T: Serialize>(kind: &T) -> String {
    match ::serde_json::to_value(kind) {
        Ok(::serde_json::Value::String(name)) => name,
        _ => String::new(),
    }
}

impl Graph {
    /// Adds or replaces one vertex by id.
    pub fn upsert(&mut self, vertex: Vertex) {
        match self.vertices.iter_mut().find(|known| known.id == vertex.id) {
            Some(known) => absorb(known, vertex),
            None => self.vertices.push(vertex),
        }
    }

    /// Adds one edge once per (from, to, kind); a later one replaces the data.
    pub fn connect(&mut self, edge: Edge) {
        match self.edges.iter_mut().find(|known| known.key() == edge.key()) {
            Some(known) => *known = edge,
            None => self.edges.push(edge),
        }
    }

    /// Joins another fragment into this one.
    ///
    /// A vertex joins the known vertex of the same id, or else a vertex of
    /// the same kind this graph held before the call and that carries one of
    /// its aliases; its body replaces the known body (the later observation
    /// wins), the aliases unite and an absent availability keeps the known
    /// one. Two vertices of one fragment stay apart whatever aliases they
    /// carry in common (a bond and its members carry one MAC). Edges follow
    /// the joined ids and merge by (from, to, kind).
    pub fn merge(&mut self, other: Self) {
        let mut by_id: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_alias: BTreeMap<(Kind, String), usize> = BTreeMap::new();
        for (index, vertex) in self.vertices.iter().enumerate() {
            by_id.insert(vertex.id.clone(), index);
            for alias in &vertex.aliases {
                by_alias.insert((vertex.kind(), alias.clone()), index);
            }
        }

        let mut renamed: BTreeMap<String, String> = BTreeMap::new();
        for mut vertex in other.vertices {
            let kind = vertex.kind();
            let known = by_id.get(&vertex.id).copied().or_else(|| {
                vertex.aliases.iter().find_map(|alias| {
                    by_alias.get(&(kind, alias.clone())).copied()
                })
            });
            match known {
                Some(index) if self.vertices[index].kind() == kind => {
                    let target = &mut self.vertices[index];
                    if target.id != vertex.id {
                        renamed.insert(vertex.id.clone(), target.id.clone());
                        let id = core::mem::take(&mut vertex.id);
                        vertex.aliases.push(id);
                    }
                    absorb(target, vertex);
                }
                _ => {
                    by_id.insert(vertex.id.clone(), self.vertices.len());
                    self.vertices.push(vertex);
                }
            }
        }

        let mut by_key: BTreeMap<(String, String, EdgeKind), usize> = self
            .edges
            .iter()
            .enumerate()
            .map(|(index, edge)| {
                ((edge.from.clone(), edge.to.clone(), edge.body.kind()), index)
            })
            .collect();
        for mut edge in other.edges {
            if let Some(id) = renamed.get(&edge.from) {
                edge.from.clone_from(id);
            }
            if let Some(id) = renamed.get(&edge.to) {
                edge.to.clone_from(id);
            }
            let key = (edge.from.clone(), edge.to.clone(), edge.body.kind());
            match by_key.get(&key) {
                Some(&index) => self.edges[index] = edge,
                None => {
                    by_key.insert(key, self.edges.len());
                    self.edges.push(edge);
                }
            }
        }
    }

    /// Joins guest graphs to the host VMs that run them: a machine whose
    /// `product_uuid` equals a VM's uuid sits inside that VM.
    pub fn join_vms(&mut self) {
        let mut joins = Vec::new();
        for vm in &self.vertices {
            let Body::Vm(body) = &vm.body else { continue };
            for machine in &self.vertices {
                if let Body::Machine(guest) = &machine.body
                    && guest.product_uuid.as_deref().is_some_and(|uuid| {
                        uuid.eq_ignore_ascii_case(&body.uuid)
                    })
                {
                    joins.push((vm.id.clone(), machine.id.clone()));
                }
            }
        }
        for (vm, machine) in joins {
            self.connect(Edge::new(vm, machine, EdgeBody::Contains));
        }
    }

    /// Adds the ACS edges between sibling downstream ports of each switch.
    pub fn derive_acs(&mut self, translated: bool) {
        let ports: BTreeMap<&str, &Vertex> = self
            .vertices
            .iter()
            .filter(|vertex| {
                matches!(&vertex.body, Body::PciPort(port)
                    if port.role == PortRole::SwitchDownstream)
            })
            .map(|vertex| (vertex.id.as_str(), vertex))
            .collect();
        let mut siblings: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for edge in &self.edges {
            if edge.body.kind() == EdgeKind::Contains
                && ports.contains_key(edge.to.as_str())
            {
                siblings.entry(&edge.from).or_default().push(&edge.to);
            }
        }
        let mut derived = Vec::new();
        for downstream in siblings.values() {
            for from in downstream {
                for to in downstream {
                    if from == to {
                        continue;
                    }
                    let direct = !redirects(ports[from], translated);
                    derived.push(Edge::new(
                        String::from(*from),
                        String::from(*to),
                        EdgeBody::Acs { direct },
                    ));
                }
            }
        }
        for edge in derived {
            self.connect(edge);
        }
    }

    /// Sorts vertices by id and edges by (from, to, kind), so two builds of
    /// one observation print the same JSON.
    pub fn normalize(&mut self) {
        for vertex in &mut self.vertices {
            vertex.aliases.sort();
            vertex.aliases.dedup();
        }
        self.vertices.sort_by(|a, b| a.id.cmp(&b.id));
        self.edges.sort_by(|a, b| a.key().cmp(&b.key()));
    }

    /// Vertex and edge counts per kind.
    pub fn summary(&self) -> Summary {
        let mut summary = Summary {
            vertices: self.vertices.len(),
            edges: self.edges.len(),
            ..Summary::default()
        };
        for vertex in &self.vertices {
            *summary.vertex_kinds.entry(kind_name(&vertex.kind())).or_default() +=
                1;
        }
        for edge in &self.edges {
            *summary.edge_kinds.entry(kind_name(&edge.body.kind())).or_default() +=
                1;
        }
        summary
    }

    /// Sets `accelerator` on every function a class matches.
    pub fn classify(&mut self, classes: &[AcceleratorClass]) {
        for vertex in &mut self.vertices {
            if let Body::PciFunction(function) = &mut vertex.body
                && let Some(class) =
                    classes.iter().find(|class| class.matches(&function.pci))
            {
                function.accelerator = Some(class.name.clone());
            }
        }
    }
}

/// Folds a later observation of one vertex into the known one.
fn absorb(known: &mut Vertex, later: Vertex) {
    let Vertex {
        id: _,
        aliases,
        availability,
        body,
    } = later;
    for alias in aliases {
        if alias != known.id && !known.aliases.contains(&alias) {
            known.aliases.push(alias);
        }
    }
    if availability.is_some() {
        known.availability = availability;
    }
    known.body = body;
}

/// Whether a downstream port sends peer requests up to the root complex.
pub(crate) fn redirects(port: &Vertex, translated: bool) -> bool {
    match &port.body {
        Body::PciPort(port) => port.acs.as_ref().is_some_and(|acs| {
            acs.control.request_redirect
                && !(translated && acs.control.direct_translated)
        }),
        _ => false,
    }
}

/// How strongly a parent kind claims a child in the domain tree; the
/// nearest enclosure wins when a child has several.
const fn parent_rank(kind: Kind) -> Option<u8> {
    match kind {
        Kind::PciPort | Kind::PciFunction => Some(0),
        Kind::RootComplex => Some(1),
        Kind::Numa => Some(2),
        Kind::NetSwitch => Some(3),
        Kind::Machine => Some(4),
        _ => None,
    }
}

/// An indexed, read-only view of one graph.
#[derive(Debug)]
pub struct View<'g> {
    pub graph: &'g Graph,
    index: BTreeMap<&'g str, usize>,
    /// The tree edge above each vertex.
    parent: BTreeMap<&'g str, usize>,
    children: BTreeMap<&'g str, Vec<&'g str>>,
    outgoing: BTreeMap<&'g str, Vec<usize>>,
    incoming: BTreeMap<&'g str, Vec<usize>>,
}

/// One node of the domain tree.
#[derive(Clone, Debug, Serialize)]
pub struct DomainNode<'g> {
    pub id: &'g str,
    pub kind: Kind,
    pub label: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<DomainNode<'g>>,
}

impl<'g> View<'g> {
    pub fn new(graph: &'g Graph) -> Self {
        let index: BTreeMap<&str, usize> = graph
            .vertices
            .iter()
            .enumerate()
            .map(|(index, vertex)| (vertex.id.as_str(), index))
            .collect();
        let mut parent: BTreeMap<&str, (u8, usize)> = BTreeMap::new();
        let mut outgoing: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        let mut incoming: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (position, edge) in graph.edges.iter().enumerate() {
            outgoing.entry(&edge.from).or_default().push(position);
            incoming.entry(&edge.to).or_default().push(position);
            let tree = matches!(
                edge.body.kind(),
                EdgeKind::Contains | EdgeKind::PciLink
            );
            let Some(&from) = index.get(edge.from.as_str()) else { continue };
            if !tree || !index.contains_key(edge.to.as_str()) {
                continue;
            }
            let Some(rank) = parent_rank(graph.vertices[from].kind()) else {
                continue;
            };
            let slot = parent.entry(&edge.to).or_insert((rank, position));
            if rank < slot.0 {
                *slot = (rank, position);
            }
        }
        let parent: BTreeMap<&str, usize> = parent
            .into_iter()
            .map(|(child, (_, position))| (child, position))
            .collect();
        let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (child, &position) in &parent {
            children
                .entry(graph.edges[position].from.as_str())
                .or_default()
                .push(child);
        }
        Self {
            graph,
            index,
            parent,
            children,
            outgoing,
            incoming,
        }
    }

    #[inline]
    pub fn vertex(&self, id: &str) -> Option<&'g Vertex> {
        self.index.get(id).map(|&index| &self.graph.vertices[index])
    }

    #[inline]
    pub fn position(&self, id: &str) -> Option<usize> {
        self.index.get(id).copied()
    }

    /// The tree edge above a vertex.
    #[inline]
    pub fn parent_edge(&self, id: &str) -> Option<&'g Edge> {
        self.parent.get(id).map(|&position| &self.graph.edges[position])
    }

    #[inline]
    pub fn parent(&self, id: &str) -> Option<&'g str> {
        self.parent_edge(id).map(|edge| edge.from.as_str())
    }

    #[inline]
    pub fn children(&self, id: &str) -> &[&'g str] {
        self.children.get(id).map_or(&[], Vec::as_slice)
    }

    /// Edges leaving a vertex.
    pub fn outgoing(&self, id: &str) -> impl Iterator<Item = &'g Edge> + '_ {
        self.outgoing
            .get(id)
            .into_iter()
            .flatten()
            .map(|&position| &self.graph.edges[position])
    }

    /// Edges reaching a vertex.
    pub fn incoming(&self, id: &str) -> impl Iterator<Item = &'g Edge> + '_ {
        self.incoming
            .get(id)
            .into_iter()
            .flatten()
            .map(|&position| &self.graph.edges[position])
    }

    /// The vertex and every enclosure above it, nearest first.
    pub fn ancestors(&self, id: &str) -> Vec<&'g str> {
        let mut chain = Vec::new();
        let Some(&first) = self.index.get(id) else {
            return chain;
        };
        let mut seen = BTreeSet::new();
        let mut current = self.graph.vertices[first].id.as_str();
        loop {
            if !seen.insert(current) {
                break;
            }
            chain.push(current);
            match self.parent(current) {
                Some(parent) => current = parent,
                None => break,
            }
        }
        chain
    }

    /// The nearest enclosure above both vertices.
    pub fn lca(&self, a: &str, b: &str) -> Option<&'g str> {
        let above_b: BTreeSet<&str> = self.ancestors(b).into_iter().collect();
        self.ancestors(a)
            .into_iter()
            .find(|vertex| above_b.contains(vertex))
    }

    /// The nearest enclosure of a kind (the vertex itself counts).
    pub fn enclosing(&self, id: &str, kind: Kind) -> Option<&'g Vertex> {
        self.ancestors(id)
            .into_iter()
            .filter_map(|ancestor| self.vertex(ancestor))
            .find(|vertex| vertex.kind() == kind)
    }

    /// The machine a vertex belongs to.
    #[inline]
    pub fn machine_of(&self, id: &str) -> Option<&'g Vertex> {
        self.enclosing(id, Kind::Machine)
    }

    /// The NUMA node a vertex is local to: its enclosing node, an affinity
    /// edge, or the node its PCI identity names.
    pub fn numa_of(&self, id: &str) -> Option<&'g Vertex> {
        if let Some(numa) = self.enclosing(id, Kind::Numa) {
            return Some(numa);
        }
        for ancestor in self.ancestors(id) {
            let local = self.outgoing(ancestor).find_map(|edge| {
                (edge.body.kind() == EdgeKind::Affinity)
                    .then(|| self.vertex(&edge.to))
                    .flatten()
            });
            if local.is_some() {
                return local;
            }
        }
        let node = self.vertex(id)?.pci()?.numa_node?;
        let machine = self.machine_of(id)?;
        self.children(&machine.id).iter().find_map(|child| {
            self.vertex(child).filter(|vertex| {
                matches!(&vertex.body, Body::Numa(numa) if numa.node == node)
            })
        })
    }

    /// The vertices without a parent, in id order.
    pub fn roots(&self) -> Vec<&'g str> {
        self.graph
            .vertices
            .iter()
            .map(|vertex| vertex.id.as_str())
            .filter(|id| !self.parent.contains_key(id))
            .collect()
    }

    /// The domain tree below one vertex: machine → NUMA → root complex →
    /// ports → functions.
    pub fn domain_tree(&self, root: &str) -> Option<DomainNode<'g>> {
        let vertex = self.vertex(root)?;
        let mut stack = BTreeSet::new();
        Some(self.domain_node(vertex, &mut stack))
    }

    fn domain_node(
        &self,
        vertex: &'g Vertex,
        stack: &mut BTreeSet<&'g str>,
    ) -> DomainNode<'g> {
        stack.insert(&vertex.id);
        let mut children: Vec<&'g Vertex> = self
            .children(&vertex.id)
            .iter()
            .filter(|child| !stack.contains(*child))
            .filter_map(|child| self.vertex(child))
            .collect();
        children.sort_by(|a, b| (a.kind(), &a.id).cmp(&(b.kind(), &b.id)));
        let children = children
            .into_iter()
            .map(|child| self.domain_node(child, stack))
            .collect();
        stack.remove(vertex.id.as_str());
        DomainNode {
            id: &vertex.id,
            kind: vertex.kind(),
            label: vertex.label(),
            children,
        }
    }

    /// Functions of a class with what availability reports for them; a
    /// vertex without an observation counts as free.
    pub fn accelerators(
        &self,
        class: &AcceleratorClass,
    ) -> Vec<(&'g Vertex, bool)> {
        self.graph
            .vertices
            .iter()
            .filter(|vertex| {
                matches!(&vertex.body, Body::PciFunction(function)
                    if class.matches(&function.pci)
                        || function.accelerator.as_deref()
                            == Some(class.name.as_str()))
            })
            .map(|vertex| {
                let free = vertex
                    .availability
                    .as_ref()
                    .is_none_or(|availability| availability.is_free());
                (vertex, free)
            })
            .collect()
    }
}

impl DomainNode<'_> {
    /// The tree as indented text, one vertex per line.
    pub fn text(&self) -> String {
        let mut out = String::new();
        self.write_text(0, &mut out);
        out
    }

    fn write_text(&self, depth: usize, out: &mut String) {
        for _ in 0..depth {
            out.push_str("  ");
        }
        out.push_str(&self.label);
        out.push('\n');
        for child in &self.children {
            child.write_text(depth + 1, out);
        }
    }
}
