//! The graph, its merge by id and alias, and the domain tree view.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};

use serde::{Deserialize, Serialize};

use crate::{
    class::AcceleratorClass,
    edge::{Edge, EdgeBody, EdgeKind, Line},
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

    /// Adds one edge once per (from, to, kind); a later one replaces the
    /// data and a solid observation keeps the line solid.
    pub fn connect(&mut self, edge: Edge) {
        match self
            .edges
            .iter_mut()
            .find(|known| known.key() == edge.key())
        {
            Some(known) => replace_edge(known, edge),
            None => self.edges.push(edge),
        }
    }

    /// Joins another fragment into this one.
    ///
    /// A vertex joins the known vertex of the same id, or else a vertex of
    /// the same kind this graph held before the call and that carries one of
    /// its aliases; its body replaces the known body (the later observation
    /// wins; a machine keeps what only the earlier observation names), the
    /// aliases unite, an absent availability keeps the known one and a
    /// direct observation makes the vertex owned. Two vertices of one
    /// fragment stay apart whatever aliases they carry in common (a bond and
    /// its members carry one MAC). Edges follow the joined ids and merge by
    /// (from, to, kind), a solid observation keeping the line solid.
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
                (
                    (edge.from.clone(), edge.to.clone(), edge.body.kind()),
                    index,
                )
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
                Some(&index) => replace_edge(&mut self.edges[index], edge),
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

    /// Joins every router whose address an interface of a machine in the
    /// graph carries to that machine. A trace names each hop by the address
    /// it answers on; once the graph of the machine behind that address
    /// merges (a peer gateway's walk), the route ends at the machine, the
    /// router's aliases join it, the interface the router exposed stays
    /// with the machine's own walk, and the router vertex leaves.
    pub fn resolve_routers(&mut self) {
        let view = View::new(self);
        let mut owners: BTreeMap<&str, String> = BTreeMap::new();
        for vertex in &self.vertices {
            let Body::NetInterface(interface) = &vertex.body else {
                continue;
            };
            let machine = view.machine_of(&vertex.id).or_else(|| {
                view.incoming(&vertex.id)
                    .filter(|edge| {
                        matches!(
                            edge.body.kind(),
                            EdgeKind::Exposes
                                | EdgeKind::Contains
                                | EdgeKind::Lower
                        )
                    })
                    .find_map(|edge| view.machine_of(&edge.from))
            });
            let Some(machine) = machine else { continue };
            for address in &interface.addresses {
                let bare = address.split('/').next().unwrap_or(address);
                owners.entry(bare).or_insert_with(|| machine.id.clone());
            }
        }
        let resolved: BTreeMap<String, String> = self
            .vertices
            .iter()
            .filter_map(|vertex| match &vertex.body {
                Body::Router(router) => owners
                    .get(router.address.as_str())
                    .map(|machine| (vertex.id.clone(), machine.clone())),
                _ => None,
            })
            .collect();
        if resolved.is_empty() {
            return;
        }
        let mut aliases: Vec<(String, Vec<String>)> = Vec::new();
        self.vertices
            .retain_mut(|vertex| match resolved.get(&vertex.id) {
                Some(machine) => {
                    let mut moved = core::mem::take(&mut vertex.aliases);
                    moved.push(core::mem::take(&mut vertex.id));
                    aliases.push((machine.clone(), moved));
                    false
                }
                None => true,
            });
        for (machine, moved) in aliases {
            if let Some(known) =
                self.vertices.iter_mut().find(|vertex| vertex.id == machine)
            {
                for alias in moved {
                    if alias != known.id && !known.aliases.contains(&alias) {
                        known.aliases.push(alias);
                    }
                }
            }
        }
        let edges = core::mem::take(&mut self.edges);
        for mut edge in edges {
            let exposed = edge.body.kind() == EdgeKind::Exposes;
            if let Some(machine) = resolved.get(&edge.from) {
                if exposed {
                    continue;
                }
                edge.from.clone_from(machine);
            }
            if let Some(machine) = resolved.get(&edge.to) {
                edge.to.clone_from(machine);
            }
            if edge.from != edge.to {
                self.connect(edge);
            }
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
            *summary
                .vertex_kinds
                .entry(kind_name(&vertex.kind()))
                .or_default() += 1;
        }
        for edge in &self.edges {
            *summary
                .edge_kinds
                .entry(kind_name(&edge.body.kind()))
                .or_default() += 1;
        }
        summary
    }

    /// Sets `accelerator` on every function and Kubernetes device a class
    /// matches.
    pub fn classify(&mut self, classes: &[AcceleratorClass]) {
        for vertex in &mut self.vertices {
            match &mut vertex.body {
                Body::PciFunction(function) => {
                    if let Some(class) = classes
                        .iter()
                        .find(|class| class.matches(&function.pci))
                    {
                        function.accelerator = Some(class.name.clone());
                    }
                }
                Body::KubeDevice(device) => {
                    if let Some(class) =
                        classes.iter().find(|class| class.matches_kube(device))
                    {
                        device.accelerator = Some(class.name.clone());
                    }
                }
                _ => {}
            }
        }
    }

    /// Draws a route segment solid where solid edges join both of its ends
    /// (a cable or a forwarding entry between the two machines or routers),
    /// so an L3 hop the physical walk also shows reads as observed. A join
    /// crosses a switch from the port that learned one end to another port
    /// (`cross`).
    pub fn confirm_routes(&mut self) {
        let mut adjacent: BTreeMap<&str, Vec<(&str, EdgeKind)>> =
            BTreeMap::new();
        for edge in &self.edges {
            let kind = edge.body.kind();
            if edge.line.is_solid() && kind.carries() {
                adjacent
                    .entry(&edge.from)
                    .or_default()
                    .push((&edge.to, kind));
                adjacent
                    .entry(&edge.to)
                    .or_default()
                    .push((&edge.from, kind));
            }
        }
        let joined = |from: &str, to: &str| {
            let start = (from, false, None);
            let mut seen = BTreeSet::from([start]);
            let mut frontier = alloc::vec![start];
            while let Some((at, learned_in, forbidden)) = frontier.pop() {
                for &(next, kind) in adjacent.get(at).into_iter().flatten() {
                    let Some((learned, forbid)) =
                        cross(learned_in, forbidden, next, kind)
                    else {
                        continue;
                    };
                    if next == to {
                        return true;
                    }
                    if seen.insert((next, learned, forbid)) {
                        frontier.push((next, learned, forbid));
                    }
                }
            }
            false
        };
        let confirmed: Vec<usize> = self
            .edges
            .iter()
            .enumerate()
            .filter(|(_, edge)| {
                edge.body.kind() == EdgeKind::Route
                    && !edge.line.is_solid()
                    && joined(&edge.from, &edge.to)
            })
            .map(|(index, _)| index)
            .collect();
        for index in confirmed {
            self.edges[index].line = Line::Solid;
        }
    }
}

/// One step of a walk across the relations that carry traffic, to `next`
/// over an edge of `kind`, from a vertex reached over a forwarding entry
/// when `learned_in`, with `forbidden` the port the walk entered its switch
/// by: the state at `next`, or `None` for a step that turns back. A
/// forwarding entry places a MAC behind a port, so a walk crosses a switch
/// from the port that learned one end to another port: two entries in a
/// row, or a return into the entry port while the walk stays inside the
/// switch, end the step.
pub(crate) fn cross<'a>(
    learned_in: bool,
    forbidden: Option<&'a str>,
    next: &'a str,
    kind: EdgeKind,
) -> Option<(bool, Option<&'a str>)> {
    let learned = kind == EdgeKind::Learned;
    if (learned && learned_in) || forbidden == Some(next) {
        return None;
    }
    let forbid = match kind {
        EdgeKind::Learned => Some(next),
        EdgeKind::Contains => forbidden,
        _ => None,
    };
    Some((learned, forbid))
}

/// Takes a later observation of one edge, keeping a solid line solid.
fn replace_edge(known: &mut Edge, later: Edge) {
    let line = known.line.firmer(later.line);
    *known = later;
    known.line = line;
}

/// Folds a later observation of one vertex into the known one.
fn absorb(known: &mut Vertex, later: Vertex) {
    let Vertex {
        id: _,
        realm,
        aliases,
        availability,
        body,
    } = later;
    known.realm = known.realm.nearer(realm);
    for alias in aliases {
        if alias != known.id && !known.aliases.contains(&alias) {
            known.aliases.push(alias);
        }
    }
    if availability.is_some() {
        known.availability = availability;
    }
    known.body.absorb(body);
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
        Kind::Cluster => Some(5),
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
                EdgeKind::Contains | EdgeKind::PciLink | EdgeKind::Member
            );
            let Some(&from) = index.get(edge.from.as_str()) else {
                continue;
            };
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
        self.parent
            .get(id)
            .map(|&position| &self.graph.edges[position])
    }

    #[inline]
    pub fn parent(&self, id: &str) -> Option<&'g str> {
        self.parent_edge(id).map(|edge| edge.from.as_str())
    }

    #[inline]
    pub fn children(&self, id: &str) -> &[&'g str] {
        self.children.get(id).map_or(&[], Vec::as_slice)
    }

    /// Positions of the edges leaving a vertex.
    pub fn outgoing_positions(
        &self,
        id: &str,
    ) -> impl Iterator<Item = usize> + '_ {
        self.outgoing.get(id).into_iter().flatten().copied()
    }

    /// Positions of the edges reaching a vertex.
    pub fn incoming_positions(
        &self,
        id: &str,
    ) -> impl Iterator<Item = usize> + '_ {
        self.incoming.get(id).into_iter().flatten().copied()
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

    /// The vertices a selector names ([`Vertex::answers`]), in id order.
    pub fn select(&self, selector: &str) -> Vec<&'g Vertex> {
        if let Some(vertex) = self.vertex(selector) {
            return alloc::vec![vertex];
        }
        let mut found: Vec<&'g Vertex> = self
            .graph
            .vertices
            .iter()
            .filter(|vertex| vertex.answers(selector))
            .collect();
        found.sort_by(|a, b| a.id.cmp(&b.id));
        found
    }

    /// Whether a vertex sits below (or is) a vertex the selector names.
    pub fn below(&self, id: &str, selector: &str) -> bool {
        self.ancestors(id)
            .into_iter()
            .filter_map(|ancestor| self.vertex(ancestor))
            .any(|vertex| vertex.answers(selector))
    }

    /// The value a label key carries on a vertex or on the nearest enclosure
    /// that names it (a device's attributes, then its machine's labels, then
    /// its cluster's).
    pub fn label_value(&self, id: &str, key: &str) -> Option<&'g str> {
        self.ancestors(id)
            .into_iter()
            .filter_map(|ancestor| self.vertex(ancestor))
            .find_map(|vertex| vertex.label_value(key))
    }

    /// The parentless vertices, in id order.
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

    /// Functions and Kubernetes devices of a class with what availability
    /// reports for them; an unobserved vertex counts as free.
    pub fn accelerators(
        &self,
        class: &AcceleratorClass,
    ) -> Vec<(&'g Vertex, bool)> {
        self.graph
            .vertices
            .iter()
            .filter(|vertex| match &vertex.body {
                Body::PciFunction(function) => {
                    class.matches(&function.pci)
                        || function.accelerator.as_deref()
                            == Some(class.name.as_str())
                }
                Body::KubeDevice(device) => {
                    class.matches_kube(device)
                        || device.accelerator.as_deref()
                            == Some(class.name.as_str())
                }
                _ => false,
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
