# polylogy-graph

The topology model of polylogy: one graph of machines, NUMA nodes, memory
tiers, the PCI tree with its ACS state, IOMMU groups, kernel modules, class
devices, network interfaces, InfiniBand ports, network switches, VMs,
Kubernetes clusters with their nodes and devices, routers and internet
regions, and the placement model polylogy leases accelerators by.

The crate holds the model alone: `#![no_std]` with `alloc`, zero host
operations. `polylogy-probe` fills the graph, `polylogy-control` acts on it,
and the `std` feature builds the same source for the host, where the offload
runtime asks it for placement.

## Ids

`id` names every vertex by discovered identity, so two fragments that observe
one object carry one id:

| Vertex                       | Id                                                                                    |
| ---------------------------- | ------------------------------------------------------------------------------------- |
| Machine                      | `machine:<machine-id>`                                                                |
| Numa, Memory                 | `numa:<machine>/<node>`, `memory:<machine>/<node>/<tier>`                             |
| RootComplex                  | `rc:<machine>/<domain>:<bus>`                                                         |
| PciPort, PciFunction         | `pci:<machine>/<bdf>`                                                                 |
| IommuGroup                   | `iommu:<machine>/<group>`                                                             |
| Module, ClassDevice          | `module:<machine>/<name>`, `class:<machine>/<class>/<name>`                           |
| NetInterface, IbPort         | `if:<machine>/<ifname>`, `ib:<machine>/<device>/<port>`                               |
| NetSwitch, SwitchPort        | `switch:<chassis>`, `switch:<chassis>/<port>`                                         |
| Vm                           | `vm:<uuid>` (the SMBIOS uuid equals the lease id)                                     |
| Cluster                      | `cluster:<context>` (the context name the polylogy config gives)                      |
| Machine of a Kubernetes node | `machine:<nodeInfo.machineID>`, else `node:<context>/<node>`                          |
| KubeDevice                   | `kdev:<context>/<node>/<device>` (`<resource>/<index>` for an extended-resource unit) |
| Router, Internet             | `router:<address>`, `internet:<region>`                                               |

Aliases (`mac:`, `chassis:`, `addr:`, `api:<url>`, `node:<context>/<node>`)
join vertices of one kind across fragments. A producer gives the `mac:` alias
to the interface that owns the address (the permanent address of a bond
member). A Kubernetes node that reports the machine id of a probed host joins
that host's machine vertex.

## Graph

A vertex is `{id, realm, aliases, availability, kind, ...}`, an edge
`{from, to, line, kind, ...}`. Edge kinds: `contains`, `pci_link`, `acs`,
`affinity`, `numa_distance`, `fabric`, `exposes`, `lower`, `net_link`,
`learned`, `passthrough`, `holds`, `member` (cluster → node, with roles),
`route {hop, rtt_us}` (one L3 hop) and `endpoint {url}` (cluster → the vertex
answering its API server).

- `line` is `solid` where a physical link is observed: a PCIe link from
  sysfs, an LLDP cable, a forwarding entry on an edge port whose table holds
  that single station, a passthrough the host set up, containment inside one
  machine. Everything else is `dotted` (a forwarding entry on an uplink or a
  shared port included), and an edge whose source leaves `line` unset reads
  dotted. `Edge::new` draws the line `EdgeBody::observed_line` names
  (dotted for `member`, `route`, `endpoint`); `Edge::dotted`/`solid` set it.
- `realm` is `owned` for what polylogy controls or observes directly and
  `foreign` for clusters, routers, internet regions, Kubernetes devices and
  machines known only through a cluster API. `Vertex::new` takes the realm
  `Body::realm` names.
- A Kubernetes node is a `machine` with `origin: kubernetes`, `cluster`,
  `node`, `addresses`, `labels`, `capacity` and `allocatable` (extended
  resources included), `dra_devices` and `ready`. A `kube_device` is one
  ResourceSlice device or one unit of an extended resource (driver, pool,
  resource, accelerator, BDF, NUMA node, PCIe root, attributes, capacity);
  its node `contains` it, and placement takes it like a PCI function.
  A `cluster` carries its context name, API endpoints, version, `writable`
  (read-only clusters take get, list and watch alone) and labels.

- `Graph::merge` joins a fragment: a vertex joins the vertex of its id, or the
  vertex of its kind that the graph holds under one of its aliases.
  The incoming body wins, aliases unite, edges follow the joined ids and merge by
  (from, to, kind). Vertices of one fragment stay apart. A machine folds both
  observations (probe facts and node facts), a direct observation makes the
  vertex owned, and a solid observation keeps an edge solid.
- `resolve_routers` joins a `router` whose address an interface of a machine
  in the graph carries (a peer machine a trace reached) to that machine: the
  route ends at the machine and the router's aliases join it.
- `join_vms` puts a guest machine under the VM whose uuid its
  `product_uuid` names; `derive_acs` adds `acs {direct}` edges between sibling
  downstream ports; `classify` marks the functions and Kubernetes devices an
  accelerator class matches; `confirm_routes` draws a `route` solid where
  solid edges join both of its ends, crossing a switch from the port that
  learned one end to another port; `normalize` sorts both lists, so guest
  and host builds print identical JSON.
- `View` indexes one graph. `contains`, `pci_link` and `member` edges from a
  cluster, machine, NUMA node, root complex, PCI port or switch form the
  domain tree, and the nearest enclosure claims a child that several list.
  `ancestors`, `lca`, `enclosing`, `machine_of`, `numa_of`, `domain_tree`,
  `dfs_order`, `accelerators`, `select`, `below` and `label_value` read it.

## Paths and rendering

`View::path(a, b)` takes ids or selectors and answers the way across the
relations that carry traffic, each `PathHop` with its edge kind, `line`, the
realm of the vertex it reaches and the route RTT. The search takes the
fewest dotted hops, then the fewest hops, and crosses a switch from the
port that learned one end to another port (a switch port that learned two
MACs holds both behind it, so the way between them runs past that switch);
a cluster, an IOMMU group and a module stand at a path's ends alone, so two
nodes of one cluster meet over their network hops. `Path::text` prints `a -[kind]-> b` for a solid hop and
`a .[kind].> b` for a dotted one, marking foreign vertices.

`Graph::render(Format::Dot)` writes Graphviz text: one box per machine
(dotted for a foreign machine), `style=dotted` on dotted edges, on foreign
vertices and on edge ends absent from the vertex list, `dir=none` on cables,
routes and fabrics. `Format::Json` writes the
graph, `Format::Text` the domain trees.

## Routes and the efficiency model

`View::route(a, b, translated)` climbs to the lowest common enclosure. A
switch upstream port turns the traffic inside the switch; ACS request
redirect on the ingress downstream port moves the turn to the root complex
(DirectTrans keeps translated traffic in the switch). Root ports and
downstream ports turn at the root complex, a conventional PCI bridge on its
own bus. The turn class (`switch`, `root_complex`, `numa`, `machine`, and
`host_<class>` for host traffic) keys calibration.

- Link GB/s per direction = rate × width / 8 × encoding (8b/10b up to 5 GT/s,
  128b/130b up to 32 GT/s, 242/256 above) × MPS / (MPS + TLP framing).
- One load per tree edge and direction. A ring of k cards with all-reduce
  bytes R and all-gather bytes G loads every hop of every ring step with
  (2R + G)(k − 1)/k; host bytes load the route from the host NUMA node.
- Step seconds = compute / k + max(load / bandwidth, bytes / calibrated class
  GB/s) + ring phases × latency. `Calibration` holds per-class GB/s and
  latency (`observe` folds measurements into the mean), per-edge GB/s, the
  root complex fabric and the socket interconnect.

## Placement

- `k_range`: `k_min = max(request, ⌈footprint / device_bytes⌉)`,
  `k_max = min(limit, free)`, and `k` is the largest count in that range the
  demand's `counts` permit. A request of 3 with a limit of 4 takes 4 cards with
  four free and 3 with three free, from the same code.
- `rank` scores ring-ordered sets: every subset up to 4096 subsets (greedy
  growth from each card above), every ring order up to 7 cards (depth-first
  tree order above). The order key is (step seconds, root complexes, NUMA
  nodes, tree hops).
- `place` groups free cards per machine, picks the machine with the larger
  grant and the faster step, and returns the devices in ring order with their ordinals,
  which peer-group ordinals follow.
- `offload_efficiency`: E = host seconds / (device seconds + transfer
  seconds + launch seconds) over the host-to-device route; E > 1 admits the
  offload.
  The transfer charges the upload (`bytes_in` over the route) plus
  `refill_seconds` once and divides that charge over the `reuse` calls that
  read the uploaded bytes; `reuse` 1 charges one-shot data in full.

## Polytime placement

`placement` holds every policy that implements
`polytime_core::placement::Placement`, the boundary a polytime backend asks
once per record; a runtime composes one as the `L` of `polytime::Runtime`.

- A machine takes a record where it spells every instruction family of the
  record's body and the attributes the guard established cover what it
  demands. `FirstFit` takes the first offered machine that takes the record,
  `Everything` puts every record on one machine, and `Requested` asks the
  machines of the architecture a runtime heterogeneous offload hint on a call
  of the record names first (`Current` names the first machine offered), then
  the machines whose `extensions` hold the extension set of the function the
  record holds, then the machines that accelerate a family of the body, and
  then every machine: the hints, the sets and the families order the search
  and the capabilities decide it.
- `Fleet` holds the topology graph, the records every instance of every user
  seats on it and the seconds their calls measure. `Fleet::instance(user,
  instance, home, seats)` answers the placement of one instance running at
  the vertex `home`, each offered machine standing on the device vertex of
  `seats` at its index, with the route latency from `home` to each device.
  It answers what `Requested` answers and seats the record a hinted call
  enters and the record of an extension function stage by stage (`Stage`):
  `Topology` takes the machine of the requested capabilities whose device
  the fewest records of other instances hold, the nearest first; for a
  record `Instance::observe` measured, `Explored` takes each set of
  capabilities the record has yet to run on for one call, and `Measured`
  takes the machine where the measured seconds times the instances sharing
  its device plus the route latency come lowest. Two machines on one device vertex
  share its load, and `Fleet::release` frees the records of one instance.
- `Inspected` wraps a policy and writes one `Decision` per record (the
  families, the established attributes and the placement) into a `Journal`.
- `Stepping` places for a stepping lane: `None`, the stepping form, for every
  record.
- `PerCall` places a record as `Requested` does and refines each call of a
  placed callee between its lane body, the agreeing host kernel and the
  device by E over an `OffloadRoute`: the host vertex beside the caller's
  NUMA node, the card vertex and the calibration class of the route.
- `Pool::select` chooses the device pool a caller names over a `View`: the
  cards the pool holds and the card vertices a deployment leaves out.

## Classes, availability and leases

- `AcceleratorClass` is data (`<state>/classes/*.json`): vendor, device ids,
  class code and mask, device bytes, cluster width, the occupancy attribute,
  the management class, the management-device attribute naming its PCI
  function (`management_function`; absent reads the `device` link), the
  health attribute with its healthy reading, the module spec, the host link,
  peer DMA, the ready wait and the external locks (`mkdir` with an owner
  file, or `flock`), the runtime `target` the planner places work by, the
  `forms` a group runs in, the `peer_group_limit` and the
  `record_attributes` a lease snapshots. The vendor's own tool writes it
  (`polytime-npu-claim --class` for RNGD).
- `Form` is `physical` (the class module on the machine), `virtual` (a VM
  over vfio-pci) or `container`. A lease records its form, and each leased
  device carries its record attributes and BAR windows.
- `plan` places the tasks of one step (`PlanDemand`: tasks in order with
  calls, constants, reads, writes and scratch; selectors, forms, objective,
  expected steps) by a `Costs` (`shapes`, per-call `cost` per shape, `host`
  seconds; `Table` answers from rows). Every free device of a class with a
  `target` joins a pool per machine, class and shape of disjoint
  ring-ordered groups; a segment program over the task order puts the s-th
  segment on the s-th group of one pool, charging device or host seconds,
  ring collectives per call (`Ring`), the bytes read across groups (peer,
  host bounce or network) and the form's set-up and per-call latency, with
  each segment's constants within the class's device bytes. Latency sums the
  segments, throughput takes the slowest; equal costs take fewer groups.
  The form of a group follows the graph: physical where the module's
  `vermagic` names the machine's kernel and the machine runs a gateway,
  virtual where each device sits alone in its IOMMU group, container on a
  writable cluster.
- `View::route` between two machines takes class `network`; `View::link`
  gives a route's rate (slowest hop, network interface and calibrated cap)
  and latency.
- `Availability` is `free`, `held {holders}`, `faulted {reason}` or
  `degraded {reason}`; holders are `lease`, `vfio_group_open`, `device_open`,
  `file_lock`, `external_lock`, `driver` and `engines`.
- `Demand` is the ResourceClaim of polylogy, `AcceleratorClass` the
  DeviceClass (`kube_resources`, `dra_drivers` and `device_classes` match
  Kubernetes devices), `Placement` and `Lease` the allocation result.
  `Demand::class(name).count(3..=4).numa_local().peer_direct().on(selector)
  .label(key, value).machine(name)` builds one; `count` takes `n`, `a..=b`,
  `a..b`, `a..` or `..=b`, and `footprint`, `mode`, `host_numa`, `exclude`,
  `translated`, `workload`, `counts` and `candidates` set the rest. The JSON
  form carries `on`, `labels`, `numa_local` and `peer_direct` beside the
  earlier fields.
- `place` keeps the free cards that pass the selectors: the machine (vertex
  id, machine id, hostname, node name or address), `on` (a vertex above the
  card), `labels` (on the card's attributes or on an enclosure's labels) and
  the exclusions. A NUMA-local demand groups cards by NUMA node and leaves
  cards with an unnamed node aside; a peer-direct demand keeps the rings
  whose every hop turns inside one switch and steps the count down to the
  largest such ring. `PlacedDevice` carries the machine and, for a
  Kubernetes card, `kube {cluster, node, device, driver, pool, resource}`.
- `Holder` adds `pod` (an extended-resource request) and `resource_claim`
  (an allocated ResourceClaim) for Kubernetes devices.

## Works

The `works` feature adds six works that read one JSON request on standard
input and answer JSON on standard output:

| Work                    | Input                                                 | Output                                                                                                                   |
| ----------------------- | ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `polylogy/graph-merge`  | an array of fragments                                 | the merged, normalized graph                                                                                             |
| `polylogy/graph-place`  | `{graph, class, demand, calibration?, ks?, offload?}` | summary, free and held cards, k range, placement, rankings per k, offload estimates, domain tree                         |
| `polylogy/graph-plan`   | `{graph, classes, calibration?, demand, costs}`       | summary and the plan: groups in ring order with shape and form, task assignments, transfers, alternatives, skipped pools |
| `polylogy/graph-domain` | a graph                                               | the domain tree as indented text                                                                                         |
| `polylogy/graph-path`   | `{graph, from, to}`                                   | the hops with their lines, and the path as text                                                                          |
| `polylogy/graph-render` | `{graph, format?}`                                    | Graphviz text (`dot`), JSON or the domain trees                                                                          |

```sh
cargo +polyasm-stage1-current rustc -p polylogy-graph --release --lib \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc \
    --features works --crate-type cdylib
wasm-direct run --namespace polylogy --name graph-place \
    polylogy_graph.poly < request.json
```

The host cdylib (`--features works,std`) runs the same works with byte-equal
answers. On the NPU node the domain tree reads NUMA 1 → two root complexes →
a root port each (ACS `ReqRedir+ CmpltRedir+ DirectTrans-`) → a `1000:c030`
switch → two downstream ports with the same ACS bits → one RNGD function each,
every link at Gen5 x16.
