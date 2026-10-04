# polylogy-graph

The topology model of polylogy: one graph of machines, NUMA nodes, memory
tiers, the PCI tree with its ACS state, IOMMU groups, kernel modules, class
devices, network interfaces, InfiniBand ports, network switches and VMs, and
the placement model polylogy leases accelerators by.

The crate holds the model alone: `#![no_std]` with `alloc`, zero host
operations. `polylogy-probe` fills the graph, `polylogy-control` acts on it,
and the `std` feature builds the same source for the host, where the offload
runtime asks it for placement.

## Ids

`id` names every vertex by discovered identity, so two fragments that observe
one object carry one id:

| Vertex | Id |
|---|---|
| Machine | `machine:<machine-id>` |
| Numa, Memory | `numa:<machine>/<node>`, `memory:<machine>/<node>/<tier>` |
| RootComplex | `rc:<machine>/<domain>:<bus>` |
| PciPort, PciFunction | `pci:<machine>/<bdf>` |
| IommuGroup | `iommu:<machine>/<group>` |
| Module, ClassDevice | `module:<machine>/<name>`, `class:<machine>/<class>/<name>` |
| NetInterface, IbPort | `if:<machine>/<ifname>`, `ib:<machine>/<device>/<port>` |
| NetSwitch, SwitchPort | `switch:<chassis>`, `switch:<chassis>/<port>` |
| Vm | `vm:<uuid>` (the SMBIOS uuid equals the lease id) |

Aliases (`mac:`, `chassis:`, `addr:`) join vertices of one kind across
fragments. A producer gives the `mac:` alias to the interface that owns the
address (the permanent address of a bond member).

## Graph

A vertex is `{id, aliases, availability, kind, ...}`, an edge
`{from, to, kind, ...}`. Edge kinds: `contains`, `pci_link`, `acs`,
`affinity`, `numa_distance`, `fabric`, `exposes`, `lower`, `net_link`,
`learned`, `passthrough`, `holds`.

- `Graph::merge` joins a fragment: a vertex joins the vertex of its id, or the
  vertex of its kind that the graph holds under one of its aliases.
  The incoming body wins, aliases unite, edges follow the joined ids and merge by
  (from, to, kind). Vertices of one fragment stay apart.
- `join_vms` puts a guest machine under the VM whose uuid its
  `product_uuid` names; `derive_acs` adds `acs {direct}` edges between sibling
  downstream ports; `classify` marks the functions an accelerator class
  matches; `normalize` sorts both lists, so guest and host builds print
  identical JSON.
- `View` indexes one graph. `contains` and `pci_link` edges from a machine,
  NUMA node, root complex, PCI port or switch form the domain tree, and the
  nearest enclosure claims a child that several list. `ancestors`, `lca`,
  `enclosing`, `machine_of`, `numa_of`, `domain_tree`, `dfs_order` and
  `accelerators` read it.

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
- `offload_efficiency`: E = host seconds / (device seconds + transfer seconds
  + launch seconds) over the host-to-device route; E > 1 admits the offload.

## Classes, availability and leases

- `AcceleratorClass` is data (`<state>/classes/*.json`): vendor, device ids,
  class code and mask, device bytes, cluster width, the occupancy attribute,
  the management class, the management-device attribute naming its PCI
  function (`management_function`; absent reads the `device` link), the
  health attribute with its healthy reading, the module spec, the host link,
  peer DMA, the ready wait and the external locks (`mkdir` with an owner
  file, or `flock`). The vendor's own tool writes it (`polytime-npu-claim
  --class` for RNGD).
- `Availability` is `free`, `held {holders}`, `faulted {reason}` or
  `degraded {reason}`; holders are `lease`, `vfio_group_open`, `device_open`,
  `file_lock`, `external_lock`, `driver` and `engines`.
- `Demand` (class, request, limit, counts, footprint, mode, machine, host
  NUMA node, exclusions, translated, workload), `Placement`, and `Lease`
  (devices with their previous binding, TTL, holder pid, module ownership,
  VM handle, placement, labels).

## Works

The `works` feature adds three works that read one JSON request on standard
input and answer JSON on standard output:

| Work | Input | Output |
|---|---|---|
| `polylogy/graph-merge` | an array of fragments | the merged, normalized graph |
| `polylogy/graph-place` | `{graph, class, demand, calibration?, ks?, offload?}` | summary, free and held cards, k range, placement, rankings per k, offload estimates, domain tree |
| `polylogy/graph-domain` | a graph | the domain tree as indented text |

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
