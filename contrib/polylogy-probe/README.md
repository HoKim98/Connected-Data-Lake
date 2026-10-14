# polylogy-probe

Read-only discovery and availability observation for polylogy. The crate is a
`no_std` + `alloc` wasm-direct guest library: every read goes through the host
operations of `wasm-direct-core` (`fs`, `fs_stream`, `pipe`, `socket`,
`clock`, `time`), and the same source builds for PolyASM targets and, with
`std`, for the host. The graph it fills is `polylogy-graph`.

## What it reads

| Module           | Source                                                                                                                                                                                                                                                                                                         | Graph                                                                                                  |
| ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `pci`            | `/sys/devices/pci*` walked top-down with `listdir`; parent bridge from directory nesting, driver, vendor, device, subsystem and class codes from `uevent`, revision from configuration space, the attributes the function directory lists, IOMMU groups from `/sys/kernel/iommu_groups/*/devices`              | `RootComplex`, `PciPort`, `PciFunction`, `IommuGroup`, `ClassDevice`; `Contains`, `PciLink`, `Exposes` |
| `config`         | the `config` attribute: standard list from 0x34, extended list from 0x100 (PCIe port type, MPS, MRRS, link, ACS, DPC, AER, DSN, SR-IOV, CXL DVSEC)                                                                                                                                                             | `PciInfo.capabilities` offsets, `PciPort.acs`, `PciInfo.link`                                          |
| `system`         | `/etc/machine-id`, `/sys/devices/system/node`, `/sys/devices/virtual/memory_tiering`, `/sys/bus/cxl/devices`, DMI `product_uuid`                                                                                                                                                                               | `Machine`, `Numa`, `Memory`; `NumaDistance`                                                            |
| `net`            | `/sys/class/net`, `/sys/class/infiniband`, `/proc/net/{route,arp,fib_trie}`                                                                                                                                                                                                                                    | `NetInterface`, `IbPort`; `Lower`, `Exposes`                                                           |
| `kernel`         | `/proc/modules`, `/sys/module/*/{drivers,parameters}`, `/proc/locks`, `/proc/self/fdinfo`, `/proc/self/mountinfo`, `/dev/vfio/<group>`                                                                                                                                                                         | `Module`; `Holds`                                                                                      |
| `status`         | the observation plus `<state>/classes/*.json` and `<state>/leases/*.json`                                                                                                                                                                                                                                      | `Vertex.availability`, `PciFunction.{accelerator,pes,pes_busy}`                                        |
| `snmp` (feature) | SNMPv2c over the core UDP socket operations                                                                                                                                                                                                                                                                    | `NetSwitch`, `SwitchPort`, `NetInterface`; `NetLink`, `Learned`, `Contains`                            |
| `kube`           | `kubectl --context <ctx> config view --minify`, `get --raw /version`, `get nodes -o json`, `get pods --all-namespaces` (jsonpath of node, phase and requests), `get resourceslices.resource.k8s.io -o json`, `get resourceclaims.resource.k8s.io --all-namespaces -o json`; `getent ahostsv4` for the API host | `Cluster`, `Machine` (origin `kubernetes`), `KubeDevice`; `Member`, `Contains`                         |
| `route`          | `ip -j route get`, `traceroute -n` (or `tracepath -n`), `ip -j neigh` and `/proc/net/arp`                                                                                                                                                                                                                      | `Router`, `Internet`, `NetInterface` (`if:mac:<mac>`); `Route`, `Endpoint`, `Exposes`, `Learned`       |

Every file read is a `pread` loop whose offset follows the bytes read so far;
each `pread` returns after its first transfer. A sysfs attribute or a regular
file ends on the first read shorter than the 4096 bytes asked (the kernel
answers an attribute whole in one read): one open, one `pread` and one close.
A procfs file ends on the first zero-length read. Standard input, a pipe,
takes sequential reads to its end. The attributes of one PCI function are
read concurrently, so on the io-uring eDMA their operations share
submissions.
Configuration space past byte 64 and the DMI uuid need `CAP_SYS_ADMIN`; the
works run under `sudo` for the full capability walk.

## Availability

`status` reports one state per PCI function:

- `Faulted`: configuration space reads all ones, the port above reports its
  link down, DPC containment holds the port above, or unmasked fatal AER
  errors stand.
- `Held`: a polylogy lease names the function; a driver or `driver_override`
  other than the class's module or `vfio-pci` serves it; its VFIO group opens
  with `EBUSY` (holders from the command lines naming the address); a per-card
  external lock of the class is taken (`mkdir` directory present, or a `flock`
  holder in `/proc/locks` matched by device and inode); the kernel holds a
  block device of the function (a mount in `/proc/self/mountinfo`, a swap area
  in `/proc/swaps`, or a device under its `holders`); or processing elements
  read busy in the class's occupancy attribute. A function outside every class
  is held by any bound driver.
- `Degraded`: the link trains below its maximum or below the class's
  `host_link`, or unmasked non-fatal AER errors stand.
- `Free` otherwise.

A class lock path carries per-card placeholders `{bdf}`, `{domain}`, `{bus}`,
`{slot}` and `{function}`; a path free of placeholders is a machine lock and
appears in `machine_locks`.

## SNMP

`snmp::client::Session` connects one UDP socket per agent and keeps one pinned
`recv` alive across retransmissions. `snmp::mib::Agent::walk` walks
SNMPv2-MIB `system`, IF-MIB `ifTable`/`ifXTable`, LLDP-MIB local and remote
tables with management addresses, BRIDGE-MIB and Q-BRIDGE-MIB port and
forwarding tables, ENTITY-MIB `entPhysicalTable`, IP-MIB address and neighbour
tables and IP-FORWARD-MIB `inetCidrRouteTable` with GetBulk.
`snmp::crawl::crawl` runs breadth-first from the configured seeds, this
machine's addresses, gateways and ARP neighbours, joins addresses of one device
by LLDP chassis id, bridge address or `sysName`/`sysObjectID`, and stays in the
configured CIDR scopes (default: the prefixes of this machine's interfaces).
`snmp::join::build` turns the crawl into a fragment whose far-end interfaces
carry `mac:` and `chassis:<chassis>/<port>` aliases, so `Graph::merge` joins
them with the fragments the machines report themselves. A `learned` edge is
solid on an edge port, one whose forwarding table holds that single station
and whose LLDP neighbour is a host or absent, and dotted on a port holding
several stations or cabled to another switch.

## Kubernetes and paths

`kube::read` reads every context the `kubernetes` object names; every call
is a get or a list, so a read-only cluster stays untouched. The cluster
becomes a `Cluster` vertex outside polylogy's control, aliased by
`api:<server URL>` and `addr:<address>` for every address the API host
resolves to; a context answering with an error carries the error as
`Faulted` availability. A node becomes a `Machine` of origin `kubernetes`
with id `machine:<nodeInfo.machineID>` (it joins the probe fragment of the
same host) or `node:<ctx>/<node>` when the machine id repeats inside the
cluster, alias `node:<ctx>/<node>` and `uuid:<systemUUID>`, and its labels,
addresses, capacity, allocatable resources, ResourceSlice devices and
readiness. A dotted `member` edge carries its roles. Every unit of an
extended resource with at most `unitLimit` allocatable units becomes a
`KubeDevice` `<resource>/<index>`; a larger resource becomes one pooled
`KubeDevice` with `capacity.units`. Every ResourceSlice device becomes a
`KubeDevice` with driver, pool, attributes, capacity and the BDF, NUMA node
and PCIe root its attributes name. Device containment is dotted. A unit a
pending or running pod requests (the larger of its containers' sum and its
largest init container) is `Held` by that pod, units in pod list order; a
pooled device carries `capacity.used` and is `Held` once its pods take every
unit; a ResourceSlice device an allocated ResourceClaim names is `Held` by
that claim; every other device is `Free`.

`route::trace` takes every API address and every node address as a target.
`ip -j route get` names the egress interface and gateway, `traceroute -n -q 1
-w 1` names the hops (tracepath when traceroute resolves nowhere), and the
neighbour table names the MACs. The path runs from the switch port at the
far end of the cable the egress interface runs on (the active member of an
active-backup bond), or from the egress interface `if:<machine>/<dev>`
itself until the graph holds that cable, to the gateway `router:<address>`
(aliased by the address its first hop answers from), through private hops
as `Router` vertices, through one `internet:<previous>~<next>` region (outside
polylogy's control) for every run of public or silent hops, to the target:
the node `Machine`, or a `Router` standing for an API address outside every
node. Every `route` edge is dotted. A MAC the neighbour table holds for a
router or a node becomes the interface `if:mac:<mac>` it exposes (the same
id the SNMP join gives a forwarding-table entry; a solid `exposes` for a
router, which its address names, a dotted one for a node, whose address
comes from the cluster API), `route::tie` adds a `learned` edge, with the
line of the forwarding entry, from every switch port that learned an egress
interface's MAC to that interface, and `Graph::confirm_routes` draws a hop solid when solid
edges carrying traffic join both of its ends; every other hop stays dotted.

## Works

The `works` feature exports, under namespace `polylogy-probe`:

| Work                    | Answer on standard output                                                                                                        |
| ----------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `discover`              | the topology fragment of this machine (`Graph`), joined with the parts `discover` names; `{graph, report}` with `"report": true` |
| `observe`               | the raw observation the fragment comes from                                                                                      |
| `status`                | `{status, graph}` with availability per function                                                                                 |
| `network` (with `snmp`) | `{crawl, graph}` from the SNMP crawl                                                                                             |

Each work reads one optional JSON request from standard input:
`{"state": "/run/polylogy", "classes": [AcceleratorClass], "open_probe": true,
"snmp": {...}}`. With `"open_probe": false`, `status` stays on `/proc` and
`/sys`: a VFIO group reads open when a process command line names one of its
functions, which keeps a walk on a shared node free of device opens.
Keys the request leaves out come from `/etc/polylogy/config.json`; `state`
defaults to `/run/polylogy`.

`discover` takes `"discover": ["kubernetes", "paths", "network"]`: each part
present joins the walk, `network` running the SNMP crawl with the `snmp`
object. The parts take `tool_dirs` (`toolDirs` in the config file; default
`/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`, `/usr/bin`, `/sbin`,
`/bin`), `kubernetes` (`kubeconfig`, absent leaving kubectl's own default;
`contexts`, each a name or `{name, labels, writable}`; `kubectl`;
`unitLimit`, default 64; `secs`, default 60) and `paths` (`maxHops`, default
16; `onLinkHops`, default 2; `concurrency`, default 32; `secs`, default 40;
`nodes`, default true; `targets`, further addresses or host names). Tool
output goes to `<state>/proc` and leaves with the run. The report carries
one reading per context (server, endpoint addresses, node ids with their
addresses, error, notes) and one trace per target (egress device, source,
gateway, hops with RTT, reached, error). The `snmp` object takes `seeds`, `communities`,
`scopes`, `port`, `probe` and `walk` (`timeout_ms`, `retries`,
`max_repetitions`) and `concurrency`.

## Build and run

```sh
# host check
cargo check -p polylogy-probe --features std,snmp,works

# PolyASM guest
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=cranelift \
cargo +polyasm-stage1-current rustc --release --lib -p polylogy-probe \
    --features works,snmp --target polyasm32-unknown-unknown \
    -Zbuild-std=core,alloc --crate-type cdylib
sudo wasm-direct run --edma-kind io-uring --namespace polylogy-probe \
    --name discover polylogy_probe.poly </dev/null

# host build of the same works
cargo rustc --release --lib -p polylogy-probe --features std,works,snmp \
    --crate-type cdylib
sudo wasm-direct run --edma-kind io-uring --namespace polylogy-probe \
    --name discover ./libpolylogy_probe.so </dev/null
```
