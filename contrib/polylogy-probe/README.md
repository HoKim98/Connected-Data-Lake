# polylogy-probe

Read-only discovery and availability observation for polylogy. The crate is a
`no_std` + `alloc` wasm-direct guest library: every read goes through the host
operations of `wasm-direct-core` (`fs`, `fs_stream`, `pipe`, `socket`,
`clock`, `time`), and the same source builds for PolyASM targets and, with
`std`, for the host. The graph it fills is `polylogy-graph`.

## What it reads

| Module | Source | Graph |
|---|---|---|
| `pci` | `/sys/devices/pci*` walked top-down with `listdir`; parent bridge from directory nesting, driver from `DRIVER=` in `uevent`, IOMMU groups from `/sys/kernel/iommu_groups/*/devices` | `RootComplex`, `PciPort`, `PciFunction`, `IommuGroup`, `ClassDevice`; `Contains`, `PciLink`, `Exposes` |
| `config` | the `config` attribute: standard list from 0x34, extended list from 0x100 (PCIe port type, MPS, MRRS, link, ACS, DPC, AER, DSN, SR-IOV, CXL DVSEC) | `PciInfo.capabilities` offsets, `PciPort.acs`, `PciInfo.link` |
| `system` | `/etc/machine-id`, `/sys/devices/system/node`, `/sys/devices/virtual/memory_tiering`, `/sys/bus/cxl/devices`, DMI `product_uuid` | `Machine`, `Numa`, `Memory`; `NumaDistance` |
| `net` | `/sys/class/net`, `/sys/class/infiniband`, `/proc/net/{route,arp,fib_trie}` | `NetInterface`, `IbPort`; `Lower`, `Exposes` |
| `kernel` | `/proc/modules`, `/sys/module/*/{drivers,parameters}`, `/proc/locks`, `/proc/self/fdinfo`, `/proc/self/mountinfo`, `/dev/vfio/<group>` | `Module`; `Holds` |
| `status` | the observation plus `<state>/classes/*.json` and `<state>/leases/*.json` | `Vertex.availability`, `PciFunction.{accelerator,pes,pes_busy}` |
| `snmp` (feature) | SNMPv2c over the core UDP socket operations | `NetSwitch`, `SwitchPort`, `NetInterface`; `NetLink`, `Learned`, `Contains` |

Every read, standard input included, is a `pread` loop whose offset follows
the bytes read so far and ends on the first zero-length read, which covers
sysfs (size 4096), procfs (size 0), regular files and pipes alike.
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
  holder in `/proc/locks` matched by device and inode); or processing elements
  read busy in the class's occupancy attribute. A function outside every class
  is held by any bound driver.
- `Degraded`: the link trains below its maximum or below the class's
  `host_link`, or unmasked non-fatal AER errors stand.
- `Free` otherwise.

A class lock path carries per-card placeholders `{bdf}`, `{domain}`, `{bus}`,
`{slot}` and `{function}`; a path without one is a machine lock and appears in
`machine_locks`.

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
them with the fragments the machines report themselves.

## Works

The `works` feature exports, under namespace `polylogy-probe`:

| Work | Answer on standard output |
|---|---|
| `discover` | the topology fragment of this machine (`Graph`) |
| `observe` | the raw observation the fragment comes from |
| `status` | `{status, graph}` with availability per function |
| `network` (with `snmp`) | `{crawl, graph}` from the SNMP crawl |

Each work reads one optional JSON request from standard input:
`{"state": "/run/polylogy", "classes": [AcceleratorClass], "open_probe": true,
"snmp": {...}}`. With `"open_probe": false`, `status` stays on `/proc` and
`/sys`: a VFIO group reads open when a process command line names one of its
functions, which keeps a walk on a shared node free of device opens.
Keys the request leaves out come from `/etc/polylogy/config.json`; `state`
defaults to `/run/polylogy`. The `snmp` object takes `seeds`, `communities`,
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
