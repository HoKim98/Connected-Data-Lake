# polylogy-control

The sole hardware writer of polylogy. Every change polylogy makes to a node's
hardware runs through this crate, and every change reads its state back.

The crate is a wasm-direct guest library (`no_std` + `alloc`). It reaches the
system through the wasm-direct-core host operations alone:

| Need                                  | Host operation                                                                                                            |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| sysfs, procfs and cgroupfs attributes | `fs::open_file`, `pipe::pread`, `pipe::pwrite`, `pipe::close`                                                             |
| directories, links, metadata          | `fs_stream::listdir`, `fs::read_link_raw`, `fs::statx`, `fs::mkdir`, `fs::rmdir`, `fs::unlink`, `fs::rename`, `fs::fsync` |
| locks                                 | `fs::flock`, `fs::mkdir`                                                                                                  |
| tools                                 | `process::spawn`, `process::status`, `process::terminate`, `process::release`                                             |
| waits and ids                         | `time::sleep`, `clock::wall_clock_now`, `clock::fill_random`                                                              |

The same source builds for polyasm targets and, with the `std` feature, for the
host. Shared types (`AcceleratorClass`, `Lease`, `Demand`, `Placement`,
`ExternalLock`) come from `polylogy-graph`.

## Modules

| Module    | Role                                                                                                                                                                                                                                                                            |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `attr`    | Whole-attribute reads (`pread` until a zero-length answer), single-call writes, temp-file-and-rename replacement                                                                                                                                                                |
| `pci`     | Identity, binding, the root-port-to-function chain, the host switch above a function, both capability lists, port type, link                                                                                                                                                    |
| `action`  | The action table: `bind`, `unbind`, `override`, `probe`, `autoprobe`, `reset`, `remove`, `rescan`, `enable`, `dpc-clear`, `acs`, `insmod`, `modprobe`, `rmmod`                                                                                                                  |
| `kmod`    | Module load and unload with PCI automatic probing paused around each load                                                                                                                                                                                                       |
| `vfio`    | Single-member group check, group-open probe, handover to vfio-pci, return to the previous binding                                                                                                                                                                               |
| `lock`    | The ledger `flock` and the class's external locks (`flock` files and the mkdir protocol with an owner file)                                                                                                                                                                     |
| `ledger`  | Acquire, renew, release, TTL reclaim, host and VFIO bring-up, the survey of a class                                                                                                                                                                                             |
| `vm`      | qemu command line with one root port per function, or with `switches` one emulated switch per host switch (each root port reserves the power of two above its members' 64-bit prefetchable BAR bytes), NUMA binding and SMBIOS uuid = lease id; start and stop through a cgroup |
| `cgroup`  | cgroup v2 create with read-back, `cgroup.kill`, remove                                                                                                                                                                                                                          |
| `launch`  | Native programs, wasm-direct works and OCI images through `cgexec` and `env -i`, in the working directory `cwd` names (`/` by default)                                                                                                                                          |
| `process` | Tool resolution by `statx` over the tool directories, runs with output under `<state>/proc`                                                                                                                                                                                     |
| `fault`   | The error kind plus the words that name the function, file or lease                                                                                                                                                                                                             |

## Actions

Each action reads the state, writes only when the state differs from the
target, and reads it again. The outcome carries both readings and `changed`.

- `acs` and `dpc-clear` write at the offsets the extended capability list
  reports. `acs` takes only the bits the ACS Capability register carries. `dpc-clear`
  writes back the latched write-one-to-clear bits of DPC Status.
- `reset` takes an unbound function. A host lease resets its functions while
  the class module is absent and binds them after `insmod`.
- `insmod` and `modprobe` set `drivers_autoprobe` to `0` around the load and
  restore the previous value, so a fresh driver binds exactly the functions a
  lease names.

## Leases

`<state>` comes from `/etc/polylogy/config.json` (`state`, default
`/run/polylogy`).

| Path                            | Content                                                    |
| ------------------------------- | ---------------------------------------------------------- |
| `<state>/lock`                  | The ledger `flock`                                         |
| `<state>/leases/<id>.json`      | One `Lease`, replaced through `<id>.json.new` and a rename |
| `<state>/classes/*.json`        | One `AcceleratorClass` each                                |
| `<state>/proc/<id>.{out,err}`   | Output of a tool run or launch                             |
| `<state>/vm/<id>.{pid,qmp,log}` | Pidfile, QMP socket and serial log of a lease's VM         |

Acquire:

1. Takes the ledger lock and reclaims every expired lease whose holder is
   gone. A holder is alive while `/proc/<pid>` exists or its VM's cgroup holds
   processes.
2. Writes the request's `class`, when it carries one, to
   `<state>/classes`, and surveys the class: `free` (unbound, or vfio-pci
   with a closed group), `serving` (the class module serves it with a
   healthy management device and every engine idle, or, for a class with an
   empty `occupancy`, with zero module references), `held` (a lease, an open
   VFIO group, an unhealthy management device, busy engines, another
   driver). The management device of a function is the one whose
   `management_function` attribute names it, else the one whose `device`
   link points at it.
3. Orders the free functions by the placement's ring order, then by address,
   and grants `k`: the largest count with
   `max(request, cards_for(footprint)) <= k <= min(limit, free)` that the
   demand's `counts` admit.
4. Writes the lease with every previous binding, takes the class's external
   locks, brings the functions up, writes the lease again and drops the
   external locks. A mkdir-protocol lock whose owner file names the
   configured `owner` stays with its outer holder. A failure returns every
   touched function to its previous binding and drops the lease.

Release stops the lease's VM, takes the functions off the class module,
unloads the module when this lease loaded it and is the last host lease of the
class (a remaining host lease of the class inherits the module), and restores
each previous binding and `driver_override`.

`Ledger::hold` records a lease on devices another system serves (every
device carries a `kube` reference: a Kubernetes cluster polylogy reads
alone). It takes the ledger lock, reclaims, stops at a device another lease
records, and writes the lease with zero hardware change. The survey of local
functions skips recorded devices, and the release or reclaim of a recorded
lease removes its file alone.

## The `polylogy/control` work

Build with the `works` feature as a cdylib:

```sh
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=cranelift \
cargo +polyasm-stage1-current rustc -p polylogy-control --release --offline \
  --lib --features works --crate-type cdylib \
  --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
```

The work reads one JSON call on standard input and answers
`{"ok": ...}` or `{"error": {"kind", "message"}}` on standard output:

```sh
echo '{"op":"survey","class":"furiosa.ai/rngd"}' |
  sudo wasm-direct run --namespace polylogy --name control polylogy_control.poly
```

| `op`                      | Fields                                                             | Answer                                                                                                             |
| ------------------------- | ------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------ |
| `config`                  |                                                                    | The effective configuration                                                                                        |
| `tools`                   | `names`                                                            | Absolute path per tool                                                                                             |
| `inspect`                 | `functions`                                                        | Identity, binding, chain, switch, port type, link, capabilities, ACS, DPC, group members, group open, reset method |
| `act`                     | `actions`                                                          | One outcome per action, up to the first failure                                                                    |
| `survey`                  | `class` (name or object)                                           | Every function of the class and how it stands                                                                      |
| `classes`, `leases`       |                                                                    | The files under `<state>`                                                                                          |
| `acquire`                 | `demand`, `holder`, `pid`, `ttlMs`, `placement`, `labels`, `class` | The lease and its outcomes                                                                                         |
| `renew`                   | `lease`, `ttlMs`                                                   | The renewed lease                                                                                                  |
| `release`                 | `lease`                                                            | The released lease and its outcomes                                                                                |
| `reclaim`                 |                                                                    | Every reclaimed lease                                                                                              |
| `vm`, `vm-stop`           | `lease`, `spec`                                                    | The running VM and the lease that records it                                                                       |
| `vm-plan`                 | `id`, `functions`, `spec`                                          | The qemu command line over the functions                                                                           |
| `launch`, `stop`, `procs` | `Launch` / `group`                                                 | The started launch, the killed count, the pids                                                                     |
| `run`                     | `tool`, `args`                                                     | Exit code and output                                                                                               |
| `locks`                   | `mkdir`, `flock`                                                   | Holder of each mkdir lock, whether each flock is free                                                              |

The work runs as root on the default eDMA (io-uring), which opens a sysfs
store write-only as the open flags ask.

## Host callers

The NPU runtime claims RNGD cards through the host build of this crate
(`polytime-machine-npu` feature `linux`, `runtime/claim.rs`): one thread per
call stands up a wasm-direct runtime on the default eDMA, loads
`/etc/polylogy/config.json`, places the demand over the
`polylogy-probe` graph of the machine, and runs `Ledger::acquire` with the
class and the placement; dropping the claim runs `Ledger::release`. Node
scripts (`contrib/polydoom/npu-vm.sh`,
`contrib/polydoom/rngd-device/vm/run-polydoom-rngd-vm.sh`) run the
`polylogy/control` work for `survey`, `acquire` (VFIO mode), `vm` and
`release`.
