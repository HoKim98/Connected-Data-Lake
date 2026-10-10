# Furiosa RNGD machine

`polytime-machine-npu` is the Polytime machine of the Furiosa RNGD card: the
target a record the placement leaves to the card runs on. The crate exposes
one impl struct, `RngdMachine`, and everything it does answers through the
struct's trait impls.

## RngdMachine

A deployment states its settings as the struct's fields over `Default`:

| Field                                                                                                        | Setting                                                                |
| ------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------- |
| `source`                                                                                                     | the `.poly` container the machine lowers and serves                    |
| `store`, `directory`, `pes`                                                                                  | the wasm-direct-fs root of the stage sets, their directory, PEs/stage  |
| `lazy`, `linear`, `wait`, `served`                                                                           | device-held outputs, the linear class, the deployment wait, host sites |
| `dump`, `profile_share`, `host_visibility_trace`, `resident_timing`, `resident_trace`, `residency_decisions` | records of the serving half                                            |
| `seal_log`, `own_pages`, `resident_whole`, `opened_pages`, `eager_reads`                                     | guest page residency of the serving half                               |

| Trait impl                         | Behavior                                                                                                        |
| ---------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| `Machine::warmed`                  | traces one warm-up entry of a record over the lifted records and keeps it as a bucket                           |
| `Machine::region`, `upper_bound`   | lowers a record's buckets into its stage set (static TUC command schedules) and writes its bytes                |
| `Emitter`                          | takes records whole (`Machine::WHOLE`): every row of a sequential walk stops here                               |
| `IntoIterator for &RngdMachine`    | opens the serving half over `source` and answers the call sites it binds, each entering its resident entry      |
| `Environment::read_at`, `write_at` | brings device bytes back on the guest range a host operation reads or writes; the whole memory as a work leaves |
| `Environment::returned`            | marks an answered work: the warm-up ranks, traces and deploys at work boundaries                                |
| `Environment::retired`             | an operator row the host ran joins the open call that computes it                                               |
| `Observer::hosted`                 | every host call of the guest: file reads name the files the stages read their constants from                    |
| `Environment::capabilities`        | the card's offer to a placement                                                                                 |

## Features

| Feature   | Scope                                                                                      |
| --------- | ------------------------------------------------------------------------------------------ |
| `std`     | (default) the lowering half: lifting, the target description, the compiler, the stage sets |
| `linux`   | `std` plus the serving half: polylogy claims, own-module sessions, resident stages, eDMA   |
| `tracing` | switches the `wasm-direct-core` tracing facade on                                          |

## Inside the crate

| Module     | Content                                                                                                          |
| ---------- | ---------------------------------------------------------------------------------------------------------------- |
| `arch`     | the RNGD architecture: management names, health attributes, PCIe links, the task cells                           |
| `pci`      | PCI addresses and identities as Linux sysfs publishes them                                                       |
| `lift`     | PolyASM records lifted into the Region IR, with an evaluator that answers the bits of the CPU body               |
| `target`   | the device description the compiler and the runtime share: units, memories, numerics, firmware cells, costs      |
| `compiler` | candidate discovery, warm-up traces, lowering to TUC command schedules, PE AArch64 bodies, linear-class programs |
| `stage`    | device stages handed from the compiler to the resident loader and kept in the wasm-direct-fs root                |
| `layout`   | tensor placement types shared by the compiler and the resident loader                                            |
| `runtime`  | the RNGD backend: polylogy class and deployment, driver sessions, PE bootstrap, resident stages, write watching  |
| `offload`  | the serving half: bound call sites, warm-up observation, stage deployment, admission, guest page residency       |
| `machine`  | `RngdMachine` and its trait impls                                                                                |

The knowledge base of the device, the driver and the compiler lives in
[docs/furiosa/rngd](docs/furiosa/rngd/README.md).
