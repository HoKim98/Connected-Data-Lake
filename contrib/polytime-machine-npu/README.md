# Furiosa RNGD machine

`polytime-machine-npu` is the Polytime machine for Furiosa RNGD cards: it
discovers the cards, compiles the marked calls of a PolyASM image into RNGD
device stages, and runs those stages resident on the PEs through the own
driver.

## Features

| Feature   | Scope                                                                                                             |
| --------- | ----------------------------------------------------------------------------------------------------------------- |
| (default) | `no_std` architecture identity: `arch`, `pci`, `layout`, `error`                                                  |
| `std`     | the compiler: `lift`, `schedule`, `target`, `compiler`, `stage`, and sysfs discovery in `arch::furiosa::device`   |
| `linux`   | `std` plus the host runtime in `runtime`: polylogy claims, own-module sessions, eDMA through io-uring             |
| `tracing` | switches the `wasm-direct-core` tracing facade on                                                                 |

## Modules

| Module      | Content                                                                                                          |
| ----------- | ---------------------------------------------------------------------------------------------------------------- |
| `arch`      | Furiosa architectures (Warboy, RNGD): management names, health attributes, PCIe links, the RNGD task cells       |
| `pci`       | PCI addresses and identities as Linux sysfs publishes them                                                       |
| `lift`      | PolyASM records lifted into the Region IR, with an evaluator that answers the bits of the CPU body               |
| `schedule`  | device plans of lifted records: loop domains, tensor operations, stages, tiles, residency                        |
| `target`    | the device description the compiler and the runtime share: units, memories, numerics, firmware cells, costs      |
| `compiler`  | candidate discovery, warm-up traces, lowering to TUC command schedules, PE AArch64 bodies, linear-class programs |
| `stage`     | device stages handed from the compiler to the resident loader and kept in the wasm-direct-fs root                |
| `layout`    | tensor placement types shared by the compiler and the resident loader                                            |
| `runtime`   | the RNGD backend: polylogy class and deployment, driver sessions, PE bootstrap, resident stages, write watching  |

The knowledge base of the device, the driver and the compiler lives in
[docs/furiosa/rngd](docs/furiosa/rngd/README.md).

## Discovery

The `discover` example lists the Furiosa cards of the host's sysfs, one line
per card with its architecture, index and PCI address:

```sh
cargo run -p polytime-machine-npu --features std --example discover
```
