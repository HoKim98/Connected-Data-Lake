# QEMU execution

`polytime-machine-qemu` owns artifact execution outside the current process.
The default build uses `core`, `alloc` and `wasm-direct-core`; it does not need
`std` or a `libc` dependency. The Linux transport runs on x86_64, AArch64 and
RV64. Emission, placement, plugins and guards stay in their existing crates.

`User` constructs a QEMU Linux user command. It accepts a guest architecture,
an ELF path, guest arguments, an explicit environment, input bytes, a dynamic
loader sysroot, and execution limits. The emulator path can be overridden.
QEMU translates instructions and Linux system calls in this mode, using the
host kernel. [QEMU user documentation](https://www.qemu.org/docs/master/user/main.html)

```rust,no_run
use polytime_machine_qemu::{Architecture, Limits, User};

let output = User {
    architecture: Architecture::Aarch64,
    executable: None,
    image: c"/tmp/guest.elf",
    arguments: &[c"argument with spaces"],
    environment: &[c"MODE=example"],
    input: &[],
    sysroot: Some(c"/usr/aarch64-linux-gnu"),
    cpu: None,
    limits: Limits::default(),
}.command().run()?;
assert!(output.status.success());
# Ok::<(), wasm_direct_core::error::Error>(())
```

`System` constructs a complete board command. `Boot::Kernel` accepts a Linux
kernel and initramfs or a board-supported bare-metal ELF. `Boot::Disk` boots a
raw disk with snapshot writes. `Boot::Firmware` selects firmware. Board, CPU,
memory, processors, TCG/KVM, semihosting, devices and additional QEMU arguments
are explicit fields. Arm defaults to a 64-bit CPU. Serial output is captured.
Device arguments can describe networking or VFIO passthrough when the host
and guest provide the corresponding hardware, drivers and firmware.
[QEMU system documentation](https://www.qemu.org/docs/master/system/invocation.html)

QEMU CPU execution does not emulate CUDA GPUs, Furiosa NPUs, BlueField DPA
engines, FPGA boards or P4 switches. Those targets need their machine runtimes or actual
device access inside the guest. A Linux kernel guest can run kernel eBPF/XDP;
Linux user emulation alone still uses the host's kernel and its permissions.

`Command` executes a native Linux program through the same transport. It
requires an absolute executable path, preserves argument boundaries and
performs no shell expansion. Environments are explicit rather than inherited.
`command()` also remains available on other hosts for a caller-provided
transport; `run()` is available only where the Linux transport is implemented.

`Qemu<T>` joins the typed `User` and `System` requests to a `Transport`.
`LinuxTransport` is the built-in raw-system-call implementation, while another
host can implement the same transport contract. The more general
`Engine<Request>` contract does not require a process command or QEMU-shaped
output. A future in-process Polytime VM can therefore implement `Engine` for
its bytecode request directly instead of imitating a QEMU process.

Every command owns a process group. The launcher reaps its child and stops
remaining group members at completion. Standard input and both output streams
are anonymous files, which avoids pipe-capacity deadlocks. Deadlines and
output lengths are checked every millisecond; output may grow between checks,
and the returned streams are bounded by `Limits::output_bytes`. Exit codes,
signals, timeouts and output limits have distinct `Status` variants. Launch
errors remain errors, including a missing executable, and are distinguishable
from an executable returning 127. Logging is guarded by the `tracing` feature.

Validation:

```sh
cargo test -p polytime-machine-qemu --no-default-features
cargo test -p polytime-machine-host --lib qemu_tests
POLYTIME_QEMU_TEST_KERNEL=/path/to/readable/vmlinuz \
  cargo test -p polytime-machine-qemu --test kernel -- --ignored
```

The normal suite executes real Linux ELF files for all three architectures,
boots an x86 BIOS disk, and executes AArch64/RV64 bare-metal semihosting guests.
It requires the three QEMU user/system packages, installed Rust Linux targets
and the corresponding GNU cross linkers. The host test runs its existing
architecture emission canaries through this crate. The explicit kernel test
builds a Rust `/init`, boots it from a generated initramfs, checks its serial
answer and observes Linux powering off. It requires a caller-supplied readable
x86_64 kernel and is ignored in ordinary test runs.
