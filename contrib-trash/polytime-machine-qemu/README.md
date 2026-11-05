# QEMU execution

`polytime-machine-qemu` owns artifact execution outside the current process.
The default build uses `core`, `alloc` and `wasm-direct-core` alone; it runs a
guest with neither `std` nor `libc`. The Linux transport runs on x86_64,
AArch64 and RV64. Emission, placement, plugins and guards stay in their own
crates.

`User` constructs a QEMU Linux user command. It takes a guest architecture, an
ELF path, guest arguments, an explicit environment, input bytes, a dynamic
loader sysroot, and execution limits. The emulator path is overridable. QEMU
translates instructions and Linux system calls in this mode, using the host
kernel. [QEMU user documentation](https://www.qemu.org/docs/master/user/main.html)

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

`System` constructs a complete board command. `Boot::Kernel` takes a Linux
kernel and initramfs or a board-supported bare-metal ELF. `Boot::Disk` boots a
raw disk with snapshot writes. `Boot::Firmware` selects firmware. Board, CPU,
memory, processors, TCG/KVM, semihosting, devices and additional QEMU arguments
are explicit fields. Arm defaults to a 64-bit CPU. Serial output is captured.
Device arguments describe networking or VFIO passthrough where the host and
guest provide the corresponding hardware, drivers and firmware.
[QEMU system documentation](https://www.qemu.org/docs/master/system/invocation.html)

QEMU CPU execution covers CPU instruction sets alone: CUDA GPUs, Furiosa NPUs,
BlueField DPA engines, FPGA boards and P4 switches run through their machine
runtimes or through device access inside the guest. A Linux kernel guest runs
kernel eBPF/XDP; Linux user emulation uses the host's kernel and its
permissions.

`Command` executes a native Linux program through the same transport. It takes
an absolute executable path, preserves argument boundaries and runs without a
shell. Environments are explicit. `command()` builds the request on every host
for a caller-provided transport; `run()` exists where the Linux transport does.

`Qemu<T>` joins the typed `User` and `System` requests to a `Transport`.
`LinuxTransport` is the built-in raw-system-call implementation, and another
host implements the same `Transport` trait. The more general `Engine<Request>`
trait takes any request and output shape, so an in-process Polytime VM
implements `Engine` for its bytecode request directly.

Every command owns a process group. The launcher reaps its child and stops
remaining group members at completion. Standard input and both output streams
are anonymous files, which keeps pipe capacity out of the picture. Deadlines
and output lengths are checked every millisecond; output grows between checks,
and the returned streams are bounded by `Limits::output_bytes`. Exit codes,
signals, timeouts and output limits have distinct `Status` variants. Launch
errors stay errors, a missing executable included, apart from an executable
returning 127. Events go through `::wasm_direct_core::tracing`, which the
`tracing` feature switches on.
