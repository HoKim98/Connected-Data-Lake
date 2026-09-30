# Own R module for kernel 7

Source: `examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module/`.
The base uses the existing own `gpt-host70-v4` kernel7 `io_uring` ABI and 24B command storage.
`transfer.rs` carries the current own6.8 R lock deadline and 1ms direct-DMA spin interval.
`pe.rs` carries 1ms timeout scans, `usleep_range_state(1,5,2)` for pending work, and wakeup on each submission.
The IPC timeout parameter also patches the init payload and sets enqueue deadlines; default60000ms.
The kernel7 parameter parser uses `kernel::ffi::c_char` for its generated C ABI.
`stamp.S` and `wdcshim.o` retain the own kernel7 baseline build metadata.

Build inputs:
`/mnt/build/polytime-npu-work/driver-latency-idle-sqcache/toolchain/kbuild-7.0.0-30-generic`.
Rust compiler: `toolchain/rustc191/usr/lib/rust-1.91/bin/rustc` under the same directory.
Set `LD_LIBRARY_PATH` to its `usr/lib/rust-1.91/lib` and `usr/lib/x86_64-linux-gnu`.
Run `make -C <kbuild-directory> M=<absolute-source-directory> RUSTC=<rustc-path> -j16 modules`.
Build exit0 produced `furiosa_rngd.ko`,2585640B.
`modinfo -F vermagic <module>` returns `7.0.0-30-generic SMP preempt mod_unload modversions`.
`modinfo -F srcversion <module>` returns `719A91EDC0425C4D05A335B`.

Local and NPU-host module: `/mnt/build/polytime-goal2-gpt/own-r-module-7.0.0-30/furiosa_rngd.ko`.
Launch selection: `RNGD_MODULE_IMAGE=<module-path> RNGD_KERNEL_RELEASE=7.0.0-30-generic`.
`run-stage2-own-gpt-fxb-vm.sh` supplies the matched kernel, firmware and server executable.
Root serializes the VM/card handoff and collects serving results.
The original2026.3.1 build remains at `/mnt/build/polytime-goal2-gpt/official-module-7.0.0-30/furiosa_rngd.ko`.
