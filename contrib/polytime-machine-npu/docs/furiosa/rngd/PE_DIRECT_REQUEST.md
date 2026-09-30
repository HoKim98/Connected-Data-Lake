# Direct PE request path

The authored element-node ioctl `0xc0104e42` accepts the same16-byte
descriptor as an io_uring PE command: buffer address u64 at0,
buffer capacity u16 at8, input length u16 at10 and reserved u32 at12.
The input uses the existing PE wire frame; the reply replaces its bytes.
The ioctl returns the reply length after completion.

The node copies the input and calls `pe::send_direct` with IPC opcode1.
The caller acquires the CQ reader guard, then enters the pending table and SQ.
It consumes replies and device DMA requests through the existing `poll_one`.
It polls actively for1ms, then sleeps1–5us between reads and applies deadlines.
The worker handles asynchronous requests using the same exclusive CQ guard.
After an acquire read sees completion, the caller copies the reply to
userspace and releases the pending allocation.
Completion fills the published reply span in its in-place allocation.
The completion flag publishes those initialized bytes before the user copy.

`device.chips[].direct_pe=true` selects this path in the resident driver.
A single request uses the ioctl. Multiple simultaneous PE leads keep the
existing parallel io_uring submission path.
The default value is false; the deployment selects the authored module ABI.

Source locations:
`examples/furiosa-npu-driver-rngd/guest/src/kmod/node.rs`,
`guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module/pe.rs`,
`contrib/polytime-machine-npu/src/runtime/driver.rs` and
`crates/wasm-direct-dylib-polytime/src/offload.rs`.

Build the Linux7.0.0-30 module with its existing kernel build tree and
Rust1.91 toolchain, then select that module path in the deployment JSON.
Close the gateway before replacing its active module. Open the same VM
gateway with the same ordinary Qwen product and the selected direct path.

The active module product uses the native-boot profile's `pe.rs` and `node.rs`.
Build command for its prepared source directory:

```sh
RUSTC_BOOTSTRAP=1 LD_LIBRARY_PATH=/mnt/build/polytime-npu-work/driver-latency-idle-sqcache/toolchain/rustc191/usr/lib/x86_64-linux-gnu make -C /mnt/build/polytime-npu-work/furiosa-npu-driver-rngd/toolchain/kbuild-7.0.0-30-generic M=/mnt/build/polytime-own-runtime/root-scatter-module-7.0.0-30 RUSTC=/mnt/build/polytime-npu-work/driver-latency-idle-sqcache/toolchain/rustc191/usr/lib/rust-1.91/bin/rustc CC=gcc-13 -j8 modules
```
