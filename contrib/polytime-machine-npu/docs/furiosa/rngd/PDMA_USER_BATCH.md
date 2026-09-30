# Small host scatter chains

`guest/src/kmod/node.rs::channel_uring_cmd` snapshots up to64 local host
descriptors while reading their complete HBM extents and aggregate size.
For opcode0 or1, count2..64 and total≤4MiB, it passes the owned tuples
`(user_address,translated_device_address,length)` to
`guest/src/kmod/transfer.rs::Bridge::copy_user_batch`.
Paths are relative to `examples/furiosa-npu-driver-rngd/`.

The bridge takes one channel lease and its retained coherent allocation.
Each payload span starts on a32-byte boundary. A contiguous descriptor array
follows all payload spans. Descriptor i points to descriptor i+1; the last
descriptor has next=0. Each uses the existing32-byte PLDA descriptor encoder.
H2D copies all source spans into the coherent allocation before START.
D2H copies all completed spans into their public destinations after completion.
Zero-length spans consume zero descriptors. Completed byte counts use the sum
of payload lengths; descriptor count follows the nonempty spans.

One START publishes the descriptor list, then `wait_complete_n_spin` waits
for that descriptor count. The allocation stays owned through completion or
a successful STOP. A resource refusal during allocation selects the existing
per-span transfer path. Requests above the stated bounds keep that path.
Device-to-device and remote requests retain their existing implementations.

Build product:
`/mnt/build/polytime-own-runtime/root-scatter-module-7.0.0-30/furiosa_rngd.ko`.
It combines the active native-bootstrap source with this scatter implementation.
Use the toolchain and command in [OWN_MODULE_KERNEL7.md](OWN_MODULE_KERNEL7.md)
with the product directory as M. The NPU-host module path is
`/mnt/build/polytime-own-runtime/root-scatter-furiosa_rngd.ko`.
Runtime descriptors retain the installed24-byte user ABI and PF offset256MiB.
