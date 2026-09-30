# PE-originated peer DMA source address

The2026.3.1 PF driver applies two successive address operations.
Let S be the PE's source address and A the HBM base supplied to ioctl3.
With an active ATU window, the physical PLDA source is
`A + S - 0xc020000000 + 0x10000000`.
With the direct address path, it is `S + 0x10000000`.
The final256MiB term owns the PF reservation.

The installed primary source on `furiosa-npu-sandbox` is
`/usr/src/furiosa-driver-rngd-2026.3.1/src/`.
`pe_pdma.c:155..159` performs the ATU subtraction and base addition.
Its request enters `npu_pdma_submit` through the pending-task loop.
`npu_pdma_remote.c:138..146` then adds `NPU_DRAM_BASE` to the source.
`npu_address_map.h:56..60` defines that base as256MiB for PF and0 for VF.
Read these three ranges together to recover the complete transformation.

The destination uses its peer BAR4 mapping plus the encoded low32-bit
offset. That mapping already includes its own256MiB BAR reservation.
Thus the source and destination each carry their respective PF offset.
`peer.rs::transfer_checked` now applies the source offset after ATU
translation and before passing the address to `Bridge::copy_device`.
The source bound is checked on the resulting physical address.

Current authored paths:
`examples/furiosa-npu-driver-rngd/guest/src/kmod/peer.rs` and
`guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module/peer.rs`
under the same example directory. The Linux7 build uses the latter's
native-starting configuration with the small-scatter channel implementation.
The preceding source implementation applied only the ATU operation,
so its peer source selected bytes256MiB before the requested data.
