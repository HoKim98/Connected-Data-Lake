# Official driver release DMA completion

Read on2026-09-28 from the [official Noble catalog](https://asia-northeast3-apt.pkg.dev/projects/furiosa-ai/dists/noble/main/binary-all/Packages).
Package sources and current team device observations anchor this comparison.
The current serving choice remains original2026.3.1 with SDK2026.3 on the shared VM configuration.

## Primary packages

| Release | Original package |
| --- | --- |
| 2026.3.1 | [110646B package](https://asia-northeast3-apt.pkg.dev/projects/furiosa-ai/pool/noble/furiosa-driver-rngd_2026.3.1_all_cbf665e6b1dd248332862d1600d4f581.deb) |
| 2026.3.0 | [109760B package](https://asia-northeast3-apt.pkg.dev/projects/furiosa-ai/pool/noble/furiosa-driver-rngd_2026.3.0_all_a383430b68cc10397b6ec41420bfce32.deb) |
| 2026.2.0 | [106860B package](https://asia-northeast3-apt.pkg.dev/projects/furiosa-ai/pool/noble/furiosa-driver-rngd_2026.2.0_all_63a4cd41e1821f743bfdee651cb32a87.deb) |

Local root for release R: `/mnt/build/polytime-goal2-gpt/official-driver-package-R/root/usr/src/furiosa-driver-rngd-R/src/`.
Each adjacent `furiosa-driver-rngd_R_all.deb` extracts with `dpkg-deb -x <package> <root>`.
Compare `npu_pdma_pci.c`, `npu_pdma.c`, and `npu_pdma_uring_cmd.c` using `diff -u <R1/file> <R2/file>`.
2026.3.0 and2026.3.1 contain identical bytes in all three files.
2026.2.0 and2026.3.1 share the start477, stop378, HOST status712, poll768 and ISR799 function bodies in `npu_pdma_pci.c`.
Their surrounding changes cover integer types, diagnostics and IRQ allocation cleanup.

## Request and completion boundaries

2026.2.0 `npu_pdma_uring_cmd.c:153..211` dispatches scatter read/write/local-copy; NONBLOCK returns EAGAIN and IOPOLL returns EOPNOTSUPP.
2026.3.0/3.1 add DMABUF read/write, a controller workqueue and `npu_pdma.c:851` uring IOPOLL callback.
3.1 async DMABUF at `npu_pdma_uring_cmd.c:254..281`: poll → stop → read request result → release/unlock/unmap/detach/put → task completion.
3.1 IOPOLL at555..615: HOST status → local result → stop → command completion → unlock/release/unmap/detach/put.
HOST status712..764 acknowledges the channel end/error bits through W1C and returns1 for success.
Stop378..475 accepts result0/start0 or result0/STATUS1/start1; result0/STATUS0/start1 clears start and returns false.
`npu_pdma.c:356..362` converts stop false to request result EIO.
Async completion reads this updated request result; IOPOLL command completion uses its earlier local result.
This source distinction gives an SDK ring-mode candidate; the current device outcome remains the parent-owned paired run.

## Prepared original kernel7 module

[Catalog build command](DRIVER_PACKAGE_CATALOG.md) produces unmodified2026.3.1 for `7.0.0-30-generic`.
NPU-host path: `/mnt/build/polytime-goal2-gpt/official-module-7.0.0-30/furiosa_rngd.ko`.
Release3.0 preserves the same completion implementation; release2.0 selects the earlier scatter request ABI.
Source comparison selects the existing3.1 module and the [SDK3 serving command](GPT_SDK3_SERVE.md).
