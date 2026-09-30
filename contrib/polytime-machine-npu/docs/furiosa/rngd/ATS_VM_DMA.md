# ATS, DMA addresses and the shared VM

Primary driver root: `/mnt/build/polytime-goal2-gpt/official-driver-package-2026.3.1/root/usr/src/furiosa-driver-rngd-2026.3.1/`.
Own R7 root: `examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module/`.
Read `src/npu_pdma_pci.c:239..278`, `src/plda_regs.h:146..211`, `src/npu_dmar_ncdev.c:125..157`, `src/npu_pdma.c:133..143`.
`npu_dma_transfer_start:488` calls the direction setter for every request.

Observed address contract:
PLDA source/destination port ID occupies bits3:0: PCIe0 and AXI4M0=4.
TLP type occupies bits18:16: Memory0, TranslationRequest3, MemoryTranslatedRequest5.
Translated type5 therefore adds `0x50000` to the PCIe parameter word.
Ordinary host→device and device→host use TLP0.
Remote P2P uses TLP5 when channel `p2p_ats_en` is true; false selects TLP0.
`src/npu_pdma_remote.c:415..431` sets that flag from ioctl `_IOWR('R',1,unsigned long)` values0/1.
`include/npu_mgmt_uapi.h:40..58` gives DMAR group `ats`:0 untranslated IOVA,1 physical BAR address.
`src/npu_dmar_ncdev.c:137` returns `pci_resource_start(peer,bar)+offset` for ats1.
The ats0 branch uses `dma_map_resource(...DMA_BIDIRECTIONAL,DMA_ATTR_FORCE_CONTIGUOUS)`.
Host SG buffers use `dma_map_sgtable(...,attrs0)` and descriptor DMA addresses from that mapping.
The driver has0 direct `pci_enable_ats`/`pci_disable_ats` call sites; its P2P ioctl chooses the address/TLP contract.
`src/npu_pdma.c:79` sets ACS DirectTrans policy default−1; `src/npu_pdma_pci.c:1177..1182` handles explicit0/1.

Own R7 correspondence:
`peer.rs:183..199` returns physical BAR for ats1 and maps it through the DMA API for ats0.
`transfer.rs:1111..1113` adds `5<<16` to the PCIe side for ATS remote copies.
`pdma_user.c:157..169` uses mapped SG DMA addresses for host buffers.
These source branches establish the same address and translated-TLP selection in both drivers.

Supported vIOMMU candidate: q35, kernel-irqchip=split, `-device intel-iommu,intremap=on,caching-mode=on`, guest `intel_iommu=on`.
[QEMU invocation](https://www.qemu.org/docs/master/system/invocation.html) requires caching-mode for VFIO with VT-d and supports interrupt remapping with split/off IRQchip.
The documented device-iotlb option serves virtio/vhost ATS clients; the original RNGD source selects P2P physical/IOVA through its own ioctl.
Current serving runner adds Intel IOMMU only in recover mode (`run-stage2-own-gpt-fxb-vm.sh:363..365`).

Decision: retain the current shared VM for the module pair; treat vIOMMU as a separate shared address-mapping configuration.
The source establishes matching contracts and leaves the observed STATUS0/start1/end0xc0 completion result to the PLDA polling boundary.
Root owns live PCI/VM changes and serving results.
