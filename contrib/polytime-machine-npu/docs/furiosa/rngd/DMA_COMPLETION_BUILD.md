# Original DMA completion build configuration

Primary root: `/mnt/build/polytime-goal2-gpt/official-driver-package-2026.3.1/root/usr/src/furiosa-driver-rngd-2026.3.1/`.
Read `src/Makefile:44..50`, `src/npu_pdma.c:365..374,417..439`, `src/npu_pdma_pci.c:768..802,845..910`.

Completion mode:
`npu_pdma_wait_request:371` always calls `npu_dma_completion_poll`.
`npu_dma_completion_poll` repeatedly consumes `npu_dma_process_status` and the HOST end/error bits.
`npu_dma_isr:799..802` consists of `return IRQ_NONE;`.
The ISR body has0 preprocessor branches and0 completion callbacks.
The current source has0 `DMA_POLL` macro sites and0 alternate DMA interrupt-completion functions.
`CONFIG_NPU_PDMA_USE_INTERRUPTIBLE_WAIT` selects signal exit inside the polling loop.
`dma_rw_work_async` performs lock→start→poll→stop→unlock→`complete(&req->rw_io_complete)`.
The caller's `wait_for_completion_io` waits for that worker completion.

Build fields:
`NPU_CFLAGS` feeds `ccflags-y` at Makefile:98.
Default `CONFIG_NPU_PDMA_DMA_TIMEOUT_MS=1000` feeds `NPU_PDMA_POLL_TIMEOUT` in `src/npu_pdma.h:55`.
Default `CONFIG_ADMIN_CMD_TIMEOUT=1000`, `CONFIG_PE_IPC_WAIT_TIMEOUT_MS=60000` set the other deadlines.
Default `CONFIG_USE_MSI` selects PCI_IRQ_MSI; the other allocation branch uses PCI_IRQ_MSIX.
`CONFIG_USE_MSIX_PE_SOC_STATUS` is a separate commented PE/SoC flag in the Makefile.
`npu_setup_irqs` writes HOST DMA end/error/request mask fields0, then registers the polling-mode ISR.

Default original7 build:
`make -C /usr/src/linux-headers-7.0.0-30-generic M=<primary-root>/src KERNEL_VERSION=7.0.0-30-generic -j16 modules`.
The Makefile consumes a command-line `NPU_CFLAGS` override as a full flag set:
`NPU_CFLAGS='-DCONFIG_NPU_MGMT_DEVICE -DCONFIG_NPU_MGMT_NCDEV_GROUP -DCONFIG_NPU_PDMA_DMA_TIMEOUT_MS=1000 -DCONFIG_ADMIN_CMD_TIMEOUT=1000 -DCONFIG_PE_IPC_WAIT_TIMEOUT_MS=60000 -DCONFIG_USE_MSI'`.
Changing the timeout literal selects a polling deadline; selecting MSI-X changes allocation.
The source's completion operation remains the polling worker above.
Decision: retain the original7 default module as the public-source baseline; the current build contract provides0 interrupt-completion mode selections.
