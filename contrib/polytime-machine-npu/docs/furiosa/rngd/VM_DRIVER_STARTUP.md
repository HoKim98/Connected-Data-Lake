# VM driver startup contract

Primary source: `furiosa-npu-sandbox:/usr/src/furiosa-driver-rngd-2026.3.1/src`.
Read the listed C functions with `ssh furiosa-npu-sandbox 'sed -n "700,945p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_pci.c'`.
`Makefile:45,50` sets DMA polling timeout1000ms and MSI mode.
`npu_pdma_pci.c:890..910` requests1..32 vectors and records the allocated count; one vector shares channel IRQs.
The DMA mask uses end/error/request fields set to0, and `npu_dma_isr:798` returns IRQ_NONE.
`npu_pdma.c:365..372` completes each request through `npu_dma_completion_poll`.
`npu_dma_process_status:712..762` reads end/error flags and clears the selected channel with a write1.
`npu_dma_transfer_start:477..525` writes SG addresses, length and control; control0x30023a9 carries start1,SGboth,PCI IRQ.
`npu_dma_transfer_stop:378..475` accepts result0 with start0, or status1 with start1 followed by stop.
The observed status0/start1/result0 case enters the error cleanup branch.
An end flag retained across device handoff explains this early-poll-success candidate; actual PLDA state remains the deciding input.

GPT launch core: `hack/polytime/furiosa-npu/run-stage2-own-gpt-fxb-vm.sh`.
Default kernel is `driver-latency-v4-gpt-vm/vmlinuz-7.0.0-30-generic`,17000840B.
Its own module is `stage/furiosa_rngd.ko`,2575192B,vermagic7.0.0-30-generic.
Default model disk retains the original15 MXFP4 shards; `RNGD_MODEL_DISK=''` selects direct9p reads.
`RNGD_KERNEL_RELEASE`, `RNGD_KERNEL_IMAGE`, `RNGD_MODULE_IMAGE`, `RNGD_MODULE_SOURCE` select a matched kernel/module set.
`RNGD_SERVER_EXECUTABLE`, `RNGD_VM_IRQCHIP`, `RNGD_SERVE_CPUS` propagate through remote prepare and serve.
`RNGD_BANDWIDTH_BEFORE_SERVE=1` selects the optional pre-serve transfer step; default0 begins model loading directly.
Guest startup binds the host firmware directory and compares the running release with its prepared release file.
Root serializes all four PCI functions and collects actual response/latency from the same VM.
Official2026.3.1 source was copied to `/mnt/build/polytime-goal2-gpt/official-driver-source-2026.3.1/` and built directly with the installed7.0.0-30 headers.
Command: `make -C /usr/src/linux-headers-7.0.0-30-generic M=/mnt/build/polytime-goal2-gpt/official-driver-source-2026.3.1/src KERNEL_VERSION=7.0.0-30-generic -j16 modules`.
Build exit0 produced vermagic7.0.0-30-generic and srcversion9A99A27489A10389692A9F7.
Remote module path: `/mnt/build/polytime-goal2-gpt/official-module-7.0.0-30/furiosa_rngd.ko`.
`RNGD_MODULE_IMAGE` selects this original-source build for the same kernel7 VM pair.
