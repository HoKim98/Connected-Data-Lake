# Active PE completion polling

Kernel7 source:
`examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/`
`gpt-host70-v4a-cdev-resched/module/pe.rs::poll_pe_tasks`.
The worker reads the coherent CQ tail and head under its PE lifetime guard.
An outstanding request starts a1-ms active interval. Within that interval
the worker polls the CQ with a processor pause between attempts.
A consumed reply starts a fresh interval for subsequent outstanding work.

After1ms without a reply, the worker resumes the existing1–5µs sleep request.
An empty initialized queue returns to `furiosa_pe_idle_wait`; enqueue wakes it.
Timeout processing keeps its existing1-ms cadence. CQ records, request IDs,
reply copying and completion publication retain their current paths.

The active interval covers short resident runs and HBM clear commands.
It reduces the delay between device publication and host completion delivery.
The VM provides64 vCPUs; Qwen owns one PE-group worker and its resident ring.

Build directory: `/mnt/build/polytime-own-runtime/root-scatter-module-7.0.0-30`.
Use the kernel7 command in [OWN_MODULE_KERNEL7.md](OWN_MODULE_KERNEL7.md).
Combined product: `/mnt/build/polytime-own-runtime/root-active-cq-furiosa_rngd.ko`.
It also carries [PDMA_DIRECT_SCATTER.md](PDMA_DIRECT_SCATTER.md)'s host controls.
The Qwen deployment selects the module through `device.module`.
