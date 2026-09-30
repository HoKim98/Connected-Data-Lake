# Direct host scatter dispatch

The own module's channel nodes accept two synchronous controls:

| Request | Direction |
|---|---|
|0xc0104e40|HBM to host|
|0xc0104e41|Host to HBM|

Each argument points to16 bytes: `u64 count; u64 descriptors`.
Each descriptor holds `u64 source; u64 destination; u64 length`.
The device addresses use the existing userspace HBM window. The channel
implementation adds the PF256-MiB offset before issuing PLDA descriptors.

`node_ioctl` copies the header under the existing device lifetime gate.
Both controls call `channel_scatter`, the same body used by `uring_cmd`.
That body admits descriptor extents, takes the channel lease, performs the
existing coherent/scatter transfer and returns after completion.
The caller keeps every host span alive until the control returns.

`DriverConfig.direct_scatter` selects these controls for local host transfers.
The gateway reads this boolean from each `device.chips` entry. PE commands
retain their resident ring path. The new module is
`/mnt/build/polytime-own-runtime/root-direct-scatter-furiosa_rngd.ko`.
Build the current `root-scatter-module-7.0.0-30` directory with the toolchain
command in [OWN_MODULE_KERNEL7.md](OWN_MODULE_KERNEL7.md).

The transport runs synchronous DMA in the calling thread. It retains the
same descriptor and completion semantics while removing the io-wq handoff
from each short host transfer. EDF programs and tensor values stay identical.
