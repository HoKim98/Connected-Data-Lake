# Four-card VM reset boundary

Four guest reset writes began at10:43UTC on01:00.0 through04:00.0.
Guest kernel messages reported FLR readiness waits for01,02,04 at
4095,8191,16383 and32767ms. Guest SSH then reached its banner timeout.
Host SSH continued to answer. Host PCI enumeration waited, and host kernel
stacks showed `pciehp_unconfigure_device` waiting in `pci_lock_rescan_remove`.
QEMU remained present after TERM. These observations locate the stalled
transition across the guest reset and host PCI hotplug boundary.

Root issued the objective's BMC power reset and received
`Chassis Power Control: Reset`. Host SSH returned at10:49UTC with three cards.
The missing e3 card's upstream e2:00.0 showed link2.5GT/s×0 and PresDet−.
After a BMC power cycle, SSH and all four PCI cards returned at10:54UTC.
Root prepared the same VM geometry with the rebuilt scatter module.
The original launch source is
`hack/polytime/furiosa-npu/run-stage2-own-gpt-fxb-vm.sh` with mode `runtime`.
Its `RNGD_MODULE_IMAGE` selects the module during `prepare`.
The HTTP client remains on the NPU host and uses forwarded port18126.

Future serving handoffs retain the live PCI configuration and close model
handles before the next server opens the ready device nodes.
The management and physical reset-domain relationship remains an open
hardware field; the timed FLR trace above supplies its next derivation point.
