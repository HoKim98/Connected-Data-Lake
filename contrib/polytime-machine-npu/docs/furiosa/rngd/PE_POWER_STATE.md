# PCI power state before management mailbox access

After QEMU closes its VFIO descriptors, the idle PCI functions enter D3hot.
The observed PMCSR was `0x010b`: its low two bits select D3. PCI enumeration
and the physical link remained active while BAR4 reads returned `0xffffffff`.
The host's sysfs device entries therefore outlived this memory-access state.

For the quiescent device, a masked PMCSR write selects D0 and preserves the
other fields. This is a power-state transition on the selected function.

```sh
ssh furiosa-npu-sandbox 'sudo setpci -s 9d:00.0 CAP_PM+4.w'
ssh furiosa-npu-sandbox 'sudo setpci -s 9d:00.0 CAP_PM+4.w=0000:0003'
```

Allow the D0 transition before reading the mailbox. The four-card execution
used 20ms per function, then read valid queue indices:473 on9d and275 on the
other cards. [MANAGEMENT_ATU.md](MANAGEMENT_ATU.md) defines the queue layout.
A mailbox submission requires both head/tail pairs equal and each index<1024.
The `0xffffffff` value therefore belongs to the power-state boundary.

The management `reboot -f` command was submitted only after these D0 reads.
The same VM geometry and NPU-host client remain the serving configuration.
