# GPT module pair in one live boot

Original7 + SDK3 reached model readiness at20:50:17UTC after four guest PCI resets within the existing VM boot.
It loaded60.8GiB of parameters in18.05817s and preserved MemTotal107107116KiB.
Root keeps the same Linux7/Q35/IRQsplit/64CPU/104GiB/four-card VM while replacing the kernel module.
SDK2026.3.0, original legacy297 FXB946838734B, checkpoint, tokenizer, client and request remain fixed.
The fixed105-request capture is in [driver results](GOAL_STATUS_20260930.md).
Root's separate boots reported MemTotal107107140 and107107116KiB; their24KiB difference equals six4KiB pages.
The existing comparison reads the complete guest configuration, including MemTotal, in `bench-official-driver-105.py:85..117,459`.

## Actual transition and first initialization boundary

At20:42UTC, serverPID565 exited through graceful TERM and module use reached0.
Guest PCI01:00.0 through04:00.0 each had eight CONTROL0x030023a8/START0 channels.
Root consumed each HOST low16 latch through W1C:0xff→0 on all four cards.
Root removed R7 and inserted original7; MemTotal remained107107116KiB.
Original module srcversion: `9A99A27489A10389692A9F7`.
PID1129 restarted SDK3 and exited during initialization with result−5; this attempt supplied0 timed samples.
The timeout occurred at NPU3/ch0 andNPU2/ch3 after1000ms, STATUS0/START1/CONTROL030023a9 with HOST end1.
After exit, four cards read HOST0/LOCAL40000000 and eight START0/STATUS1 channels per card.
[BAR access](BAR_PDMA_ACCESS.md) supplies the resource0 offset0x40000000+0x18c and quiescent W1C procedure.

Guest module transition, with graceful server exit/module use0 and idle HOST W1C completed before removal:
```sh
kill -TERM 565
/bin/busybox rmmod furiosa_rngd
/bin/busybox insmod /hostroot/mnt/build/polytime-goal2-gpt/official-module-7.0.0-30/furiosa_rngd.ko
```

## Successful guest preparation and serving

Root wrote1 to the four guest reset files with each current reset_method `flr bus`.
All four operations succeeded; idle HOST W1C0→0 and all eight channels START0 followed.
Per-function guest command, repeated for01:00.0,02:00.0,03:00.0,04:00.0:
```sh
printf '1\n' > /sys/bus/pci/devices/0000:01:00.0/reset
```
Root then launched the exact SDK3 command as PID1632 with the same offline HF/Transformers and Harmony cache environment:
```sh
chroot /hostroot /mnt/build/venvs/furiosa-llm-2026.3.0/bin/furiosa-llm serve /mnt/build/models/furiosa-ai/gpt-oss-120b --fxb /mnt/build/polytime-stage2-own-gpt-fxb-vm/model.fxb --served-model-name furiosa-ai/gpt-oss-120b --host 0.0.0.0 --port 8000 --no-enable-jit-compilation
```
At20:51:00UTC the existing record-vm-identity command recorded bootID `fe04dfe3-835b-4d19-8bdf-982c90b9e403` and MemTotal107107116KiB.
Both NPU-host captures completed105/105 HTTP200 with the same16 output tokens and full top5 values.
The existing comparison exited0 with matching VM/client/server/request-body identities.
[Driver results](GOAL_STATUS_20260930.md) records official mean341.52988308ms and R7 mean349.90461984ms from100 warmed samples each.
The original init process stays alive in its token-stop loop during this manual server transition.
Final shutdown ends the active manual server, then creates `trace/token-stop` for init's VM shutdown.

## Observed reset scopes

Host resets at20:12:58..20:13:00UTC used default `flr bus`; the later20:17:50 reading retained HOST0xfc and all START0.
Host quiescent HOST W1Cfc→0 at20:18:50 preceded a successful separate-VM originalSDK3 capture.
The live guest sequence above combined PCI reset, HOST0→0 and SDK3 restart, followed by model readiness.
These observations close each whole preparation sequence; the remaining PLDA/firmware reset-domain assignment stays a source-analysis question.
The physical scopes and callback fields are in [PCI reset scope](PCI_RESET_SCOPE.md); bus-only writes in the current work remain0.

## Managed RAM boundary

## R9 handoff in the same boot
