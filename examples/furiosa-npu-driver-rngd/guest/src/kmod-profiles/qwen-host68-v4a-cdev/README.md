# Qwen 6.8 v4a cdev module source profile

This directory preserves the exact source bytes for measured module SHA-256
`bb119814ec8cfc365a3a5e5bca91aff72c3ab6693ee47a7935a6d820e498f98e`.
The measured Linux kernel release is `6.8.0-136-generic`. Kbuild compiled Rust
with `/usr/bin/rustc` through the included `rustc175-compat.sh`, plus GCC 13.
The original build tree is
`/mnt/build/polytime-npu-work/driver-latency-host-6.8/sysroot/usr/src/linux-headers-6.8.0-136-generic`.

Set `KDIR` to the matching prepared kernel build tree and run `./build.sh`.
`profile-source-sha256.txt` verifies every copied input. `wdcshim.o` is the
own freestanding-driver object; `wdcshim.sources` records its source inputs.
`stamp.S` retains the source digest embedded in the measured binary. The
historical digest was inherited from the initial 6.8 port; this profile's
per-file hashes identify the selected v4a cdev source exactly.
The measured binary resides in
`../../../../evidence/stage1-selected-20260926/qwen-host68-v4a-cdev/furiosa_rngd.ko`.
