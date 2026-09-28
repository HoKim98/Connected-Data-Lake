# Qwen v4a kernel module profile

This profile preserves the source snapshot for the measured Qwen module,
SHA-256 `fab9e70d0b6819b78e9066f5e50d9e990a558f3e269601472af271da7a16b4cd`.
It targets Linux `7.0.0-30-generic` with the kernel-compatible Rust 1.91
compiler. `module/pe.rs` uses the 1 ms PE deadline scan. `module/transfer.rs`
uses 32 MiB SG DMA and a 1 ms completion spin window.

`profile-source-sha256.txt` verifies the complete module source snapshot.
`module/sources.manifest` and `module/stamp.S` preserve the source digest
embedded in the measured module. `module/wdcshim.sources` records the source
provenance for the included `wdcshim.o` object.

Set `KDIR` to the prepared Linux 7.0.0-30 build tree, `RUSTC` to its Rust 1.91
compiler, and `LD_LIBRARY_PATH` to that compiler's shared library directories.
Run `./build.sh` from this profile. The script verifies the source snapshot,
builds `module/furiosa_rngd.ko`, and prints its SHA-256. The measured binary
resides in `../../../../evidence/stage1-own-driver-selected-20260926/qwen-v4a/furiosa_rngd.ko`.
