# GPT 7.0 v4 module source profile

This directory preserves the exact source bytes for measured module SHA-256
`adc8b73b796a3edc2de1ded75a534c9623117daa018338ec3d271281c869827a`.
The measured Linux kernel release is `7.0.0-30-generic`. Kbuild used the
kernel-compatible Rust 1.91 compiler. Set `KDIR`, `RUSTC`, and its compiler
`LD_LIBRARY_PATH`, then run `./build.sh`.

`profile-source-sha256.txt` verifies the snapshot. `build-metadata-sha256.txt`
verifies Kbuild metadata for the linked own freestanding object. `sources.manifest` and
`stamp.S` retain the embedded source digest. `wdcshim.sources` records the own
freestanding object provenance. The measured binary resides in
`../../../../evidence/stage1-selected-20260926/gpt-host70-v4/furiosa_rngd.ko`.
