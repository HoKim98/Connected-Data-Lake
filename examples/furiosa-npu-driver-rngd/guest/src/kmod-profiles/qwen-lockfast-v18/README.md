# Qwen lockfast v18 kernel module profile

This profile starts from the measured Qwen v4a source snapshot and adds an
uncontended CAS return to `pe::take_lock` before its deadline clock read. The
module SHA-256 is `7941b3dba28cc669e718eb4efe773d4742a3544c3f68d8f99414f37af6b82513`.

`profile-source-sha256.txt` verifies the complete source snapshot. The
`module/sources.manifest` digest is embedded in `module/stamp.S`, and
`module/wdcshim.sources` records the included object provenance. Linux
`7.0.0-30-generic` and the matching Rust 1.91 toolchain build this module.
Set `KDIR`, `RUSTC`, and compiler `LD_LIBRARY_PATH`, then run `./build.sh`.

The built binary and VM stage manifest reside in
`../../../../evidence/qwen-lockfast-v18-20260926/`.
