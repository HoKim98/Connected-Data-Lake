# Qwen idle-scan v19 kernel module profile

This profile starts from measured Qwen v4a source. The PE worker scans the
256 pending slots on its 1 ms deadline tick while `outstanding > 0`. This
preserves the original CQ polling and deadline schedule. The module SHA-256 is
`13dd4d263749fc4b07d19686ed94e3aefa093d454e84c576531bd152433b0a9c`.

`profile-source-sha256.txt` verifies the full snapshot. The source digest in
`module/sources.manifest` is embedded in `module/stamp.S`. Linux
`7.0.0-30-generic` and the matching Rust 1.91 toolchain build the module.
Set `KDIR`, `RUSTC`, and compiler `LD_LIBRARY_PATH`, then run `./build.sh`.

The binary and VM stage manifest reside in
`../../../../evidence/qwen-idlescan-v19-20260926/`.
