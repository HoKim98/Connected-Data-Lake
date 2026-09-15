# RNGD FOPT ABI reference

`rngd-image.hex` was generated and parsed by the public `furiosa-opt-abi`
serializer at revision `9b9cf0fdc78df00cdc430eae725a5ad9084a735e`.
`image-oracle.rs` records the exact independent comparison. It is a standalone
program, not an integration-test target. Its dependencies are the local
`polytime-machine-npu` crate and `furiosa-opt-abi` from that revision's
`furiosa-opt-rt/abi` directory. Neither Weaver nor the NPU lowering/compiler
library is involved. Task contents are ASCII test data, not NPU instructions.

Reference: https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/abi/src/image.rs
