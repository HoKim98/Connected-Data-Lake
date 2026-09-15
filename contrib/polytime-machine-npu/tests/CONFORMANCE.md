# Execution evidence

Validated on 2026-09-14. This is a partial backend, not a completed native NPU
compiler or inference implementation.

| Boundary | Result |
| --- | --- |
| NPU `--all-features` integration tests on the host | 19 passed, none ignored |
| NPU `--no-default-features` in Linux/QEMU TCG | 13 passed, none ignored |
| NPU `--all-features` in Linux/QEMU TCG | 19 passed, none ignored |
| Relevant `wasm-direct-core` mmap tests, host and Linux/QEMU | 2 passed in each environment |
| `wasm32-unknown-unknown`, no default features | Build passed |
| NPU Clippy, all features/targets, `--no-deps -- -D warnings` | Passed |
| Recovered TUC control words and TensorLoop descriptors | C layout oracle and 2 Rust tests passed |
| Isolated vendor mode-conversion machine-code fragment | 346 input cases agree with recovered formula |
| Native Furiosa tensor arithmetic instruction emission | Not implemented |
| VM inference using emitted Furiosa instructions | Not demonstrated |
| Physical-device execution | Not demonstrated |

`hack/polytime/furiosa-npu/validate-npu-vm.py` reproduces the guest checks, including the
core mmap regression tests. The success marker is printed by the guest only
after all harnesses return success. Zero-test harnesses correspond to
feature-gated targets; the positive counts above exclude them.

The mapped-file tests exercise the driver's ring layout and protocol. They
do not model the tensor engines or execute inference. The image oracle is an
independent comparison with a public serializer/parser, not a native-code
oracle. See `reference/README.md` for its source revision and reproduction.

Dependency-wide Clippy includes 198 diagnostics in the existing
`wasm-direct-core` dependency and its generated code. The scoped NPU command
passes; this does not assert that dependency-wide Clippy is clean.
The entire workspace validation suite was not run for this partial backend.

Additional source inspection used the official RNGD DKMS package
`furiosa-driver-rngd_2025.3.0-4_amd64_b0bd88fcd70d9f8999307f48571b3392.deb`,
SHA256 `8db9a339f6267ecc241b1ffe3ceb78047ed71d646b22134a32acca2d1ee330bd`,
from the Furiosa official APT repository's `pool/noble/` directory. Its
`npu_pdma_uapi.h` confirms the scatter descriptor and pageable URING_CMD
layouts. It is an older driver than the pinned runtime ABI; it is not used
as evidence that newer completion mappings or dma-buf commands work on that
driver release. No vendor compiler or lowering binary is invoked by the
current implementation or validation commands.

## Instruction-emulation availability audit

The 2026-09-14 follow-up inspected the public APT indices for `focal` and
`warboy-focal`: neither lists `furiosa-libhal-sim` or `furiosa-libnpu-sim`.
The corresponding `focal-nightly` and `warboy-focal-nightly` indices return
HTTP 404. The historical simulator packages are mentioned in the vendor's
[Warboy installation discussion](https://forums.furiosa.ai/t/furiosaai-warboy/35),
but that does not establish current public availability or their bytecode API.
The historical `archive.furiosa.ai/ubuntu` restricted indices for `focal` and
`focal-nightly` both returned HTTP 401 without credentials. The vendor's
[0.9 installation guide](https://developer.furiosa.ai/docs/v0.9.0/en/software/installation.html)
documents authentication for that archive. No authenticated access was attempted.

The installed `qemu-system-x86_64 -device help` has no Furiosa/Warboy/RNGD
device. The examined public `furiosa-opt-std` NPU backend loads FOPT images
through `furiosa-opt-rt`; its CPU backend operates on host tensors. Neither
provides an independent decoder/executor for emitted native tensor bytes.
These findings close the checked execution paths, not every possible source
of an ISA specification. Native emission and VM inference remain unverified.

## Recovered controller encodings

[The reverse-engineering report](../REVERSE_ENGINEERING.md) identifies the
release archive, exact extraction offsets, field layouts and independent C
oracle for the TUC additions. Host and guest suites include these two tests.
The QEMU run uses Linux `7.0.0-31-generic` and finishes with
`POLYTIME_NPU_VM_ALL_TESTS_PASSED` followed by guest power-off.
These tests validate emitted controller bytes, not tensor inference.

The register-file write-row encoder adds one test for the recovered native
argument layout, all field overflow boundaries and reserved bits. Its mixed
input word is also checked by the C bitfield oracle. Static analysis output
is pinned in `reference/rngd-static-analysis.json`; its inference-verification
flag remains false.

Two vector-predicate tests cover all five target layouts, preservation of
unrelated mode bits and transactional rejection of out-of-range fields. The
C oracle separately verifies the combined mixed-input word. These checks
do not establish arithmetic-mode semantics or hardware inference.

## Available native execution targets

The host exposes no PCI function with Furiosa vendor ID `0x1ed2`, no
`/sys/class/rngd_mgmt` or `/sys/class/npu_mgmt`, and no `npu*`/`rngd*` device
nodes. The installed QEMU device list has no Furiosa, Warboy or RNGD model.
Consequently the current Linux guest suite cannot perform NPU passthrough
or tensor-device emulation.

The public [Furiosa Unicorn fork](https://github.com/furiosa-ai/unicorn/tree/d568885d64c89db5b9a722f0c1bef05aa92f84ca)
and [Spike fork](https://github.com/furiosa-ai/riscv-isa-sim/tree/6fc3463587c8ec52eb00bd1817c6c9e21f9fa1ab)
were also checked as possible instruction-execution targets. Their complete
recursive API trees contain 1,153 and 1,452 entries respectively, with no
paths naming Furiosa, Warboy, RNGD, Renegade or tensor engines. Unicorn's
examined master has zero commits ahead of upstream master (241 behind).
This rules out an added device model on that examined Unicorn branch; it
does not claim to audit every historical branch or binary package. Neither
fork supplies a demonstrated decoder for this crate's native tensor bytes.

The remaining native execution requirement is unsatisfied. Host-tensor
execution, standalone field-layout tests and CPU-core virtualization cannot
serve as evidence of emitted RNGD tensor instruction inference.

The isolated mode-fragment check runs x86-64 instructions from the pinned
release inside Unicorn. It does not invoke a compiler pipeline or execute
RNGD tensor instructions. Its 346 cases are separate from the Rust/QEMU
harness counts. See `../REVERSE_ENGINEERING.md` for isolation, reproduction
and interpretation limits.

## Fixed-point cluster sources

`fixed_point_cluster_sources_preserve_reserved_bits` checks the five
recovered source fields with distinct selections and then Hang selections.
The independent C oracle agrees on the mixed word. The test passes in both
NPU feature configurations in the Linux QEMU guest. Separately,
`reference/rngd-fxp-sources.json` records 960 isolated official x86 decoder
checks, covering every nonselected input bit for valid source codes. This
is packed configuration validation, not NPU execution or inference.

`fixed_point_add_modes_preserve_predicates` checks the four named add/subtract
and saturation mode codes without changing predicate or reserved fields.
The isolated official lowering fragment also passes all four valid flag
combinations; the existing converter check covers their mode-tag-9 values.
These verify encoding, not execution of fixed-point arithmetic.

`fixed_point_multiply_modes_preserve_predicates` checks the named fixed-point
and integer multiply codes. Two isolated official lowering checks agree,
and the test runs in both Linux guest configurations. Fixed-point scaling
and hardware multiplication are outside this encoding test's coverage.

`fixed_point_shift_modes_preserve_predicates` checks both left-shift modes
and all three right-shift modes. Five isolated official lowering cases
agree on payload, mode tag and unit tag. The guest test checks encoding;
it does not establish numerical rounding ties or execute NPU shifts.
