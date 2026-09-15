# uBPF and Linux eBPF conformance coverage

The full upstream suites have **not** passed through Polytime. The inventory
below distinguishes execution, encoding checks, known disagreements and work
that the current bytecode interface cannot run. A passing Cargo test command
must not be described as a passing full Linux or uBPF upstream suite.

## Pinned authorities

- [iovisor/ubpf](https://github.com/iovisor/ubpf/tree/508d5e4b6386318c2860ad84fb2e64e5903b7145/tests),
  commit `508d5e4b6386318c2860ad84fb2e64e5903b7145`.
- [Alan-Jowett/bpf_conformance](https://github.com/Alan-Jowett/bpf_conformance/tree/5ec6ba9e02fcecb568e617855578710d1fedad87),
  commit `5ec6ba9e02fcecb568e617855578710d1fedad87`.
- [Linux v7.0 selftests/bpf](https://github.com/torvalds/linux/tree/v7.0/tools/testing/selftests/bpf)
  is a separate suite. The conformance project uses Linux as an ISA authority;
  that does not make its corpus the Linux selftest suite.

Both pinned commits matched their upstream default branches when inspected on
2026-09-07. Source archives were downloaded over HTTPS without invoking Git.
All 48 existing root uBPF fixtures matched the pinned upstream bytes.

The Linux v7.0 source archive came from
`https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-7.0.tar.xz` with SHA-256
`bb7f6d80b387c757b7d14bb93028fcb90f793c5c0d367736ee815a100b3891f0`.

## What the tests exercise

| Corpus | Inventory | Polytime result |
| --- | ---: | --- |
| bpf_conformance positive | 313 | Every program executes and matches its full 64-bit `r0` |
| bpf_conformance raw negative | 45 | Rejected before uBPF execution; independently rejected by the live Linux verifier |
| bpf_conformance source negative | 15 | Assembler/data boundaries checked; Linux verifier checks its empty and verifier-negative programs; these are not 15 uBPF verifier tests |
| uBPF root `.data` | 48 | 41 execution results, six assembly/raw encoding comparisons, one refused reload; unload/reload is included in the 41 executions |
| uBPF helpers | 3 | All three execution results match |
| uBPF extensions | 2 | Both results match, including explicitly configured zero-result helper unwind |
| uBPF TCP port 80 and TCP SACK | 6 | All six packet cases execute and match |
| uBPF errors | 26 | 25 are refused at adoption or execution; one ISA revision disagreement remains |
| uBPF ELF loader | 21 | One linked and executed result matches; all 20 malformed/unresolved objects are refused by the Rust ELF linker |
| uBPF custom C/C++ API tests | 22 descriptions | Interpreter behavior from 14 scenarios is checked through Rust APIs; eight API scenarios and the JIT modes remain unimplemented |
| Linux v7.0 resource-free socket-filter verifier cases | 212 of 527 verifier definitions | All 127 acceptances and 85 rejections match the live kernel, including negative diagnostic sequences; all 127 accepted programs are test-run |
| The same Linux accepted cases on independent uBPF | 127 | All 127 results match, including the MAC-relative packet load in case 443 |
| Linux matched-VM `test_verifier` | 527 definitions, including privileged and unprivileged modes | 791 passed, zero skipped, zero failed |
| Linux matched-VM `test_tag` | 40,945 checks | All pass |
| Linux matched-VM `test_lru_map` | 26 scenarios | All pass |
| Linux matched-VM `test_maps` | Complete executable | `test_maps: OK, 0 SKIPPED` |
| Linux corrected-fixture VM `test_progs` | 698 top-level tests | 662 OK, 36 entirely skipped, zero failures; 6,104 passing subtests |
| Linux corrected-fixture VM `test_progs-no_alu32` | 698 top-level tests | 659 OK, 39 entirely skipped, zero failures; 6,035 passing subtests |
| Linux corrected-fixture VM `test_progs-cpuv4` | 698 top-level tests | 663 OK, 35 entirely skipped, zero failures; 6,117 passing subtests |
| Linux matched-VM `test_sockmap`, `test_tcpnotify_user` | Complete executables | Both exit successfully |
| Linux full `tools/testing/selftests/bpf` | Separate kernel suite | Incomplete: skipped generated, hardware and environment tests are not passes |

The uBPF `.data` inventory is 106 files: 48 root, 26 errors, 21 ELF, three
helpers, two extensions and six packet cases. The 37 nested non-ELF cases are
all retained in `fixtures/ubpf-nested.data`; none is silently omitted. The 21
ELF byte sequences are retained in `fixtures/ubpf-elf.data`. Of the
85 instruction fixtures, 84 meet the checked semantics and one disagreement
is explicitly asserted. Exact upstream diagnostic strings and the upstream
JIT/interpreter matrix are not checked by these Rust tests.

`Elf { bytes, entry, helpers, data }.link(&mut instructions)` now resolves
ELF64 little-endian relocatable BPF into a caller-owned instruction buffer,
which `UbpfMachine::adopt` validates and copies. Named entry placement fixes
both relocated and unrelocated local calls. Helper names resolve through an
explicit eBPF namespace. Data symbols require explicit guest addresses; native
host pointers are never inferred from ELF contents. Tests also execute
Clang-generated call/data relocations and reject every truncated prefix of the
upstream reordered-function object. The linker does not implement CO-RE,
Linux map creation, the upstream JIT, or safe-profile provenance tracking.

The 14 mapped custom scenarios cover invalid atomics, unknown instructions,
helper context identity despite overwritten arguments, dispatcher replacement,
six helper replacements, 256/16/zero-byte local frames, frame-pointer restore,
17-byte unaligned-frame rejection, unload/reload, and the named-entry ELF call.
Their instruction bytes come from
the pinned upstream input files, and the stack images and answers come from
its C++ assertions. This is a mapping of behavior to Rust; it does not expose
or certify ABI compatibility with the C functions. Constant blinding,
debugger callbacks, JIT output-buffer limits,
read-only bytecode toggling, and the four safe-profile scenarios remain absent.

Linux case 443, `ld_abs: check calling conv, r7`, executes with explicitly
lent packet storage and skb header origins. The independent runtime now
matches all 127 accepted corpus cases. The default and tracing suite summaries
are recorded separately in the current validation artifacts.
All 127 accepted Linux corpus cases and all 313 positive ISA fixtures are
executed again on this revision. The private-slot tests cover all ten
writable registers, full 64-bit values, sparse identities through `u16::MAX`,
undefined paths, recursion, overlapping call arguments, guest-memory
isolation, and packet pointer/proof lifetime.

The independent native arithmetic and atomic instructions retain all ten
R0..R9 channels. No scratch channel is reserved. Regression tests compare the
complete register file and memory across direct and selected emission,
including overlapping double-width destinations. Selected branch tables retain
all arms and relocate logical labels across variable native word counts.

The original six Cranelift Cargo entries execute through production allocation,
canonical linked data and a separately lent production stack window: 168 packet
cases pass per configuration. The six LLVM entries now emit and enter the
independent runtime, but only their 72 short-packet cases pass. The remaining
96 cases reach an `XLoad8U32O32` with a proven packet address above 32 bits and
are refused. The opcode registry declares that address width; this runtime does
not replace it with an implicit 64-bit read. The LLVM frontend must emit the
64-bit address opcode before these are successful native entry executions.

Current validation artifacts are under
`/mnt/build/connected-data-lake/ubpf-native-entry-validation`.

`errors/err-unknown-opcode.data` expects rejection of byte `0x06`. That encoding
is the Linux ISA v4 `JA32` instruction. This runtime implements it, including
its signed 32-bit immediate displacement, and executes this fixture to zero.
`nested.rs` asserts this exact disagreement list; it is not an upstream pass or
an ignored test. See the [Linux instruction set](https://docs.kernel.org/bpf/standardization/instruction-set.html#jump-instructions).

On Linux `7.0.0-30-generic`, the kernel tests also loaded, test-ran, attached and
detached the emitted XDP program on a temporary veth with `BPF_LINK_CREATE`.
They ran using passwordless `sudo`; a failed prerequisite fails these tests
instead of being counted as a skip.

The matched-VM runs use the unmodified Linux v7.0 kernel source, its BTF
and modules. The latest run adds the explicitly identified official selftest
fixture corrections below. The kernel was built with Clang 21 and pahole 1.31,
with BPF LSM active and unprivileged BPF enabled inside the guest. The VM
runs through `wasm-direct run --machine x86_64 --machine-executor qemu-system`
and `polytime-machine-qemu`. These are Linux kernel-authority results;
they do not certify the independent Rust uBPF runtime or Rust-to-XDP lowering.

The kernel, root filesystem, runners and logs are under
`/mnt/build/connected-data-lake/target/polyasm-linux-vm`. The matched kernel
is `build-clang21-pahole131/arch/x86/boot/bzImage`. Completed default results
are in `results-clang21-matched`; earlier variant results are in
`results-clang21-variants`. The latest complete default and variant runs are
in `results-root-full-corrected`, with exact counts and log paths in
`root-full-corrected-summary.json` and input hashes in
`root-full-corrected-inputs.json`.

The latest upstream summaries are `698/6104 PASSED, 70 SKIPPED, 0 FAILED`
for the default runner, `698/6035 PASSED, 75 SKIPPED, 0 FAILED` for
`no_alu32`, and `698/6117 PASSED, 57 SKIPPED, 0 FAILED` for `cpuv4`. Their
first numbers include entirely skipped top-level tests. Seven OK tests in
each variant also contain skipped subtests. None is a full-suite pass.

The two earlier full-run failures were `build_id/nofault-paged-out`. In an isolated guest,
the original 4 KiB-aligned `uprobe_multi` failed its first run and passed
its next nine runs. Rebuilding the same unmodified C source with 64 KiB
alignment produced the same first-failure, nine-success sequence. The
original test assertions and 4 KiB alignment are retained. Results are in
`results-build-id-diagnostic`; later successes do not erase the cold-run
failure. A subsequent isolated check reproduces ten failures after explicit
cache eviction, then validates the exact [official fixture fix
d820fa311482](https://github.com/torvalds/linux/commit/d820fa3114825c43a6a2f3d66d3d1029db811fe3)
with 270 passing build_id subtests across three boots and all three variants,
zero failures and zero skips. That fix checks residency and repeats page
retirement rather than assuming one successful `MADV_PAGEOUT` has finished.
The results are in
`/mnt/build/connected-data-lake/linux-build-id-cold/validation-summary.json`.
All three complete runners now pass their build_id subtests with that
fixture, as recorded in `results-root-full-corrected`.

Common module and userspace fixtures must also be available from the
`no_alu32` and `cpuv4` working directories. Relative links to those common
files preserve each variant's own BPF objects. All BPF objects use Clang 21
except `pyperf600`, whose unchanged source is built with Clang 18 for each
ISA variant to avoid Clang 21's out-of-range branch. `bpf_gotox` now uses
the official Clang 22.1.0 release: all 13 cpuv4 GOTOX subtests execute and
pass. The v2 and v3 compiler-feature exclusions remain explicit skips.
No loop bounds were changed.

The official `test_doc_build.sh` passes on a source-equipped host. The
official `test_bpftool_build.sh` also passes from a clean source tree after
installing the required development headers. That runner explicitly skips
its kernel-build cases without a configured kernel tree and two unsupported
OUTPUT cases; its zero exit status does not mean those cases executed.
Logs are `test_doc_build-host.log` and `test_bpftool_build-host-clean.log` in
the same `/mnt/build` directory. A separate configured-tree run built the
first kbuild case, but its out-of-tree case rejects the configured source
tree as dirty. Exported `TMPDIR` also exposes a script temporary-path bug.
That failing run was stopped and is recorded in
`root-bpftool-configured-build.json`. The missing out-of-tree command then
passes against a clean source tree and a separately configured output tree,
producing an executable bpftool. Its evidence is
`root-bpftool-kbuild-out.json`; this does not turn the failing shell-script
invocation into a pass.

The environment checks now execute successfully after adding `nft`,
`fsverity` and ext4 verity to a separate guest: `xdp_flowtable`, `fs_kfuncs`
and `verify_pkcs7_sig` report `3/8 PASSED, 0 SKIPPED, 0 FAILED`.
The extended `test_cpp` executable exits zero with only `DONE!` and no
failure diagnostics. These results are in `results-reg-bounds-corrected`.
Those checks now also pass in all three complete corrected-fixture runs.
The standalone `test_bpftool.sh`, `test_xdp_features.sh` and `test_cpp`
complete successfully. `test_lirc_mode2.sh`, `test_xdping.sh` and
`test_xsk.sh` fail in that run and are not counted as passes. The first
two now pass in `root-script-fixtures/results`: the exact [official IR
fixture fix d5e5745f8a1d](https://github.com/torvalds/linux/commit/d5e5745f8a1dfd0d026fe36eb1265268bce4988c)
keeps pulses below the loopback driver's 50 ms limit; iputils ping supplies
the one-based ICMP sequence expected by the unchanged XDP ping test. All
six XDP ping client/server configurations pass. With 256 huge pages reserved
at boot, AF_XDP reports 64 passes, one failure and seven capability skips in
each of its SOFTIRQ and BUSY-POLL modes. The remaining failure is
`DRV XDP_ADJUST_TAIL_GROW`; exact packet diagnostics remain in the same
results directory.

A subsequent complete `test_xsk.sh` run passes 65 cases in each mode with
zero failures and seven skips. It uses two local fixture corrections: the
appended payload word retains its packet number, and the unchanged four-byte
growth request starts with a 124-byte packet so veth's aligned skb allocation
has four bytes available. All traffic assertions and the case inventory are
retained. This is a corrected-fixture result, not an unmodified upstream pass.
The kernel is unchanged. Exact commands, source hashes and results are in
`root-xsk-range-fixture/validation-summary.json`; the corrected sources are
also in `root-reg-bounds-source`. The earlier complete `test_progs` runner
binaries retain their recorded inputs and have not been rebuilt for this
standalone fixture correction.

Generated register-bounds tests require the upstream `SLOW_TESTS=1`
environment setting. Enabling them reproduces the official test-model bug
fixed by [Linux commit 2fefa9c81a](https://git.zx2c4.com/wireguard-linux/commit/?id=2fefa9c81a25534464911447d51ddb44b04a8e5b):
the kernel correctly narrows a value whose 32-bit and 64-bit ranges overlap
at one point, but the old test model expects a wider interval. The baseline
failure logs and interruption record are in `results-slow-reg-bounds`.
The exact upstream correction, including its additional regression cases,
is applied only to `root-reg-bounds-source`; the original source remains
available. All three corrected runners build. Applying that correction alone still
fails; those logs remain in `results-reg-bounds-corrected`. The prerequisite
[official log-parser correction 400ff899c336](https://github.com/torvalds/linux/commit/400ff899c336c24bf4d34479f98cef2fd2d3482a)
selects actual verifier state lines. The build containing both changes is
recorded in `root-reg-bounds-official-pair-build.log`, with separate results
in `results-reg-bounds-official-pair`. Precision mismatches still occur with
both official changes against this v7.0 kernel. A focused isolated VM
comparison also tested a separate diagnostic model using the u32 interval's
known-bit envelope: original, official-pair and diagnostic runs still fail.
The diagnostic is not used by the full-suite runners. Logs are in
`root-reg-bounds-envelope/results`; they retain the exact comparisons and
verifier states. These are unresolved failures; neither build success nor
partial generated-case progress is a full-suite pass.

The original guest has `CONFIG_BPF_JIT_ALWAYS_ON=y`. Its `test_kmod.sh`
prints a JIT=0 label even though the preceding sysctl write is rejected.
That run cannot establish interpreter-mode coverage. A matching kernel with
`CONFIG_BPF_JIT_ALWAYS_ON=n` is now running the unchanged module script
with actual sysctl readback. Its interpreter, JIT harden=0 and JIT harden=1
modes each pass all 1,053 `test_bpf`, ten tail-call and two skb scenarios;
the interpreter reports zero jited programs. JIT harden=2 remains in
progress. Evidence is under
`/mnt/build/connected-data-lake/linux-interpreter-kernel`; a successful
shell exit alone does not establish the four-mode matrix.

## Custom API and JIT boundary

The missing custom API scenarios are now mapped individually. These are
capability gaps, not ignored Cargo tests:

| Upstream description suffix | Independent VM requirement still absent |
| --- | --- |
| `constant_blinding` | Native JIT code, independently randomized constants, and its enable/disable control |
| `debug_function` | A before-instruction state callback with register and stack snapshots |
| `jit_buffer_too_small` | Native JIT output and a caller-specified output limit |
| `readonly_bytecode` | OS page protection and its three tested toggle transitions; an immutable Rust slice alone is not this API |
| `safe_profile_compile_rejection` | Load-time profile state and an actual JIT request that rejects the safe profile |
| `safe_profile_helpers` | Helper result provenance, registered region kinds and validation before dispatch |
| `safe_profile_pointer_arithmetic` | Register provenance and same-region pointer subtraction rules |
| `safe_profile_spills_and_local_calls` | Full-width spill tags, partial-write invalidation and caller-saved reclassification |

The unaligned-frame scenario now rejects `frame_bytes: 17` before publishing
instructions or records. The existing zero-, 16- and 256-byte frame scenarios
continue to execute. This exercises the upstream load-time alignment rule
through the Rust options API; it does not provide the C stack-calculator ABI.

The crate has no native compilation API or native code storage. Its
`Environment::enter` fetches and interprets eBPF words. Consequently no part
of the upstream native JIT/register-offset matrix is an independent-VM pass.
Implementing that lane requires the approved opcode/frontend/machine stages;
calling the upstream C JIT would not implement this runtime.

A separate authority build of the pinned, unchanged C implementation ran all
22 custom executables plus four CMake ELF/map interpreter/JIT cases: **26
passed, zero skipped**. It is not linked into the Rust VM. The unchanged
upstream Python data runners were also exercised on x86-64 with that binary:

| Authority runner | Passed fixture descriptions | Explicit skips | Failures | Started VM processes |
| --- | ---: | ---: | ---: | ---: |
| `test_vm` | 57 | 27 | 22 | 60 |
| `test_jit` | 50 | 31 | 25 | 911 |

These runs expose upstream inconsistencies rather than certify the full
upstream suite. Nineteen failures in each runner occur before execution:
`asm_parser.py` omits the signed-divide, signed-remainder and sign-extending
load spellings implemented by its assembler. Two negative descriptions carry
both a rejection and a success result; the runner requires both. The `0x06`
ISA disagreement above is the remaining interpreter failure. The JIT runner
additionally disagrees on `call-local-tail-jump` and
`extensions/call_local_use_stack`; `factorial` does not return at register
offset eight. A two-second process deadline records that hang as a failure.
The runner stops a failing fixture at its first failing offset, so 911 is an
executed-process count, not a complete 20-offset matrix. Its 31 explicit skips
include the six encoding-only fixtures, 21 ELF descriptions, and four cases
whose own metadata disables JIT. The Python 3 Nose skip import and `thread`
module name were adapted without changing parser or test expectations.

## Fixture normalization

`fixtures/ubpf-nested.data` was produced with the pinned upstream
`test_framework/testdata.py` reader and `ubpf.assembler.assemble`, using the
upstream-required Python 3 compatible `javawizard/parcon` parser. External
assembly and packet-memory references were resolved by that reader. Raw
sections were encoded as little-endian 64-bit instruction words. Consecutive
identical words use `hexword*decimal_count`, preserving the full 65,537-word
oversize case without duplicating its text. The corpus retains upstream paths,
result values and initial memory. The upstream Apache-2.0 license is included
as `fixtures/UBPF-LICENSE.txt`.

The ELF fixtures use upstream `test_framework/test_elf.py::generate_elf` and
its template without changes. On Python 3.12 the unused Nose skip import was
mapped to `unittest.SkipTest`, and the parser's old `thread` import was mapped
to `_thread`; neither shim changes generated ELF bytes. The reordered-call
ELF follows `custom_tests/srcs/ubpf_test_elf_unrelocated_local_call.cc` exactly.
The relocation fixtures are stored as C/assembly source and compiled into a
temporary directory by the tests using `clang-18` (override with `BPF_CLANG`).
`ubpf-unrelocated-call.s` preserves the four instructions and unrelocated
local call of the upstream object. `relocations.c` contains:

```c
volatile unsigned value = 11;
__attribute__((noinline)) unsigned twice(unsigned input) { return input * 2; }
__attribute__((section("program"))) unsigned entry(void) { return twice(value); }
```

The Linux corpus is produced from the upstream `test_verifier.c` C initializer
using its own instruction macros and `probe_filter_length`. Selection is
structural: socket-filter program type, no map/BTF/function fixups, no generated
instructions, and no attach type. All 212 matching definitions are retained in
`polytime-machine-ebpf/tests/fixtures/linux7-verifier.data`. The fixture stores
original index, name, result, flags, expected log, packet input, and instruction
bytes. Its Linux GPL-2.0-only notice is retained beside the corpus. The uBPF
judge supplies `__sk_buff.len` after Ethernet-header removal, a deterministic
`get_prandom_u32` dispatcher, and a separately bound packet context with its
original MAC and data origins.

## Reproduction

```text
cargo test -p polytime-machine-ebpf -p polytime-machine-ubpf --tests
```

The adoption checks validate instruction words, wide-constant continuations,
register encodings, local subprogram boundaries and direct unconditional
self-jumps. They do not prove general loop termination or Linux pointer types.
Plugin and Guard retain their existing responsibilities.
