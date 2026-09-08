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
| The same Linux accepted cases on independent uBPF | 127 | 126 results match; case 443 requires the Linux `LD_ABS` packet context and is explicitly refused |
| Linux native `test_verifier` executable | 527 definitions | 527 privileged outcomes pass; 264 unprivileged cases are skipped by the upstream runner because unprivileged BPF is disabled |
| Linux native `test_tag` executable | 40,945 checks | All pass against the running Linux kernel |
| Linux native `test_lru_map` executable | 26 scenarios | All pass against the running Linux kernel |
| Linux native `test_maps` executable | Complete executable | `test_maps: OK, 0 SKIPPED` against the running Linux kernel |
| Linux native `test_progs` executable | 698 top-level tests | 550 OK, 59 OK with subtest skips, 35 entirely skipped, 54 failed; 5,318 passing subtests and 608 skips in the upstream summary |
| Linux full `tools/testing/selftests/bpf` | Separate kernel suite | Not complete: the other executables and unavailable test environments remain outside these results |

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

Linux case 443, `ld_abs: check calling conv, r7`, uses a packet load relative
to the skb MAC header. The independent VM currently owns a linear address
space, without Linux skb header metadata. The test asserts this specific
remaining adoption refusal; it is not counted as a passing uBPF execution.

`errors/err-unknown-opcode.data` expects rejection of byte `0x06`. That encoding
is the Linux ISA v4 `JA32` instruction. This runtime implements it, including
its signed 32-bit immediate displacement, and executes this fixture to zero.
`nested.rs` asserts this exact disagreement list; it is not an upstream pass or
an ignored test. See the [Linux instruction set](https://docs.kernel.org/bpf/standardization/instruction-set.html#jump-instructions).

On Linux `7.0.0-30-generic`, the kernel tests also loaded, test-ran, attached and
detached the emitted XDP program on a temporary veth with `BPF_LINK_CREATE`.
They ran using passwordless `sudo`; a failed prerequisite fails these tests
instead of being counted as a skip.

The native Linux executables above are kernel-authority runs, not executions
through the independent Rust VM. `test_verifier` initially exposed 13 missing
test-module BTF failures. Building `bpf_testmod.ko` against the running kernel
headers, generating split BTF against `/sys/kernel/btf/vmlinux`, and resolving
its BTF IDs removed all 13 failures. The upstream runner unloaded its test
module at completion. The host's unprivileged-BPF policy was not changed.
The `arena_atomics.c` include failure came from an inherited `C_INCLUDE_PATH`
containing the current directory. Clang classified the explicitly included
selftest directory as a system directory and searched it after the UAPI
directory, selecting the kernel-internal `filter.h`. Unsetting
`C_INCLUDE_PATH`, `CPLUS_INCLUDE_PATH` and `CPATH` fixes that failure.

`test_maps` builds and passes after restricting that runner's BPF source
dependencies to the six objects its tests actually use:
`map_percpu_stats`, `sockmap_parse_prog`, `sockmap_verdict_prog`,
`sockmap_tcp_msg_prog`, `test_map_in_map`, and `test_map_in_map_invalid`.
All eight `map_tests/*.c` translation units and the complete `test_maps.c`
remain included. The upstream common runner rule otherwise makes `test_maps`
depend on every unrelated `test_progs` BPF program and skeleton.

The broader `test_progs` executable completed on 2026-09-07 at 23:36 UTC.
Its summary is `644/5318 PASSED, 608 SKIPPED, 54 FAILED`. The first number
includes 35 entirely skipped top-level tests: 550 top-level tests passed
without skips, 59 passed with subtest skips, and 54 failed. It is therefore
not a result of 644 fully executed passing tests. The logs and structured
summary are `/tmp/polytime-linux7-test_progs-serial.log` and
`/tmp/polytime-linux7-test_progs-serial-summary.json`.

Remaining failures include CO-RE access to the absent `sched_domain.span`
member, missing or incompatible kfunc declarations, inactive BPF LSM hooks,
missing module and livepatch fixtures, JIT/verifier differences, and PMU/stack
sampling failures. This host's unprivileged-BPF policy accounts for 523
`@unpriv` skip lines; other skips include long register-bounds tests and
architecture or compiler conditions. The host policy was not changed.
Building the kernel, exported BTF, modules and selftests from the same source
and configuration in a dedicated guest remains necessary. The current
QEMU smoke-test kernel is a distribution kernel and does not establish that
matched environment. These are Linux kernel-authority results, not independent
Rust uBPF execution results.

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
The additional `relocations.o` was compiled with Clang 18.1.3 from:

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
judge supplies `__sk_buff.len` after Ethernet-header removal and a deterministic
`get_prandom_u32` dispatcher; it does not reinterpret that memory as a packet.

## Reproduction

```text
cargo test -p polytime-machine-ebpf -p polytime-machine-ubpf --tests
```

The adoption checks validate instruction words, wide-constant continuations,
register encodings, local subprogram boundaries and direct unconditional
self-jumps. They do not prove general loop termination or Linux pointer types.
Plugin and Guard retain their existing responsibilities.
