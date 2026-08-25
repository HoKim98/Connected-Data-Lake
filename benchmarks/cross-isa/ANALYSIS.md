# Cross-ISA execution matrix — analysis

Interpretation of [`RESULTS.md`](RESULTS.md). Every figure cited here appears
there with its origin.

## The question

Does one `.poly` bytecode file run, unchanged and identically, on three
instruction-set architectures and two engines — and what does the timing
matrix say once it does?

The two halves have very different evidential weight, and conflating them is
the main risk this benchmark carries. The portability half is strong. The
timing half is weak on two of the three ISAs by the harness's own admission,
and inconclusive on the third for reasons given below.

## What the numbers say

### Portability

All 60 executions produced the byte-exact oracle `Hello, PolyASM!\n`. All
three reports bound the same module digest and the same artifact identity —
same device, same inode, same 718 bytes. `verify --negative-controls` exited
0, meaning the report format rejected all eight per-report forgeries and both
aggregate forgeries.

This is the load-bearing result and it is clean: **one bytecode file, three
ISAs, two engines each, identical output, identity-bound end to end.**

### Timing, native x86-64

The engine labelled `high-performance` (`ebpf`) is **slower** than the engine
labelled `portable-baseline` (`interpreter`) — 1.600× in one order, 1.505× in
the other.

That is not a contradiction; it is what a process-level measurement of a
trivial program should show. The measurement times the whole `polytime run`
process, and the artifact is a hello-world that prints one line. The eBPF lane
must compile before it executes; the interpreter must not. On a workload this
small the compilation is the entire cost, so the lane that compiles loses. The
same lane on a workload that runs long enough to amortize compilation would be
expected to win, and nothing here measures that.

### Timing, emulated ISAs

Both emulated arms carry the harness's own `emulated-comparative-only` label.
The engine gap widens sharply under emulation — 5.00× and 4.98× on AArch64,
4.95× and 4.93× on RISC-V 64, against 1.60× and 1.51× natively.

The widening is consistent with the compile-cost explanation. `qemu-user`
translates guest instructions; code-generation work is instruction-dense and
branch-heavy, so it emulates worse than an interpreter dispatch loop. The
emulation-cost table shows exactly this asymmetry: the `ebpf` lane costs 93×
to 120× native under emulation while the `interpreter` lane costs 30× to 36×.
The emulator penalizes the two engines differently, which is precisely why the
emulated timings cannot be read as ISA performance.

### Order sensitivity

On the emulated arms the effect of engine order is within ±2.7 % on every
cell — process-level measurement under emulation is stable because the
emulator dominates. Natively it is not: the `ebpf` lane is 7.1 % faster when
it runs second and the interpreter 1.2 % faster. With five samples per cell
and no warmups, that is the expected size of page-cache and CPU-frequency
effects on a sub-millisecond process, not a finding about engines.

## What this establishes

**Portability of one artifact across three ISAs.** The same 718 bytes, digest-
bound, executed by three separately compiled runners on three instruction
sets, through two different engines each, produced the same output every time.
Nothing was recompiled per ISA; the runner was, the artifact was not.

**A report format that resists forgery.** The negative controls are not
decoration. Every one of the ten mutations the verifier applies — extra key,
duplicated row, forged engine identity, zero-length interval, boolean row
index, incremented median, zeroed digest, incremented runner size,
incremented qemu size, incremented artifact size — must be rejected, and all
were. Numbers in this directory therefore cannot have been edited into the
reports after the fact without the verifier catching it.

## What this does not establish

**No native performance claim on AArch64 or RISC-V 64.** The harness stamps
`emulated-comparative-only` on both, and that label is correct. `qemu-user`
wall-clock time measures the emulator. A cross-ISA performance claim needs the
same timed body and the same paired sampling on real AArch64 and RISC-V 64
hardware; this matrix is portability evidence on those two ISAs and nothing
more.

**No engine performance claim on any ISA, including x86-64.** Three separate
reasons, each sufficient:

- *The timed region is the whole process.* Startup, dynamic linking, artifact
  load, decode, engine setup, execution and teardown are all inside it. For a
  sub-millisecond process running a hello-world, execution is a minority of
  the total.
- *There are no warmups.* The harness performs none. The first execution of
  each order pays cold page-cache costs that later ones do not, and with five
  pairs per cell that first execution has 20 % weight.
- *The workload is a single print.* It cannot distinguish engines that differ
  in per-instruction cost, because there are almost no instructions.

The native numbers are honest measurements of the wrong quantity for an engine
comparison. They are reported because they are what the run produced, not
because they support a ranking.

**The `high-performance` / `portable-baseline` labels are role names, not
outcomes.** They are fixed constants in the harness describing the intended
role of each lane. This run has the `portable-baseline` faster on all three
ISAs. That is information about the workload, not a refutation of the labels
and not a confirmation of them.

**Five samples, no repetition of the campaign.** Each cell's median rests on
five process executions from a single campaign. That is enough to establish
"it ran and produced the oracle" and far too few to separate close timings.
The maxima show why: on native x86-64 the `ebpf` high-portable cell ranges
1 023 680 to 1 439 441 ns, a 1.41× spread within one five-sample cell.

**The runners are `production`-profile builds, and only that.** All three were
built with `--profile production` (`release` plus `lto = "fat"`,
`strip = true`, `debug = false`); no figure here comes from any other profile.
That removes the optimization caveat a debug build would carry, but it does
not make the timings an engine comparison — the three reasons above are
properties of the measurement. The two engines are not affected equally by
host optimization either, so these absolute numbers do not transfer to a
differently built runner.

## Confounds in this specific run

- **The host was busy and was not quiesced.** An unrelated build-and-test
  workload occupied part of the same 48-core machine throughout; the
  one-minute load average read immediately before the matrix was 4.61 on 48
  cores. Nothing here is CPU-pinned — the harness performs no affinity control
  — so every one of the 60 executions was subject to scheduling. The 1.41×
  within-cell spread noted above is the visible consequence.
- **The three runners are not the same binary and not the same size.**
  8 520 032 B native, 7 996 896 B AArch64, 9 270 952 B RISC-V 64. All three
  were built `--profile production`; the cross runners additionally used
  `--no-default-features`, `-C panic=abort` and `-Zbuild-std=core,alloc`,
  while the native runner used the crate's default feature set. The artifact
  is identical across all three, and that is the claim; the *runners* are
  deliberately different builds and their absolute timings are not comparable
  to each other even before the emulator is considered.
- **`qemu-user` startup is paid per execution.** The emulator loads and
  translates an 8 MB+ binary on every one of the 40 emulated executions. A
  large fraction of the 19–130 ms figures is emulator startup, not the guest
  program. This inflates both engines but not equally, since translation cost
  tracks how much distinct code each engine touches.
- **No warmup, anywhere.** Stated in the harness and repeated here because it
  is the single largest reason the native timings should not be ranked.

## Verdict

Portability across x86-64, AArch64 and RISC-V 64 is established for this
artifact, with identity binding and forgery controls behind it. The timing
matrix is reported as measured and supports no performance ranking: the
emulated arms are labelled non-native by the harness, and the native arm times
a process dominated by startup for a workload too small to distinguish
engines. A cross-ISA performance result requires real hardware for the two
non-x86 ISAs and a workload long enough to make execution the majority of the
timed region.
