# Target, numerics table, cost calibration

`contrib/polytime-machine-npu/src/target` holds the device description the compiler and runtime share. `Target::from_attributes` reads one name → text map: the device record, the polylogy class and the architecture (`arch::furiosa::rngd::attributes`: `kind`, `cluster_width`, `memory.scm`, `unit.*`, `firmware_slots`). `Target::key` names it in `tuning/` and artifact keys.

## Firmware cells
`FirmwareTable` is a page plus named cell offsets (`release=… page=0xfb000 yield=0x4fc0 peer_dma=0x4f90 …`); the RNGD architecture publishes the PE task ABI as release `pe-task` (`TASK_CELLS`). `polytime_machine_npu::compiler::target::install` sets the compile's target; `firmware()` reads the installed one, else the architecture's. `RngdAssembler::branch_firmware(cell)` emits `mov x9, page; ldr x10, [x9, #offset]; br x10`; task exits and `linear::launcher(&FirmwareTable)` use it.

## Numerics table
`polytime-npu-target numerics --set DIR… --fused-pes N` traces every EDF image of every staged official set on the PE emulator: image at `0x100000`, SP `0x360000`, X0 = one GiB HBM window per slot, IPC queue pages and the windows of other PEs and chips (mapped on first access) filled with reached counters, progress cell `0xfc808` past every threshold, assertion cell `0xfffb8` stopping the run. The yield cell retires TUC events: per INTERRUPT published, the task's completion hook (`0xffff8`) runs once with X0 = 0.

Each EXEC with the DPE bit (mask `0x4`, Sub bit 24 clear) reads Main `0xff1000 + 0x800·id` after LOADSFR/SETSFR/IMM2SFR: `acc_info` limit `+0xe0`, depth `+0xe9`, read log `+0xf1`, GAT `log2 G` `+0x165`. The tree is G = 2^gat parts of `ceil(K/G)` padded to the leaf `2^read_log · limit`, roots of `2^depth` products, FP32 in K order, parts folded in order. K is the input dimension the tree holds; N comes from the input port whose DMA filled the SRAM the Main fetch or TRF Sub fetch reads; M from the bucket the set's index names (a composed stage takes its pipeline's single bucket); `produced` marks a row operand that no input DMA filled.

A vector EXEC with reduce mode `+0x3b0` (`0x25` mirror4, `0x05` in order) gives a fold (mode, 2^gat slices, steps `+0x3b4`) per (dtype, K, M); `fold()` answers it.

`NumericsRules::fit` keeps the majority tree per (dtype, K, N, M, produced); `tree()` answers exact, same-K nearest, or nearest adapted to K. `numerics::dot` computes the MAC root rule ([MAC_FP32.md](MAC_FP32.md)) over any tree.

## Cost calibration
`calibrate::{matrix,vector,transfer}_cases` enumerate the template space from the target's memories; `fit` keeps one non-negative line `fixed + per_work·work + per_byte·bytes` per (class, dtype, band of 4^n work) plus one over all bands. `polytime-npu-target calibrate` reports held-out and stage error and writes `tuning/<key>/{cost,samples,target}.json`.

## Telemetry counters
`telemetry::counters(kind, phases)` gives `{count, ticks}` pairs in `0x40e100..0x410000` when the layout has `profile: true`; the compile log prints `telemetry counters <kind> <base> pairs <n>`. Gateway stage compiles carry `profile: "stages"`.
