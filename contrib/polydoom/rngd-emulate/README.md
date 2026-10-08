# polydoom-rngd-emulate

AArch64 Furiosa RNGD PE emulator (Unicorn 2.1.5, bundled C build). It runs the exact task code the polytime compiler produces: raw lowerings (`polytime_machine_host::raw::aarch64_with_replacements`) and full EDF tasks (`polytime_machine_npu::compiler::native_task::emit_image`).

## Address map

| region | address | model |
|---|---|---|
| PE-local SCM | `0x0..0x100000` | RWX, zeroed; task at 0, task stack top `0xe8000`, EDF slot table at `0xea000` |
| firmware cells | `0xfffc0` / `0xfffe0` / `0xfffe8` | exit trampoline = `EXIT_SENTINEL`, chip, PE |
| TUC MMIO | `0x0c000000` (4 KiB) | head (`+0x20`) reads return tail (`+0x28`); other words keep writes |
| HBM | `0xc0_0000_0000` | RW (RWX with `hbm_executable`), every load/store counted, Device alignment rule with `strict_alignment` (default on) |
| exit sentinel | `0x0fff_f000` | a branch here (trampoline tail call or `ret` through LR) ends `run()` |
| HBM write-back alias | `HBM_BASE + 0x10_0000_0000` | same host bytes as HBM, mapped from the start as the own bootstrap's tables map it (1 GiB Normal write-back blocks, preloaded at `0x212a00`) |

Task state: EL1h, D, A and I masked, F unmasked (`PSTATE = 0x385`), as the own bootstrap's `enter_task` runs `DAIFClr #1` before `blr`.
The emulator runs a flat memory model: every load and store reaches the host bytes at once, so cache maintenance ranges (`dc civac`, `dc ivac`, `ic iallu`) matter on the PE alone.
The Device hook sees a 128-bit access as two 8-byte halves, and exclusives and atomics run as plain accesses.

## API

```rust
pub struct PeEmulator { pub strict_alignment: bool, pub hbm_executable: bool, pub chip: u64, pub pe: u64, .. }
impl PeEmulator {
    pub fn new(hbm_bytes: u64) -> Result<Self, String>;
    pub fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), String>;
    pub fn read(&mut self, address: u64, out: &mut [u8]) -> Result<(), String>;
    pub fn run(&mut self, pc: u64, sp: u64, x: &[(u8, u64)], max_instructions: u64) -> Result<PeExit, String>;
    pub fn run_task(&mut self, task: &[u8], slots: &[u64], max_instructions: u64) -> Result<PeExit, String>;
    pub fn load_raw(&mut self, image: &RawImage, layout: &RawLayout) -> Result<(), String>;
    pub fn call_raw(&mut self, image: &RawImage, layout: &RawLayout, args: &[u64], max_instructions: u64) -> Result<PeExit, String>;
}
pub struct PeExit { pub x0: u64, pub instructions: u64, pub reason: String, pub pc: u64,
    pub hbm_loads: u64, pub hbm_stores: u64, pub fault_address: u64, pub host_seconds: f64 }
```

`reason` reads `exit`, `alignment`, `instruction_cap` or `fault <kind>`. Instructions are counted per translated block, so the cap stops at the end of the block that crosses it.

## Commands

```sh
cd /home/h/Library/Connected-Data-Lake
env CARGO_PROFILE_RELEASE_PANIC=abort CARGO_PROFILE_RELEASE_STRIP=debuginfo \
    cargo build --release --target-dir /mnt/build/polydoom/target -p polydoom-rngd-emulate
B=/mnt/build/polydoom/target/release/rngd-emulate
$B routine 10000000              # asm/pe_loop.S: SCM + HBM loop, TUC tail/head, exit via [0xfffc0]
$B routine 100000 --misalign     # HBM buffer at +4: reason=alignment at the first ldr
$B raw DIR --arg 0x30000 --arg 0x20000   # raw lowering, guest r0.. = args
$B probe DIR --frames 5 --pgm frame.pgm  # rngd probe render_frame(world, fb)
$B task DIR --frames 5 --pgm frame.pgm   # full EDF task of render_task(&TaskArgs)
```

`DIR` comes from the lowering dump tool `/mnt/build/polydoom/scratch/emulator/lower` (`rngd-lower-dump IMAGE.poly RECORD|NAME OUTDIR [linear|caller] [task]`), which writes `text.bin`, `data.bin`, `image.txt` and, with `task`, `task.bin`.
