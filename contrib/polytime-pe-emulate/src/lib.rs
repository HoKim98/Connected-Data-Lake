//! Furiosa RNGD PE emulator: runs the exact AArch64 task code the polytime
//! compiler produces (raw lowerings and `native_task::emit_image` wrappers) on
//! the host through Unicorn, with the PE address map and firmware cells
//! below.
//!
//! Address map:
//! - PE-local SCM `0x0..0x100000`, RWX, zeroed. The task image sits at 0, the
//!   task stack tops out at `0xe8000`, runtime state spans `0xfb000..0xff200`
//!   and the firmware cells occupy `0xfff00..0x100000`.
//! - Firmware cells: `[0xfffc0]` holds the yield/exit trampoline pointer, which
//!   the emulator sets to [`EXIT_SENTINEL`]; `[0xfffe0]` chip, `[0xfffe8]` PE.
//! - TUC MMIO page at `0x0c000000`: reads of head (`+0x20`) return tail
//!   (`+0x28`), so every command completes at once; other words keep what the
//!   task wrote. Every published INTERRUPT advances the event tail
//!   (`+0x58`); with [`PeEmulator::record_tuc`] on, each tail store logs the
//!   commands it publishes ([`TucCommand`]).
//! - HBM window at `0xc0_0000_0000`, RW (RWX with `hbm_executable`). The real
//!   firmware maps it as Device memory, so with `strict_alignment` an unaligned
//!   multi-byte access ends the run with reason `alignment`. Every HBM load and
//!   store is counted, because uncached HBM latency dominates the real PE's
//!   time.
//! - Exit sentinel page at [`EXIT_SENTINEL`]: a branch there (the firmware
//!   trampoline tail call, or a `ret` through the default LR) ends the run.
//! - Write-back HBM alias at [`HBM_ALIAS`] = `HBM_BASE + 0x10_0000_0000`, RWX
//!   Normal memory backed by the same host bytes as the HBM window
//!   (`mem_map_ptr` twice), as the own bootstrap's translation tables map it
//!   (`pe_bootstrap::HBM_WRITE_BACK_ALIAS`, 1 GiB blocks with MAIR index 1).
//!   The alias carries no access hook, so cached code runs at full emulator
//!   speed; [`Hooks::alias`] adds counting for studies.
//! - Caches: the emulator runs a flat memory model. Loads and stores reach the
//!   host bytes at once, so cache maintenance (`dc civac`, `dc ivac`, `ic
//!   iallu`) and its ranges matter on the PE alone. The Device hook sees a
//!   128-bit access as two 8-byte halves, and exclusives and atomics run as
//!   plain accesses.
//! - PE-local memory `0x0..0x400000` is one RWX region: SCM, the own
//!   bootstrap's page tables (L1 at `0x212000` holds the identity 1 GiB Device
//!   blocks and the write-back HBM alias blocks, preloaded), the launch word
//!   buffer at [`LAUNCH_WORDS`] and the
//!   runtime state.
//! - Every run starts at EL1h with D, A and I masked and F unmasked (`PSTATE =
//!   0x385`, the bootstrap's `DAIFClr #1` before `blr`) and `CPACR_EL1 =
//!   0x300000`, the state the own bootstrap enters tasks in, so `dc`, `ic`,
//!   `tlbi`, `dsb`, `isb` and `msr` execute as on the PE.

use std::{path::Path, time::Instant};

use unicorn_engine::{
    Arch, Arm64CpuModel, HookType, MemType, Mode, Prot, RegisterARM64, Unicorn,
};

pub const SCM_BASE: u64 = 0;
pub const SCM_BYTES: u64 = 0x10_0000;
/// PE-local memory the emulator maps: SCM plus the runtime pages.
pub const PE_LOCAL_BYTES: u64 = 0x40_0000;
/// PSTATE of a task: EL1h, D, A and I masked, F unmasked (the bootstrap's
/// SPSR_EL3 `0x3c5`, then `DAIFClr #1` in `enter_task`).
pub const TASK_PSTATE: u64 = 0x385;
/// CPACR_EL1 of a task: FP and SIMD enabled at EL1 and EL0.
pub const TASK_CPACR: u64 = 0x30_0000;
pub const DESCRIPTOR_POOL: u64 = 0xe_c000;
pub const RUNTIME_STATE: u64 = 0xf_b000;
pub const TASK_STACK_TOP: u64 = 0xe_8000;
/// SCM address where [`PeEmulator::run_task`] places the EDF slot table (X0).
pub const TASK_SLOT_TABLE: u64 = 0xe_a000;
pub const FIRMWARE_CELLS: u64 = 0xf_ff00;
pub const CELL_TRAMPOLINE: u64 = 0xf_ffc0;
pub const CELL_CHIP: u64 = 0xf_ffe0;
pub const CELL_PE: u64 = 0xf_ffe8;
pub const TUC_BASE: u64 = 0x0c00_0000;
pub const TUC_BYTES: u64 = 0x1000;
pub const TUC_HEAD: u64 = 0x20;
pub const TUC_TAIL: u64 = 0x28;
pub const HBM_BASE: u64 = 0xc0_0000_0000;
/// Firmware exit address the emulator installs at `[0xfffc0]` and in LR.
pub const EXIT_SENTINEL: u64 = 0x0fff_f000;
/// Write-back cacheable alias of the HBM window.
pub const HBM_ALIAS: u64 = HBM_BASE + 0x10_0000_0000;
/// HBM GiBs the bootstrap's alias blocks cover.
pub const HBM_ALIAS_GIB: u64 = 48;
/// Own-bootstrap runtime region: page tables, launch words, runtime state.
pub const RUNTIME_BASE: u64 = 0x20_0000;
pub const RUNTIME_BYTES: u64 = 0x10_0000;
/// Second L1 table of the own bootstrap (VA 512 GiB..1 TiB, 1 GiB blocks).
pub const BOOTSTRAP_L1_HIGH: u64 = 0x21_2000;
/// PE-local address of the Run frame's launch words (X0 at task entry).
pub const LAUNCH_WORDS: u64 = 0x2a_0018;
const PAGE: u64 = 0x1000;
/// Block [`PeEmulator::demand_memory`] maps per access.
const DEMAND_BLOCK: u64 = 0x1_0000;

/// Result of one [`PeEmulator::run`].
#[derive(Clone, Debug)]
pub struct PeExit {
    /// X0 at the end of the run: the task status on `exit`.
    pub x0: u64,
    /// Executed AArch64 instructions, counted per translated block.
    pub instructions: u64,
    /// `exit`, `alignment`, `instruction_cap`, or `fault <kind>`.
    pub reason: String,
    /// Final PC; the faulting instruction for `alignment` and `fault`.
    pub pc: u64,
    pub hbm_loads: u64,
    pub hbm_stores: u64,
    /// Loads and stores through the write-back alias [`HBM_ALIAS`].
    pub cached_loads: u64,
    pub cached_stores: u64,
    /// Data address of an `alignment` or `fault` stop, 0 otherwise.
    pub fault_address: u64,
    /// Host wall time spent inside the emulator core.
    pub host_seconds: f64,
}

impl PeExit {
    pub fn instructions_per_second(&self) -> f64 {
        self.instructions as f64 / self.host_seconds.max(1e-9)
    }
}

/// Which access hooks an emulator installs.
#[derive(Clone, Copy, Debug)]
pub struct Hooks {
    /// Count Device-window HBM loads and stores and apply the alignment rule.
    pub device: bool,
    /// Count loads and stores through the write-back alias (slow: every
    /// alias access leaves the translated fast path).
    pub alias: bool,
}

/// Emulator-side state the Unicorn hooks share.
struct PeState {
    hbm_end: u64,
    strict_alignment: bool,
    instructions: u64,
    cap: u64,
    capped: bool,
    hbm_loads: u64,
    hbm_stores: u64,
    cached_loads: u64,
    cached_stores: u64,
    alignment: Option<(u64, u64)>,
    fault: Option<(MemType, u64, u64)>,
    tuc: Vec<u8>,
    /// Published TUC commands while [`PeEmulator::record_tuc`] is on.
    published: Option<Vec<TucCommand>>,
    /// Range whose unmapped data accesses map a filled 64 KiB block and
    /// retry ([`PeEmulator::demand_memory`]).
    demand: Option<(u64, u64, u8)>,
}

/// One TUC command a tail store published: the command word, the operand
/// cells its index fields name, and the PE-local bytes it reads as they
/// stood at the tail store: for LOADSFR the SPM image it loads, for DMA_W
/// the 256-byte descriptor of each operand (zeros for an empty slot).
#[derive(Clone, Debug, Default)]
pub struct TucCommand {
    pub word: u32,
    pub operands: Vec<u64>,
    pub loaded: Vec<u8>,
}

impl TucCommand {
    pub fn opcode(&self) -> u32 {
        self.word >> 25
    }
}

/// Operand cells a TUC opcode consumes (TUC_DMA.md command table).
pub fn tuc_operand_count(opcode: u32) -> usize {
    match opcode {
        1 | 4 | 7 => 1,
        2 | 5 | 10 | 11 => 2,
        8 => 3,
        12 | 13 | 22 => 4,
        _ => 0,
    }
}

/// Bytes of one tensor DMA descriptor.
pub const DESCRIPTOR_BYTES: usize = 256;

/// PE-local address of a DMA_W operand: bits 0..39 hold the descriptor
/// address, either PE-local or inside a PE window at `0x80_0000_0000` and
/// above, whose low 29 bits are the PE-local offset.
pub fn local_address(operand: u64) -> u64 {
    let address = operand & 0xff_ffff_ffff;
    if address >= 0x80_0000_0000 {
        address & 0x1fff_ffff
    } else {
        address
    }
}

/// TUC event ring head and tail (TUC_DMA.md): the firmware's yield
/// consumes the events between them.
pub const TUC_EVENT_HEAD: u64 = 0x50;
pub const TUC_EVENT_TAIL: u64 = 0x58;

const TUC_COMMANDS: usize = 0x100;
const TUC_OPERANDS: usize = 0x200;
const TUC_RING: u64 = 64;

/// Commands between the previous tail and `tail`, decoded from the cells.
fn publish(uc: &mut Unicorn<'_, PeState>, previous: u64, tail: u64) {
    let count = tail.wrapping_sub(previous) % TUC_RING;
    let mut commands = Vec::new();
    for step in 0..count {
        let slot = (previous + step) % TUC_RING;
        let tuc = &uc.get_data().tuc;
        let cell = |at: usize, width: usize| {
            let mut word = [0_u8; 8];
            word[..width].copy_from_slice(&tuc[at..at + width]);
            u64::from_le_bytes(word)
        };
        let index = |value: u64| usize::try_from(value).unwrap_or(0);
        let word = u32::try_from(cell(TUC_COMMANDS + 4 * index(slot), 4)).unwrap_or(0);
        let operands: Vec<u64> = (0..tuc_operand_count(word >> 25))
            .map(|operand| {
                let field = (word >> (19 - 6 * operand)) & 0x3f;
                cell(TUC_OPERANDS + 8 * index(u64::from(field)), 8)
            })
            .collect();
        let mut loaded = Vec::new();
        if word >> 25 == 4 {
            let source = operands[0] & 0xff_ffff;
            loaded = vec![0_u8; usize::try_from(((operands[0] >> 24) & 0xff) * 8).unwrap_or(0)];
            if uc.mem_read(source, &mut loaded).is_err() {
                loaded.clear();
            }
        }
        if word >> 25 == 22 {
            for operand in &operands {
                let mut descriptor = [0_u8; DESCRIPTOR_BYTES];
                if *operand != 0xffff_ffff {
                    let _ = uc.mem_read(local_address(*operand), &mut descriptor);
                }
                loaded.extend_from_slice(&descriptor);
            }
        }
        commands.push(TucCommand { word, operands, loaded });
    }
    // Every INTERRUPT raises one TUC event: the event tail advances.
    let events = u32::try_from(commands.iter().filter(|command| command.opcode() == 18).count()).unwrap_or(u32::MAX);
    let state = uc.get_data_mut();
    let at = usize::try_from(TUC_EVENT_TAIL).unwrap_or(0);
    let tail = u32::from_le_bytes([state.tuc[at], state.tuc[at + 1], state.tuc[at + 2], state.tuc[at + 3]]);
    state.tuc[at..at + 4].copy_from_slice(&tail.wrapping_add(events).to_le_bytes());
    if let Some(log) = state.published.as_mut() {
        log.extend(commands);
    }
}

/// One emulated RNGD processing element.
pub struct PeEmulator {
    uc: Unicorn<'static, PeState>,
    hbm_bytes: u64,
    /// Host bytes behind both the HBM window and its alias; declared after
    /// `uc`, so the engine drops first.
    _hbm_backing: Vec<u8>,
    /// Device-memory rule for HBM: unaligned multi-byte data accesses stop the
    /// run with reason `alignment`. Default true.
    pub strict_alignment: bool,
    /// Map HBM executable (RWX) for tasks that jump into HBM. Default false.
    pub hbm_executable: bool,
    /// Value of the chip cell `[0xfffe0]`.
    pub chip: u64,
    /// Value of the PE cell `[0xfffe8]`.
    pub pe: u64,
    /// Code address the yield cell `[0xfffc0]` holds; `None` installs
    /// [`EXIT_SENTINEL`], so the first yield ends the run.
    pub yield_hook: Option<u64>,
}

fn uc_text(error: unicorn_engine::uc_error) -> String {
    format!("unicorn {error:?}")
}

/// Unicorn register id for AArch64 general register `n` (0..=30).
fn x_register(n: u8) -> Result<i32, String> {
    match n {
        0..=28 => Ok(RegisterARM64::X0 as i32 + i32::from(n)),
        29 => Ok(RegisterARM64::X29 as i32),
        30 => Ok(RegisterARM64::X30 as i32),
        _ => Err(format!(
            "AArch64 general register x{n} lies outside x0..x30"
        )),
    }
}

impl PeEmulator {
    /// Maps SCM, the TUC page, the HBM window of `hbm_bytes` (rounded up to
    /// 4 KiB) and the exit sentinel page, and installs the counting hooks.
    pub fn new(hbm_bytes: u64) -> Result<Self, String> {
        Self::with_counting(hbm_bytes, true)
    }

    /// [`Self::new`] with the Device-window hooks on (`count`) or off. The
    /// alias stays hook-free either way.
    pub fn with_counting(hbm_bytes: u64, count: bool) -> Result<Self, String> {
        Self::with_hooks(
            hbm_bytes,
            Hooks {
                device: count,
                alias: false,
            },
        )
    }

    /// Maps PE-local memory, the TUC page, the HBM window of `hbm_bytes`
    /// (rounded up to 4 KiB), its write-back alias and the exit sentinel
    /// page, with the access hooks `hooks` selects.
    pub fn with_hooks(hbm_bytes: u64, hooks: Hooks) -> Result<Self, String> {
        let hbm_bytes = hbm_bytes.max(PAGE).next_multiple_of(PAGE);
        let state = PeState {
            hbm_end: HBM_BASE + hbm_bytes,
            strict_alignment: true,
            instructions: 0,
            cap: u64::MAX,
            capped: false,
            hbm_loads: 0,
            hbm_stores: 0,
            cached_loads: 0,
            cached_stores: 0,
            alignment: None,
            fault: None,
            tuc: vec![0; TUC_BYTES as usize],
            published: None,
            demand: None,
        };
        let mut backing = vec![0_u8; hbm_bytes as usize];
        let mut uc = Unicorn::new_with_data(Arch::ARM64, Mode::ARM, state)
            .map_err(uc_text)?;
        uc.ctl_set_cpu_model(Arm64CpuModel::MAX as i32)
            .map_err(uc_text)?;
        uc.mem_map(SCM_BASE, PE_LOCAL_BYTES, Prot::ALL)
            .map_err(uc_text)?;
        // SAFETY: `backing` lives in the returned emulator next to `uc`, is
        // keeps its size, and outlives the engine (field order).
        unsafe {
            let pointer = backing.as_mut_ptr().cast();
            uc.mem_map_ptr(
                HBM_BASE,
                hbm_bytes,
                Prot::READ | Prot::WRITE,
                pointer,
            )
            .map_err(uc_text)?;
            uc.mem_map_ptr(HBM_ALIAS, hbm_bytes, Prot::ALL, pointer)
                .map_err(uc_text)?;
        }
        uc.mem_map(EXIT_SENTINEL, PAGE, Prot::ALL)
            .map_err(uc_text)?;
        uc.mmio_map(
            TUC_BASE,
            TUC_BYTES,
            Some(|uc: &mut Unicorn<'_, PeState>, offset: u64, size: usize| {
                let at =
                    if offset == TUC_HEAD { TUC_TAIL } else { offset } as usize;
                let tuc = &uc.get_data().tuc;
                let mut word = [0_u8; 8];
                let end = (at + size.min(8)).min(tuc.len());
                word[..end - at].copy_from_slice(&tuc[at..end]);
                u64::from_le_bytes(word)
            }),
            Some(
                |uc: &mut Unicorn<'_, PeState>,
                 offset: u64,
                 size: usize,
                 value: u64| {
                    let at = offset as usize;
                    let previous = {
                        let tuc = &uc.get_data().tuc;
                        let mut word = [0_u8; 8];
                        word.copy_from_slice(
                            &tuc[TUC_TAIL as usize..TUC_TAIL as usize + 8],
                        );
                        u64::from_le_bytes(word)
                    };
                    let tuc = &mut uc.get_data_mut().tuc;
                    let end = (at + size.min(8)).min(tuc.len());
                    tuc[at..end]
                        .copy_from_slice(&value.to_le_bytes()[..end - at]);
                    if offset == TUC_TAIL
                        && uc.get_data().published.is_some()
                    {
                        publish(uc, previous, value);
                    }
                },
            ),
        )
        .map_err(uc_text)?;
        uc.add_block_hook(
            1,
            0,
            |uc: &mut Unicorn<'_, PeState>, _address: u64, size: u32| {
                let state = uc.get_data_mut();
                state.instructions += u64::from(size / 4);
                if state.instructions >= state.cap && !state.capped {
                    state.capped = true;
                    let _ = uc.emu_stop();
                }
            },
        )
        .map_err(uc_text)?;
        if hooks.alias {
            uc.add_mem_hook(
                HookType::MEM_READ | HookType::MEM_WRITE,
                HBM_ALIAS,
                HBM_ALIAS + hbm_bytes - 1,
                |uc: &mut Unicorn<'_, PeState>,
                 kind: MemType,
                 _address: u64,
                 _size: usize,
                 _value: i64| {
                    let state = uc.get_data_mut();
                    match kind {
                        MemType::WRITE => state.cached_stores += 1,
                        _ => state.cached_loads += 1,
                    }
                    true
                },
            )
            .map_err(uc_text)?;
        }
        if hooks.device {
            uc.add_mem_hook(
                HookType::MEM_READ | HookType::MEM_WRITE,
                HBM_BASE,
                HBM_BASE + hbm_bytes - 1,
                |uc: &mut Unicorn<'_, PeState>,
                 kind: MemType,
                 address: u64,
                 size: usize,
                 _value: i64| {
                    let pc = uc.pc_read().unwrap_or(0);
                    let state = uc.get_data_mut();
                    if address >= state.hbm_end {
                        return true;
                    }
                    match kind {
                        MemType::WRITE => state.hbm_stores += 1,
                        _ => state.hbm_loads += 1,
                    }
                    if state.strict_alignment
                        && size > 1
                        && address % size as u64 != 0
                        && state.alignment.is_none()
                    {
                        state.alignment = Some((pc, address));
                        let _ = uc.emu_stop();
                    }
                    true
                },
            )
            .map_err(uc_text)?;
        }
        uc.add_mem_hook(
            HookType::MEM_READ_UNMAPPED
                | HookType::MEM_WRITE_UNMAPPED
                | HookType::MEM_FETCH_UNMAPPED
                | HookType::MEM_READ_PROT
                | HookType::MEM_WRITE_PROT
                | HookType::MEM_FETCH_PROT,
            1,
            0,
            |uc: &mut Unicorn<'_, PeState>,
             kind: MemType,
             address: u64,
             _size: usize,
             _value: i64| {
                if let (Some((low, high, fill)), MemType::READ_UNMAPPED | MemType::WRITE_UNMAPPED) =
                    (uc.get_data().demand, kind)
                {
                    if (low..high).contains(&address) {
                        let block = address & !(DEMAND_BLOCK - 1);
                        let filled = vec![fill; usize::try_from(DEMAND_BLOCK).unwrap_or(0)];
                        if uc.mem_map(block, DEMAND_BLOCK, Prot::READ | Prot::WRITE).is_ok()
                            && uc.mem_write(block, &filled).is_ok()
                        {
                            return true;
                        }
                    }
                }
                let pc = uc.pc_read().unwrap_or(0);
                let state = uc.get_data_mut();
                if state.fault.is_none() {
                    state.fault = Some((kind, address, pc));
                }
                false
            },
        )
        .map_err(uc_text)?;
        let mut emulator = Self {
            uc,
            hbm_bytes,
            _hbm_backing: backing,
            strict_alignment: true,
            hbm_executable: false,
            chip: 0,
            pe: 0,
            yield_hook: None,
        };
        // The own bootstrap's second L1 table: identity 1 GiB Device blocks,
        // and write-back Normal blocks at the alias of each HBM GiB.
        let hbm_gib = HBM_BASE >> 30;
        let alias_gib = HBM_ALIAS >> 30;
        let table: Vec<u8> = (512_u64..1024)
            .map(|index| {
                if (alias_gib..alias_gib + HBM_ALIAS_GIB).contains(&index) {
                    ((index - alias_gib + hbm_gib) << 30) | 0x405
                } else {
                    (index << 30) | 0x409
                }
            })
            .flat_map(u64::to_le_bytes)
            .collect();
        emulator.write(BOOTSTRAP_L1_HIGH, &table)?;
        Ok(emulator)
    }

    /// Starts (or stops, dropping the log) recording the TUC commands each
    /// tail store publishes.
    pub fn record_tuc(&mut self, on: bool) {
        self.uc.get_data_mut().published = on.then(Vec::new);
    }

    /// Makes data accesses to unmapped addresses in `[low, high)` map a
    /// 64 KiB block filled with `fill` and retry: windows of other PEs and
    /// chips a program reaches, read as `fill` until written.
    pub fn demand_memory(&mut self, low: u64, high: u64, fill: u8) {
        self.uc.get_data_mut().demand = Some((low, high, fill));
    }

    /// Maps `bytes` (rounded up to 4 KiB) of zeroed read-write memory at
    /// `address`: further PE-local pages, or the windows of the group's
    /// other PEs, for programs that reach them.
    pub fn map_memory(&mut self, address: u64, bytes: u64) -> Result<(), String> {
        self.uc
            .mem_map(address, bytes.max(PAGE).next_multiple_of(PAGE), Prot::READ | Prot::WRITE)
            .map_err(uc_text)
    }

    /// The commands published since the last call, in publication order.
    pub fn take_tuc(&mut self) -> Vec<TucCommand> {
        self.uc
            .get_data_mut()
            .published
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }

    /// Size of the mapped HBM window in bytes.
    pub fn hbm_bytes(&self) -> u64 {
        self.hbm_bytes
    }

    pub fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), String> {
        if address >= TUC_BASE && address < TUC_BASE + TUC_BYTES {
            let at = (address - TUC_BASE) as usize;
            let tuc = &mut self.uc.get_data_mut().tuc;
            let end = at
                .checked_add(bytes.len())
                .filter(|end| *end <= tuc.len())
                .ok_or_else(|| {
                    format!(
                        "TUC write 0x{address:x}+{} leaves the page",
                        bytes.len()
                    )
                })?;
            tuc[at..end].copy_from_slice(bytes);
            return Ok(());
        }
        self.uc.mem_write(address, bytes).map_err(|error| {
            format!("write 0x{address:x}+{}: {}", bytes.len(), uc_text(error))
        })?;
        let end = address + bytes.len() as u64;
        let code = address < SCM_BASE + PE_LOCAL_BYTES
            || (self.hbm_executable
                && end > HBM_BASE
                && address < HBM_BASE + self.hbm_bytes);
        if code && !bytes.is_empty() {
            self.uc.ctl_remove_cache(address, end).map_err(uc_text)?;
        }
        if address >= HBM_BASE
            && end <= HBM_BASE + self.hbm_bytes
            && !bytes.is_empty()
        {
            let alias = address - HBM_BASE + HBM_ALIAS;
            self.uc
                .ctl_remove_cache(alias, alias + bytes.len() as u64)
                .map_err(uc_text)?;
        }
        Ok(())
    }

    pub fn read(&mut self, address: u64, out: &mut [u8]) -> Result<(), String> {
        if address >= TUC_BASE && address < TUC_BASE + TUC_BYTES {
            let at = (address - TUC_BASE) as usize;
            let tuc = &self.uc.get_data().tuc;
            let end = at
                .checked_add(out.len())
                .filter(|end| *end <= tuc.len())
                .ok_or_else(|| {
                    format!(
                        "TUC read 0x{address:x}+{} leaves the page",
                        out.len()
                    )
                })?;
            out.copy_from_slice(&tuc[at..end]);
            return Ok(());
        }
        self.uc.mem_read(address, out).map_err(|error| {
            format!("read 0x{address:x}+{}: {}", out.len(), uc_text(error))
        })
    }

    pub fn read_u64(&mut self, address: u64) -> Result<u64, String> {
        let mut word = [0_u8; 8];
        self.read(address, &mut word)?;
        Ok(u64::from_le_bytes(word))
    }

    pub fn write_u64(
        &mut self,
        address: u64,
        value: u64,
    ) -> Result<(), String> {
        self.write(address, &value.to_le_bytes())
    }

    /// Sets X0..X30 to zero, LR to [`EXIT_SENTINEL`], then applies `x`
    /// (`(register, value)` with register 0..=30), sets SP and runs from `pc`
    /// until the task reaches the firmware exit, faults, or executes
    /// `max_instructions` (block granularity; 0 means no cap).
    pub fn run(
        &mut self,
        pc: u64,
        sp: u64,
        x: &[(u8, u64)],
        max_instructions: u64,
    ) -> Result<PeExit, String> {
        self.write_u64(
            CELL_TRAMPOLINE,
            self.yield_hook.unwrap_or(EXIT_SENTINEL),
        )?;
        self.write_u64(CELL_CHIP, self.chip)?;
        self.write_u64(CELL_PE, self.pe)?;
        let hbm_prot = if self.hbm_executable {
            Prot::ALL
        } else {
            Prot::READ | Prot::WRITE
        };
        self.uc
            .mem_protect(HBM_BASE, self.hbm_bytes, hbm_prot)
            .map_err(uc_text)?;
        {
            let strict = self.strict_alignment;
            let state = self.uc.get_data_mut();
            state.strict_alignment = strict;
            state.instructions = 0;
            state.cap = if max_instructions == 0 {
                u64::MAX
            } else {
                max_instructions
            };
            state.capped = false;
            state.hbm_loads = 0;
            state.hbm_stores = 0;
            state.cached_loads = 0;
            state.cached_stores = 0;
            state.alignment = None;
            state.fault = None;
        }
        for n in 0..=30_u8 {
            self.uc.reg_write(x_register(n)?, 0).map_err(uc_text)?;
        }
        self.uc
            .reg_write(RegisterARM64::X30, EXIT_SENTINEL)
            .map_err(uc_text)?;
        for &(n, value) in x {
            self.uc.reg_write(x_register(n)?, value).map_err(uc_text)?;
        }
        self.uc
            .reg_write(RegisterARM64::PSTATE, TASK_PSTATE)
            .map_err(uc_text)?;
        self.uc
            .reg_write(RegisterARM64::CPACR_EL1, TASK_CPACR)
            .map_err(uc_text)?;
        self.uc.reg_write(RegisterARM64::SP, sp).map_err(uc_text)?;
        let started = Instant::now();
        let outcome = self.uc.emu_start(pc, EXIT_SENTINEL, 0, 0);
        let host_seconds = started.elapsed().as_secs_f64();
        let pc_now = self.uc.pc_read().map_err(uc_text)?;
        let x0 = self.uc.reg_read(RegisterARM64::X0).map_err(uc_text)?;
        let state = self.uc.get_data();
        let (reason, pc, fault_address) =
            if let Some((at, address)) = state.alignment {
                ("alignment".to_string(), at, address)
            } else if let Err(error) = outcome {
                match state.fault {
                    Some((kind, address, at)) => {
                        (format!("fault {kind:?}"), at, address)
                    }
                    None => (format!("fault {error:?}"), pc_now, 0),
                }
            } else if pc_now == EXIT_SENTINEL {
                ("exit".to_string(), pc_now, 0)
            } else if state.capped {
                ("instruction_cap".to_string(), pc_now, 0)
            } else {
                ("stopped".to_string(), pc_now, 0)
            };
        Ok(PeExit {
            x0,
            instructions: state.instructions,
            reason,
            pc,
            hbm_loads: state.hbm_loads,
            hbm_stores: state.hbm_stores,
            cached_loads: state.cached_loads,
            cached_stores: state.cached_stores,
            fault_address,
            host_seconds,
        })
    }

    /// Places a raw lowering: text into SCM at `layout.text_address`, the
    /// image's static data at the start of linear memory.
    pub fn load_raw(
        &mut self,
        image: &RawImage,
        layout: &RawLayout,
    ) -> Result<(), String> {
        let text_end = layout.text_address + image.text.len() as u64;
        if text_end > layout.register_file {
            return Err(format!(
                "raw text ends at 0x{text_end:x}, above the register file at 0x{:x}",
                layout.register_file
            ));
        }
        self.write(layout.text_address, &image.text)?;
        self.write(layout.linear_base, &image.data)
    }

    /// Enters a loaded raw lowering with the polytime raw ABI: X0 = register
    /// file (cleared, guest integer registers r0.. = `args`), X1 = linear
    /// memory base, SP = `layout.stack_top`; the body returns to the LR
    /// sentinel with its native status in X0.
    pub fn call_raw(
        &mut self,
        image: &RawImage,
        layout: &RawLayout,
        args: &[u64],
        max_instructions: u64,
    ) -> Result<PeExit, String> {
        let file = image.register_file_bytes.next_multiple_of(16) as usize;
        self.write(layout.register_file, &vec![0_u8; file])?;
        for (index, value) in args.iter().enumerate() {
            self.write_u64(layout.register_file + 8 * index as u64, *value)?;
        }
        self.run(
            layout.text_address + image.entry_offset,
            layout.stack_top,
            &[(0, layout.register_file), (1, layout.linear_base)],
            max_instructions,
        )
    }

    /// Runs a complete EDF task image (`native_task::emit_image` output) the
    /// way the firmware launches it: the task copied to SCM 0, X0 = slot
    /// table of HBM offsets at [`TASK_SLOT_TABLE`], SP =
    /// [`TASK_STACK_TOP`]. The task returns through `[0xfb000 + 0x4fc0]` =
    /// `[0xfffc0]` with its status.
    pub fn run_task(
        &mut self,
        task: &[u8],
        slots: &[u64],
        max_instructions: u64,
    ) -> Result<PeExit, String> {
        if task.len() as u64 > TASK_STACK_TOP - 0x1_0000 {
            return Err(format!(
                "task image of {} bytes overlaps the task stack",
                task.len()
            ));
        }
        self.write(0, task)?;
        let table: Vec<u8> =
            slots.iter().flat_map(|slot| slot.to_le_bytes()).collect();
        self.write(TASK_SLOT_TABLE, &table)?;
        self.run(0, TASK_STACK_TOP, &[(0, TASK_SLOT_TABLE)], max_instructions)
    }

    /// One Run of the own bootstrap: copies `program` to PE-local 0 (the
    /// bootstrap's per-Run copy), writes `words` at [`LAUNCH_WORDS`], and
    /// enters the program at `entry` with X0 = [`LAUNCH_WORDS`] and
    /// SP = [`TASK_STACK_TOP`] until it leaves through `[0xfb000 + 0x4fc0]`.
    pub fn launch(
        &mut self,
        program: &[u8],
        entry: u64,
        words: &[u64],
        max_instructions: u64,
    ) -> Result<PeExit, String> {
        if program.len() as u64 > SCM_BYTES {
            return Err(format!(
                "task program of {} bytes leaves the 1 MiB program window",
                program.len()
            ));
        }
        if words.len() > 122 {
            return Err(format!(
                "{} launch words exceed the Run frame's 122",
                words.len()
            ));
        }
        self.write(0, program)?;
        let bytes: Vec<u8> =
            words.iter().flat_map(|word| word.to_le_bytes()).collect();
        self.write(LAUNCH_WORDS, &bytes)?;
        self.run(
            entry,
            TASK_STACK_TOP,
            &[(0, LAUNCH_WORDS)],
            max_instructions,
        )
    }

    /// Guest integer register `n` of a raw call's register file.
    pub fn guest_register(
        &mut self,
        layout: &RawLayout,
        n: u8,
    ) -> Result<u64, String> {
        self.read_u64(layout.register_file + 8 * u64::from(n))
    }
}

/// A raw AArch64 lowering (`polytime_machine_host::raw::Aarch64Image`) as the
/// `rngd-lower-dump` tool writes it: `text.bin`, `data.bin`, `image.txt`.
#[derive(Clone, Debug, Default)]
pub struct RawImage {
    pub name: String,
    pub text: Vec<u8>,
    pub data: Vec<u8>,
    /// `task.bin`: the EDF task wrapper plus text, empty when absent.
    pub task: Vec<u8>,
    pub entry_offset: u64,
    pub register_file_bytes: u64,
    pub linear_memory_bytes: u64,
    pub guest_stack_top: u64,
}

impl RawImage {
    pub fn load(dir: &Path) -> Result<Self, String> {
        let file = |name: &str| {
            std::fs::read(dir.join(name)).map_err(|error| {
                format!("{}: {error}", dir.join(name).display())
            })
        };
        let info = String::from_utf8(file("image.txt")?)
            .map_err(|error| error.to_string())?;
        let mut image = RawImage {
            text: file("text.bin")?,
            data: file("data.bin")?,
            ..Self::default()
        };
        if dir.join("task.bin").exists() {
            image.task = file("task.bin")?;
        }
        for line in info.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let number = || {
                value
                    .parse::<u64>()
                    .map_err(|error| format!("image.txt {key}: {error}"))
            };
            match key {
                "name" => image.name = value.to_string(),
                "entry_offset" => image.entry_offset = number()?,
                "register_file_bytes" => image.register_file_bytes = number()?,
                "linear_memory_bytes" => image.linear_memory_bytes = number()?,
                "guest_stack_top" => image.guest_stack_top = number()?,
                _ => {}
            }
        }
        Ok(image)
    }
}

/// Where a raw lowering lives on the emulated PE.
#[derive(Clone, Copy, Debug)]
pub struct RawLayout {
    /// SCM address of the text (the real task copies its image to 0).
    pub text_address: u64,
    /// SCM address of the PolyASM register file.
    pub register_file: u64,
    /// Native AAPCS64 stack top in SCM.
    pub stack_top: u64,
    /// Linear-memory base: guest address 0 maps here.
    pub linear_base: u64,
}

impl Default for RawLayout {
    fn default() -> Self {
        Self {
            text_address: 0,
            register_file: 0xd_0000,
            stack_top: TASK_STACK_TOP,
            linear_base: HBM_BASE,
        }
    }
}

/// `pe_loop.S` (asm/pe_loop.S): x0 = iterations, x1 = SCM buffer, x2 = HBM
/// buffer; stores the sum at [x1 + 2048] and the TUC head read after a tail
/// write of 5 at [x1 + 2056], then exits through `[0xfffc0]` with status 0.
/// Encoded with `aarch64-linux-gnu-gcc -c` and `objcopy -O binary -j .text`.
pub const PE_LOOP: [u32; 25] = [
    0xd2800005, 0xd2800006, 0x92401cc7, 0xd37df0e7, 0xf8676828, 0x8b060108,
    0xf8276828, 0xf8676849, 0x8b080129, 0xf8276849, 0x8b0900a5, 0x910004c6,
    0xeb0000df, 0x54fffea3, 0xf9040025, 0xd2a1800b, 0xd28000ac, 0xf900156c,
    0xf940116d, 0xf904042d, 0xd29ff809, 0xf2a001e9, 0xf940012a, 0xd2800000,
    0xd61f0140,
];

/// Little-endian bytes of AArch64 instruction words.
pub fn words_to_bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}
