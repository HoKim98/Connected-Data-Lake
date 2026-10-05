//! polydoom-rngd: DOOM on a Furiosa RNGD PE from the same `polydoom_guest.poly`
//! the CPU runs.
//!
//! The runner compiles the guest's NPU-marked entries (`polydoom_boot`,
//! `polydoom_frame`, or `polydoom_tic` + `polydoom_render`) to AArch64 with
//! `polydoom-rngd-compile`, lays out one HBM arena, and drives the guest
//! through the mailbox: it places the linked static data, the WAD, the
//! arguments and the mailbox in guest linear memory, calls boot once, then
//! calls one frame per step with the clock and the `RUN/input` ring, and
//! writes `RUN/frame`, PNG shots and the console text back out.
//!
//! Arena (HBM, offsets from the arena base):
//!   `[0, L)`             guest linear memory: static data, heap, guest
//!                        frames, then the host area (call block, mailbox,
//!                        arguments, WAD)
//!   `[L, L + 2 MiB)`     register file (first 4 KiB) and native stack
//!   `[L + 2 MiB, ...)`   lowered entry text, 64 KiB aligned
//! The own bootstrap maps HBM through a write-back alias as well, so text
//! runs from HBM at the alias and, in `--memory cached`, every data access
//! hits the PE caches; `--memory device` keeps guest data on the Device-memory
//! window and the register file and native stack in PE-local memory.

mod backend;
mod launch;
mod program;

use std::{
    fs::{File, OpenOptions},
    io::Write as _,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use polydoom_pure::{
    mailbox::{
        LAYOUT, MAGIC, MAILBOX_BYTES, OFF_ARGS_LEN, OFF_ARGS_PTR,
        OFF_CLOCK_MS, OFF_CONSOLE, OFF_CONSOLE_LEN, OFF_FRAME_PALETTE,
        OFF_FRAME_PIXELS, OFF_FRAME_SEQ, OFF_FRAME_TIC, OFF_GAMETIC,
        OFF_INPUT_WRITE, OFF_LAYOUT, OFF_MAGIC, OFF_STATUS, OFF_TIC_LIMIT,
        OFF_WAD_LEN, OFF_WAD_PTR,
    },
    png,
    protocol::{END_ERROR, END_RUN, FRAME_BYTES, FRAME_END, INPUT_BYTES},
};

use crate::{
    backend::{CallStats, Pe},
    program::{Program, Settings},
};

const STATUS_NAMES: [&str; 4] =
    ["running", "quit", "tic limit", "boot failure"];

/// Register file and native stack block.
const LOCAL_BYTES: u64 = 2 << 20;
const REGISTER_FILE_RESERVE: u64 = 4096;
const TEXT_ALIGN: u64 = 64 << 10;
/// Call block: native status, guest R0, guest R1.
const CALL_BLOCK_BYTES: u64 = 64;
/// Gap between the heap end and a host block too large for the host area:
/// guest frames that recurse past their reserve grow down from the heap end
/// and cross this gap before they reach the WAD.
const HOST_BLOCK_GAP: u64 = 32 << 20;

const USAGE: &str = "usage: polydoom-rngd --poly GUEST.poly [--iwad WAD] [--args 'DOOM ARGS'] [--run-dir RUN]
  [--backend emulate|device] [--tics N] [--frames N] [--linear-mib 4096] [--fast] [--split]
  [--memory cached|device] [--png DIR] [--png-every N] [--cache DIR] [--program DIR] [--compile-only]
  [--max-instructions N] [--no-count] [--count-alias]
  [--zero-mib N] [--devfs /dev/rngd] [--chip N] [--pe-mask 1] [--bootloader F] [--firmware F] [--timeout-ms 60000]
The run directory defaults to $POLYDOOM_RUN; the arguments default to RUN/polydoom.args.
The compiled program lives in --cache DIR (default $POLYDOOM_RNGD_CACHE or /mnt/build/polydoom/rngd-cache,
one directory per guest name and entry set, keyed by the .poly size and mtime and this runner's size and mtime).
--program DIR runs a stored program (a --cache directory) in place of --poly.
--zero-mib N clears N MiB of heap above the static data before boot (device default 512; the emulator starts zeroed).
--chip N drives a card the own module serves; an absent --chip leases one free card for the device backend through
polylogy (reset, the own furiosa_rngd.ko beside this runner, bind) and releases it at exit; --pe-mask then counts
from the first PE of the leased cluster.
--bootloader and --firmware are read and kept as pass-through data; the own module brings the PE up through the
bootstrap upload.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Memory {
    Cached,
    Device,
}

struct Options {
    poly: Option<PathBuf>,
    iwad: Option<PathBuf>,
    args: Option<String>,
    run_dir: Option<PathBuf>,
    backend: String,
    tics: u32,
    frames: u64,
    linear_mib: u64,
    fast: bool,
    split: bool,
    memory: Memory,
    png: Option<PathBuf>,
    png_every: u64,
    cache: Option<PathBuf>,
    program: Option<PathBuf>,
    compile_only: bool,
    max_instructions: u64,
    count: bool,
    count_alias: bool,
    zero_mib: Option<u64>,
    devfs: PathBuf,
    chip: Option<u32>,
    pe_mask: u8,
    bootloader: PathBuf,
    firmware: PathBuf,
    timeout_ms: u64,
}

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2)
}

fn parse() -> Options {
    let mut options = Options {
        poly: None,
        iwad: None,
        args: None,
        run_dir: std::env::var_os("POLYDOOM_RUN").map(PathBuf::from),
        backend: "emulate".into(),
        tics: 0,
        frames: 0,
        linear_mib: 4096,
        fast: false,
        split: false,
        memory: Memory::Cached,
        png: None,
        png_every: 35,
        cache: None,
        program: None,
        compile_only: false,
        max_instructions: 0,
        count: true,
        count_alias: false,
        zero_mib: None,
        devfs: PathBuf::from("/dev/rngd"),
        chip: None,
        pe_mask: 1,
        bootloader: PathBuf::from(
            "/mnt/build/polytime-npu-work/marker-direct-stage/furiosa-opt-bootloader.signed",
        ),
        firmware: PathBuf::from(
            "/mnt/build/polytime-npu-work/marker-direct-stage/furiosa-opt-firmware.bin",
        ),
        timeout_ms: 60_000,
    };
    let mut args = std::env::args().skip(1);
    let value = |args: &mut std::iter::Skip<std::env::Args>| {
        args.next().unwrap_or_else(|| usage())
    };
    let number = |text: String| -> u64 {
        match text.strip_prefix("0x") {
            Some(hex) => u64::from_str_radix(hex, 16),
            None => text.parse(),
        }
        .unwrap_or_else(|_| usage())
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--poly" => options.poly = Some(value(&mut args).into()),
            "--iwad" => options.iwad = Some(value(&mut args).into()),
            "--args" => options.args = Some(value(&mut args)),
            "--run-dir" => options.run_dir = Some(value(&mut args).into()),
            "--backend" => options.backend = value(&mut args),
            "--tics" => options.tics = number(value(&mut args)) as u32,
            "--frames" => options.frames = number(value(&mut args)),
            "--linear-mib" => options.linear_mib = number(value(&mut args)),
            "--fast" => options.fast = true,
            "--split" => options.split = true,
            "--memory" => {
                options.memory = match value(&mut args).as_str() {
                    "cached" => Memory::Cached,
                    "device" => Memory::Device,
                    _ => usage(),
                }
            }
            "--png" => options.png = Some(value(&mut args).into()),
            "--png-every" => options.png_every = number(value(&mut args)),
            "--cache" => options.cache = Some(value(&mut args).into()),
            "--program" => options.program = Some(value(&mut args).into()),
            "--compile-only" => options.compile_only = true,
            "--max-instructions" => {
                options.max_instructions = number(value(&mut args))
            }
            "--no-count" => options.count = false,
            "--count-alias" => options.count_alias = true,
            "--zero-mib" => options.zero_mib = Some(number(value(&mut args))),
            "--devfs" => options.devfs = value(&mut args).into(),
            "--chip" => options.chip = Some(number(value(&mut args)) as u32),
            "--pe-mask" => options.pe_mask = number(value(&mut args)) as u8,
            "--bootloader" => options.bootloader = value(&mut args).into(),
            "--firmware" => options.firmware = value(&mut args).into(),
            "--timeout-ms" => options.timeout_ms = number(value(&mut args)),
            "-h" | "--help" => usage(),
            other => {
                eprintln!("polydoom-rngd: unknown option {other}");
                usage()
            }
        }
    }
    options
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn get_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap_or([0; 4]))
}

fn millions(value: u64) -> String {
    format!("{:.2}M", value as f64 / 1e6)
}

/// Where everything sits in the arena and in linear memory.
struct Layout {
    local: u64,
    texts: Vec<(String, u64)>,
    total: u64,
    call_block: u64,
    mailbox: u64,
    args: u64,
    wad: u64,
}

impl Layout {
    fn new(
        program: &Program,
        args_len: u64,
        wad_len: u64,
    ) -> Result<Self, String> {
        let linear = program.linear_memory_bytes;
        let local = linear;
        let mut cursor = linear + LOCAL_BYTES;
        let mut texts = Vec::new();
        for entry in &program.entries {
            cursor = cursor.next_multiple_of(TEXT_ALIGN);
            texts.push((entry.name.clone(), cursor));
            cursor += entry.text.len() as u64;
        }
        let total = cursor.next_multiple_of(2 << 20);
        // Host data sits above every guest frame when it fits there; a larger
        // WAD goes to the top of the heap range, HOST_BLOCK_GAP below its end,
        // which stays far above a DOOM heap (tens of MiB from the bottom).
        let need = CALL_BLOCK_BYTES
            + MAILBOX_BYTES as u64
            + args_len.next_multiple_of(64)
            + wad_len;
        let call_block = if program.host_area.0.next_multiple_of(64) + need
            <= program.host_area.1
        {
            program.host_area.0.next_multiple_of(64)
        } else {
            (program.heap_end - HOST_BLOCK_GAP - need) & !0xffff
        };
        if call_block < program.heap_base + (256 << 20) {
            return Err(format!(
                "the mailbox, arguments and WAD need {need:#x} bytes of linear memory"
            ));
        }
        let mailbox = call_block + CALL_BLOCK_BYTES;
        let args = mailbox + MAILBOX_BYTES as u64;
        let wad = (args + args_len).next_multiple_of(64);
        Ok(Self {
            local,
            texts,
            total,
            call_block,
            mailbox,
            args,
            wad,
        })
    }

    fn text(&self, name: &str) -> u64 {
        self.texts
            .iter()
            .find(|(text, _)| text == name)
            .map(|(_, offset)| *offset)
            .unwrap_or(0)
    }
}

/// Launch word builder for one run.
struct Launcher {
    base: u64,
    memory: Memory,
    local: u64,
    call_block: u64,
    sync_bytes: u64,
    launches: u64,
}

impl Launcher {
    fn words(
        &mut self,
        program: &Program,
        layout: &Layout,
        entry: Option<&str>,
        args: &[u64],
        flags: u64,
        range: (u64, u64),
    ) -> Result<Vec<u64>, String> {
        let mut words = vec![0_u64; launch::W_ARGS];
        let data = |offset: u64| match self.memory {
            Memory::Cached => launch::alias(self.base + offset),
            Memory::Device => self.base + offset,
        };
        words[launch::W_LINEAR] = data(0);
        if let Some(name) = entry {
            let entry = program.entry(name)?;
            words[launch::W_BODY] =
                launch::alias(self.base + layout.text(name))
                    + entry.entry_offset;
            words[launch::W_REGISTER_BYTES] =
                entry.register_file_bytes.next_multiple_of(16);
            if words[launch::W_REGISTER_BYTES] > REGISTER_FILE_RESERVE
                && self.memory == Memory::Cached
            {
                return Err(format!(
                    "{name} register file of {} bytes exceeds the reserve",
                    entry.register_file_bytes
                ));
            }
        }
        words[launch::W_RANGE] = launch::alias(self.base + range.0);
        words[launch::W_RANGE_BYTES] = range.1;
        if self.memory == Memory::Cached {
            words[launch::W_SYNC] = data(self.call_block);
            words[launch::W_SYNC_BYTES] = self.sync_bytes;
            words[launch::W_STACK_TOP] = data(self.local + LOCAL_BYTES);
            words[launch::W_REGISTER_FILE] = data(self.local);
        }
        words[launch::W_CALL_BLOCK] = data(self.call_block);
        words[launch::W_FLAGS] = flags;
        words[launch::W_ARGC] = args.len() as u64;
        words.extend_from_slice(args);
        self.launches += 1;
        Ok(words)
    }
}

/// Sums the stats of the launches inside one step.
fn add(total: &mut CallStats, stats: &CallStats) {
    total.seconds += stats.seconds;
    total.instructions += stats.instructions;
    total.hbm_loads += stats.hbm_loads;
    total.hbm_stores += stats.hbm_stores;
    total.cached_loads += stats.cached_loads;
    total.cached_stores += stats.cached_stores;
    total.reason = stats.reason.clone();
    total.pc = stats.pc;
    total.fault_address = stats.fault_address;
}

fn describe_pc(
    program: &Program,
    layout: &Layout,
    base: u64,
    pc: u64,
) -> String {
    for entry in &program.entries {
        let start = launch::alias(base + layout.text(&entry.name));
        if pc >= start && pc < start + entry.text.len() as u64 {
            return format!("{} text+{:#x}", entry.name, pc - start);
        }
    }
    if pc < 0x1000 {
        return format!("launcher+{pc:#x}");
    }
    format!("{pc:#x}")
}

struct Runner<'a> {
    pe: Box<dyn Pe + 'a>,
    program: &'a Program,
    layout: Layout,
    launcher: Launcher,
    mailbox_ptr: u64,
}

impl Runner<'_> {
    /// Calls one entry with the mailbox pointer; answers (stats, native status,
    /// R0, R1).
    fn call(
        &mut self,
        name: &str,
    ) -> Result<(CallStats, u64, u64, u64), String> {
        let words = self.launcher.words(
            self.program,
            &self.layout,
            Some(name),
            &[self.mailbox_ptr],
            0,
            (0, 0),
        )?;
        let stats = self.pe.launch(&words)?;
        let mut block = [0_u8; 24];
        self.pe.read(self.layout.call_block, &mut block)?;
        let status =
            u64::from_le_bytes(block[0..8].try_into().unwrap_or([0; 8]));
        let r0 = u64::from_le_bytes(block[8..16].try_into().unwrap_or([0; 8]));
        let r1 = u64::from_le_bytes(block[16..24].try_into().unwrap_or([0; 8]));
        if stats.reason != "exit" || status != 0 {
            let at = describe_pc(
                self.program,
                &self.layout,
                self.pe.arena_base(),
                stats.pc,
            );
            return Err(format!(
                "{name}: reason={} pc={at} fault_address={:#x} native_status={status} r0={r0:#x} r1={r1:#x} instructions={}",
                stats.reason, stats.fault_address, stats.instructions
            ));
        }
        // Clear the call block for the next launch.
        self.pe.write(self.layout.call_block, &[0_u8; 24])?;
        Ok((stats, status, r0, r1))
    }

    fn mailbox(&mut self) -> Result<Vec<u8>, String> {
        let mut bytes = vec![0_u8; MAILBOX_BYTES];
        self.pe.read(self.layout.mailbox, &mut bytes)?;
        Ok(bytes)
    }

    fn set_u32(&mut self, offset: usize, value: u32) -> Result<(), String> {
        self.pe
            .write(self.layout.mailbox + offset as u64, &value.to_le_bytes())
    }

    /// Prints and clears the console text.
    fn drain_console(&mut self, mailbox: &[u8]) -> Result<(), String> {
        let len = (get_u32(mailbox, OFF_CONSOLE_LEN) as usize).min(4096);
        if len > 0 {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(&mailbox[OFF_CONSOLE..OFF_CONSOLE + len]);
            let _ = out.flush();
            self.set_u32(OFF_CONSOLE_LEN, 0)?;
        }
        Ok(())
    }
}

fn read_args(options: &Options) -> String {
    if let Some(args) = &options.args {
        return args.clone();
    }
    options
        .run_dir
        .as_ref()
        .and_then(|dir| std::fs::read_to_string(dir.join("polydoom.args")).ok())
        .map(|text| text.trim().to_string())
        .unwrap_or_default()
}

/// The IWAD path and the argument text the guest receives (with `-iwad NAME`).
fn resolve_iwad(
    options: &Options,
    args: &str,
) -> Result<(PathBuf, String), String> {
    let words: Vec<&str> = args.split_whitespace().collect();
    let named = words
        .iter()
        .position(|word| *word == "-iwad")
        .and_then(|index| words.get(index + 1))
        .copied();
    let path = match (&options.iwad, named) {
        (Some(path), _) => path.clone(),
        (None, Some(name)) => {
            let direct = PathBuf::from(name);
            match &options.run_dir {
                Some(dir)
                    if !direct.is_absolute() && dir.join(name).exists() =>
                {
                    dir.join(name)
                }
                _ => direct,
            }
        }
        (None, None) => {
            return Err(
                "name the IWAD with --iwad or -iwad in the arguments".into()
            );
        }
    };
    let text = if named.is_some() {
        args.to_string()
    } else {
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        format!("-iwad {name} {args}").trim().to_string()
    };
    Ok((path, text))
}

fn open_backend(
    options: &Options,
    arena_bytes: u64,
) -> Result<Box<dyn Pe>, String> {
    match options.backend.as_str() {
        "emulate" => Ok(Box::new(backend::Emulated::new(
            arena_bytes,
            polydoom_rngd_emulate::Hooks {
                device: options.count,
                alias: options.count_alias,
            },
            options.max_instructions,
        )?)),
        #[cfg(feature = "device")]
        "device" => Ok(Box::new(backend::Device::open(
            polydoom_rngd_device::DeviceConfig {
                devfs: options.devfs.clone(),
                chip: options.chip,
                pe_mask: options.pe_mask,
                bootloader: options.bootloader.clone(),
                firmware: options.firmware.clone(),
                arena_bytes,
                timeout_ms: options.timeout_ms,
            },
        )?)),
        other => Err(format!("backend {other} is emulate or device")),
    }
}

fn frame_line(label: &str, stats: &CallStats) -> String {
    let mut line = format!("{label} backend_ms={:.1}", stats.seconds * 1e3);
    if stats.instructions > 0 {
        line.push_str(&format!(
            " instr={} hbm_ld={} hbm_st={} wb_ld={} wb_st={} ips={}",
            millions(stats.instructions),
            stats.hbm_loads,
            stats.hbm_stores,
            millions(stats.cached_loads),
            millions(stats.cached_stores),
            millions(
                (stats.instructions as f64 / stats.seconds.max(1e-9)) as u64
            )
        ));
    }
    line
}

fn save_png(dir: &Path, name: &str, mailbox: &[u8]) {
    let palette = &mailbox[OFF_FRAME_PALETTE..OFF_FRAME_PALETTE + 1024];
    let mut rgb = Vec::with_capacity(64000 * 3);
    for &index in &mailbox[OFF_FRAME_PIXELS..OFF_FRAME_PIXELS + 64000] {
        let at = usize::from(index) * 4;
        rgb.extend_from_slice(&palette[at..at + 3]);
    }
    let path = dir.join(name);
    match std::fs::write(&path, png::encode_rgb(320, 200, &rgb)) {
        Ok(()) => eprintln!("polydoom-rngd: shot {}", path.display()),
        Err(error) => {
            eprintln!("polydoom-rngd: shot {}: {error}", path.display())
        }
    }
}

fn run(options: Options) -> Result<(), String> {
    let names: Vec<String> = if options.split {
        vec![
            "polydoom_boot".into(),
            "polydoom_tic".into(),
            "polydoom_render".into(),
        ]
    } else {
        vec!["polydoom_boot".into(), "polydoom_frame".into()]
    };
    let settings = Settings {
        names: names.clone(),
        linear_memory_bytes: options.linear_mib << 20,
    };
    let program = match (&options.program, &options.poly) {
        (Some(dir), _) => program::open(dir)?,
        (None, Some(poly)) => {
            let cache = options.cache.clone().unwrap_or_else(|| {
                let stem = poly
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "guest".into());
                let root = std::env::var_os("POLYDOOM_RNGD_CACHE")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| {
                        PathBuf::from("/mnt/build/polydoom/rngd-cache")
                    });
                root.join(format!(
                    "{stem}.{}",
                    if options.split { "split" } else { "frame" }
                ))
            });
            program::obtain(poly, &settings, &cache)?
        }
        (None, None) => return Err(
            "name the guest with --poly or a compiled program with --program"
                .into(),
        ),
    };
    for name in &names {
        program.entry(name)?;
    }
    eprintln!(
        "polydoom-rngd: program {} ({}): linear {:#x}, heap [{:#x}, {:#x}), frames to {:#x}, host area [{:#x}, {:#x}), data {} B",
        program.cache.display(),
        if program.compile_seconds > 0.0 {
            format!("compiled in {:.1}s", program.compile_seconds)
        } else {
            "cached".into()
        },
        program.linear_memory_bytes,
        program.heap_base,
        program.heap_end,
        program.guest_stack_top,
        program.host_area.0,
        program.host_area.1,
        program.data.len()
    );
    for entry in &program.entries {
        eprintln!(
            "polydoom-rngd: entry {} text {} B, entry +{:#x}, register file {} B, native stack {}, guest frames to {:#x}, {} indirect targets",
            entry.name,
            entry.text.len(),
            entry.entry_offset,
            entry.register_file_bytes,
            if entry.native_stack_bytes == 0 {
                "dynamic".to_string()
            } else {
                format!("{} B", entry.native_stack_bytes)
            },
            entry.guest_stack_top,
            entry.indirect_entries
        );
    }
    if options.compile_only {
        return Ok(());
    }
    let args = read_args(&options);
    let (iwad_path, guest_args) = resolve_iwad(&options, &args)?;
    let wad = std::fs::read(&iwad_path)
        .map_err(|error| format!("iwad {}: {error}", iwad_path.display()))?;

    let args_bytes = guest_args.as_bytes().to_vec();
    let layout =
        Layout::new(&program, args_bytes.len() as u64, wad.len() as u64)?;
    let pe = open_backend(&options, layout.total)?;
    let base = pe.arena_base();
    eprintln!(
        "polydoom-rngd: backend {} arena {:#x}+{:#x} (text alias {:#x}), memory {}",
        pe.name(),
        base,
        layout.total,
        launch::alias(base),
        if options.memory == Memory::Cached {
            "cached (write-back alias)"
        } else {
            "device (uncached HBM)"
        }
    );
    let launcher = Launcher {
        base,
        memory: options.memory,
        local: layout.local,
        call_block: layout.call_block,
        sync_bytes: CALL_BLOCK_BYTES + MAILBOX_BYTES as u64,
        launches: 0,
    };
    let mut runner = Runner {
        pe,
        program: &program,
        mailbox_ptr: layout.mailbox,
        layout,
        launcher,
    };

    // Linear memory: static data, zero heap, host area contents.
    let loaded = Instant::now();
    runner.pe.write(0, &program.data)?;
    for entry in &program.entries {
        let offset = runner.layout.text(&entry.name);
        runner.pe.write(offset, &entry.text)?;
    }
    // A device arena holds whatever HBM held before; the guest allocator
    // takes fresh heap pages as zero, so the heap start is cleared.
    let zero_mib = options.zero_mib.unwrap_or(if options.backend == "device" {
        512
    } else {
        0
    });
    let data_end = program.data.len() as u64;
    let zero_end = (program.heap_base + (zero_mib << 20))
        .min(program.heap_end)
        .max(data_end);
    if zero_end > data_end {
        let chunk = vec![0_u8; 16 << 20];
        let mut at = data_end;
        while at < zero_end {
            let n = (zero_end - at).min(chunk.len() as u64);
            runner.pe.write(at, &chunk[..n as usize])?;
            at += n;
        }
    }
    runner.pe.write(runner.layout.args, &args_bytes)?;
    runner.pe.write(runner.layout.wad, &wad)?;
    let mut mailbox = vec![0_u8; MAILBOX_BYTES];
    put_u32(&mut mailbox, OFF_MAGIC, MAGIC);
    put_u32(&mut mailbox, OFF_LAYOUT, LAYOUT);
    put_u32(&mut mailbox, OFF_TIC_LIMIT, options.tics);
    put_u32(&mut mailbox, OFF_WAD_PTR, runner.layout.wad as u32);
    put_u32(&mut mailbox, OFF_WAD_LEN, wad.len() as u32);
    put_u32(&mut mailbox, OFF_ARGS_PTR, runner.layout.args as u32);
    put_u32(&mut mailbox, OFF_ARGS_LEN, args_bytes.len() as u32);
    runner
        .pe
        .write(runner.layout.call_block, &[0_u8; CALL_BLOCK_BYTES as usize])?;
    runner.pe.write(runner.layout.mailbox, &mailbox)?;
    eprintln!(
        "polydoom-rngd: placed data, {} text bytes, args \"{}\", WAD {} ({} B) at {:#x}, mailbox at {:#x} in {:.2}s",
        program
            .entries
            .iter()
            .map(|entry| entry.text.len())
            .sum::<usize>(),
        guest_args,
        iwad_path.display(),
        wad.len(),
        runner.layout.wad,
        runner.layout.mailbox,
        loaded.elapsed().as_secs_f64()
    );

    // Run directory endpoints.
    let frame_file = match &options.run_dir {
        Some(dir) => {
            std::fs::create_dir_all(dir).map_err(|error| {
                format!("run dir {}: {error}", dir.display())
            })?;
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(dir.join("frame"))
                .map_err(|error| format!("frame: {error}"))?;
            if file.metadata().map(|meta| meta.len()).unwrap_or(0)
                < FRAME_BYTES as u64
            {
                file.set_len(FRAME_BYTES as u64)
                    .map_err(|error| format!("frame: {error}"))?;
            }
            file.write_all_at(&0_u32.to_le_bytes(), FRAME_END as u64)
                .map_err(|error| format!("frame: {error}"))?;
            Some(file)
        }
        None => None,
    };
    let input_file = options
        .run_dir
        .as_ref()
        .and_then(|dir| File::open(dir.join("input")).ok());
    if let Some(dir) = &options.png {
        std::fs::create_dir_all(dir)
            .map_err(|error| format!("png dir {}: {error}", dir.display()))?;
    }

    // Drop every PE cache line over the bytes the host wrote (static data;
    // host area through the text) and the instruction cache.
    let upper = (
        runner.layout.call_block,
        runner.layout.total - runner.layout.call_block,
    );
    let data_range = (0, zero_end.next_multiple_of(64));
    let mut prepare = CallStats::default();
    for (index, range) in [data_range, upper].into_iter().enumerate() {
        let flags = launch::FLAG_SKIP_BODY
            | launch::FLAG_DISCARD_RANGE
            | if index == 0 { launch::FLAG_IC_IALLU } else { 0 };
        let words = runner.launcher.words(
            runner.program,
            &runner.layout,
            None,
            &[],
            flags,
            range,
        )?;
        let stats = runner.pe.launch(&words)?;
        if stats.reason != "exit" {
            return Err(format!(
                "cache preparation launch: {} at {:#x}",
                stats.reason, stats.pc
            ));
        }
        add(&mut prepare, &stats);
    }
    eprintln!(
        "polydoom-rngd: cache preparation {:.1} ms, {} launcher instructions",
        prepare.seconds * 1e3,
        prepare.instructions
    );

    // Boot.
    let started = Instant::now();
    let (boot, _, r0, _) = runner.call("polydoom_boot")?;
    let state = runner.mailbox()?;
    runner.drain_console(&state)?;
    println!(
        "{}",
        frame_line(
            &format!(
                "rngd boot result={} status={} gametic={}",
                r0 as i32,
                get_u32(&state, OFF_STATUS),
                get_u32(&state, OFF_GAMETIC)
            ),
            &boot
        )
    );
    if r0 as i32 != 0 {
        return Err(format!("boot answered {}", r0 as i32));
    }

    // Frames.
    let loop_start = Instant::now();
    let mut last_seq = get_u32(&state, OFF_FRAME_SEQ);
    let mut steps: u64 = 0;
    let mut drawn: u64 = 0;
    let mut total = CallStats::default();
    let mut last_state: Vec<u8>;
    let mut input = vec![0_u8; INPUT_BYTES];
    let status = loop {
        let clock = if options.fast {
            ((steps + 1) * 1000 + 34) / 35
        } else {
            loop_start.elapsed().as_millis() as u64
        };
        runner.set_u32(OFF_CLOCK_MS, clock as u32)?;
        if let Some(file) = &input_file {
            if file.read_exact_at(&mut input, 0).is_ok() {
                runner.pe.write(
                    runner.layout.mailbox + OFF_INPUT_WRITE as u64,
                    &input,
                )?;
            }
        }
        let mut step = CallStats::default();
        let mut split_note = String::new();
        if options.split {
            let (stats, _, r0, _) = runner.call("polydoom_tic")?;
            add(&mut step, &stats);
            split_note = format!(
                " tic_ms={:.1} tic_instr={}",
                stats.seconds * 1e3,
                millions(stats.instructions)
            );
            if r0 as i32 == 0 {
                let (stats, _, _, _) = runner.call("polydoom_render")?;
                add(&mut step, &stats);
                split_note.push_str(&format!(
                    " render_ms={:.1} render_instr={}",
                    stats.seconds * 1e3,
                    millions(stats.instructions)
                ));
            }
        } else {
            let (stats, _, _, _) = runner.call("polydoom_frame")?;
            add(&mut step, &stats);
        }
        add(&mut total, &step);
        steps += 1;
        let state = runner.mailbox()?;
        runner.drain_console(&state)?;
        let seq = get_u32(&state, OFF_FRAME_SEQ);
        let gametic = get_u32(&state, OFF_GAMETIC);
        let status = get_u32(&state, OFF_STATUS);
        if seq != last_seq {
            last_seq = seq;
            drawn += 1;
            if let Some(file) = &frame_file {
                let _ = file.write_all_at(
                    &state[OFF_FRAME_TIC..OFF_FRAME_SEQ + FRAME_BYTES],
                    4,
                );
                let _ = file.write_all_at(&seq.to_le_bytes(), 0);
            }
            if let Some(dir) = &options.png {
                if drawn == 1
                    || (options.png_every > 0 && drawn % options.png_every == 0)
                {
                    save_png(
                        dir,
                        &format!("rngd-seq{seq:06}-tic{gametic:06}.png"),
                        &state,
                    );
                }
            }
        }
        println!(
            "{}{split_note}",
            frame_line(
                &format!(
                    "rngd step {steps} seq={seq} gametic={gametic} status={status}"
                ),
                &step
            )
        );
        last_state = state;
        if status != 0 {
            break status;
        }
        if options.frames > 0 && drawn >= options.frames {
            break 0;
        }
        if !options.fast {
            let due =
                loop_start + Duration::from_millis(((steps + 1) * 1000) / 35);
            let now = Instant::now();
            if due > now {
                std::thread::sleep(due - now);
            }
        }
    };
    // A watch window on RUN/frame closes on this word.
    if let Some(file) = &frame_file {
        let _ = file.write_all_at(&(END_RUN | status).to_le_bytes(), FRAME_END as u64);
    }
    if let Some(dir) = &options.png {
        let seq = get_u32(&last_state, OFF_FRAME_SEQ);
        save_png(
            dir,
            &format!(
                "rngd-last-seq{seq:06}-tic{:06}.png",
                get_u32(&last_state, OFF_GAMETIC)
            ),
            &last_state,
        );
    }

    // Write the lines the guest dirtied back to HBM before the session ends:
    // the low 256 MiB (static data and the used heap) and the upper range.
    let mut flush = CallStats::default();
    for range in [(0, 256 << 20), upper] {
        let words = runner.launcher.words(
            runner.program,
            &runner.layout,
            None,
            &[],
            launch::FLAG_SKIP_BODY | launch::FLAG_CLEAN_RANGE,
            range,
        )?;
        add(&mut flush, &runner.pe.launch(&words)?);
    }

    let wall = started.elapsed().as_secs_f64();
    // Heap high-water mark: the last MiB above the static data that holds a
    // nonzero byte (first GiB), the span a device run needs cleared.
    let mut heap_high = 0_u64;
    if runner.pe.name() == "emulate" {
        let mut chunk = vec![0_u8; 1 << 20];
        let mut at = program.heap_base & !0xfffff;
        while at < (1 << 30).min(program.heap_end) {
            runner.pe.read(at, &mut chunk)?;
            if chunk.iter().any(|byte| *byte != 0) {
                heap_high = at + (1 << 20);
            }
            at += 1 << 20;
        }
    }
    let per = |value: u64| if steps > 0 { value / steps } else { 0 };
    println!(
        "rngd summary: backend={} memory={} status={} ({}) steps={steps} frames={drawn} gametic={} wall={wall:.2}s \
         backend_s={:.2} per_step_ms={:.1} instr_per_step={} hbm_ld_per_step={} hbm_st_per_step={} wb_ld_per_step={} wb_st_per_step={} \
         boot_instr={} boot_ms={:.1} flush_ms={:.1} heap_high_mib={}",
        runner.pe.name(),
        if options.memory == Memory::Cached {
            "cached"
        } else {
            "device"
        },
        status,
        STATUS_NAMES
            .get(status as usize)
            .copied()
            .unwrap_or("other"),
        get_u32(&last_state, OFF_GAMETIC),
        total.seconds,
        if steps > 0 {
            total.seconds * 1e3 / steps as f64
        } else {
            0.0
        },
        millions(per(total.instructions)),
        per(total.hbm_loads),
        per(total.hbm_stores),
        millions(per(total.cached_loads)),
        millions(per(total.cached_stores)),
        millions(boot.instructions),
        boot.seconds * 1e3,
        flush.seconds * 1e3,
        heap_high >> 20
    );
    Ok(())
}

fn main() {
    let options = parse();
    let run_dir = options.run_dir.clone();
    if let Err(error) = run(options) {
        eprintln!("polydoom-rngd: {error}");
        if let Some(file) = run_dir.and_then(|dir| {
            OpenOptions::new().write(true).open(dir.join("frame")).ok()
        }) {
            let _ = file.write_all_at(&END_ERROR.to_le_bytes(), FRAME_END as u64);
        }
        std::process::exit(1);
    }
}
