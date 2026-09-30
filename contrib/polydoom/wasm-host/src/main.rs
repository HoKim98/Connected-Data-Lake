//! A standalone Wasmtime host for the `polydoom/pure-*` works of a wasm32
//! polydoom module. It runs next to `wasm-direct` and bypasses it: the
//! module's host seams stay closed (every host import traps), the IWAD goes
//! straight into the guest's station buffer, and the timer is this process's
//! monotonic clock around each work.
//!
//! The engine configuration copies `wasm-direct`'s `WasmtimeEngineBuilder`
//! (Cranelift at `Speed`, inlining on, bounds by guard pages).
//!
//! ```text
//! polydoom-wasm-host MODULE(.wasm|.cwasm) --wad doom1.wad --mode w1|w2 --out DIR [--rep N]
//!                    [--memory-size BYTES] [--save-cwasm PATH]
//! ```
//!
//! W0 is the `pure-boot-w-1`/`pure-boot-w-2` work, W1/W2 the `pure-loop` work
//! on the same instance. The final frame (65032 bytes, the `RUN/frame`
//! layout) lands in `DIR/<mode>-final.frame` and the guest console text in
//! `DIR/<mode>.console`.

use std::{env, fs, path::PathBuf, process::ExitCode, time::Instant};

use wasmtime::{
    Config, Engine, ExternType, Inlining, InstanceAllocationStrategy, Instance, Linker, Memory,
    Module, OptLevel, Result, Store, Val, ValType,
};

const STATION_MAGIC: &[u8; 16] = b"POLYDOOM-STATION";
const STATION_LAYOUT: u32 = 1;
const OFF_WAD_CAPACITY: usize = 20;
const OFF_WAD_LEN: usize = 24;
const OFF_BOOT: usize = 32;
const OFF_STATUS: usize = 36;
const OFF_STEPS: usize = 40;
const OFF_FIRST_GAMETIC: usize = 44;
const OFF_LAST_GAMETIC: usize = 48;
const OFF_WAD_PTR: usize = 52;
const OFF_MAILBOX_PTR: usize = 56;

const MAILBOX_OFF_FRAME: usize = 564;
const FRAME_BYTES: usize = 65032;
const MAILBOX_OFF_CONSOLE_LEN: usize = 65596;
const MAILBOX_OFF_CONSOLE: usize = 65600;
const CONSOLE_BYTES: usize = 4096;

/// `GuestFutureLayout<u32>`: three (size, align) pairs.
const FUTURE_LAYOUT_BYTES: i32 = 24;
const FUTURE_LAYOUT_ALIGN: i32 = 4;

struct Options {
    module: PathBuf,
    wad: PathBuf,
    mode: String,
    out: PathBuf,
    rep: u32,
    memory_size: u64,
    save_cwasm: Option<PathBuf>,
}

fn options() -> Option<Options> {
    let mut args = env::args().skip(1);
    let mut options = Options {
        module: PathBuf::new(),
        wad: PathBuf::from("doom1.wad"),
        mode: String::from("w1"),
        out: PathBuf::from("."),
        rep: 1,
        memory_size: 1 << 30,
        save_cwasm: None,
    };
    let mut module = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--wad" => options.wad = PathBuf::from(args.next()?),
            "--mode" => options.mode = args.next()?,
            "--out" => options.out = PathBuf::from(args.next()?),
            "--rep" => options.rep = args.next()?.parse().ok()?,
            "--memory-size" => options.memory_size = args.next()?.parse().ok()?,
            "--save-cwasm" => options.save_cwasm = Some(PathBuf::from(args.next()?)),
            _ => module = Some(PathBuf::from(arg)),
        }
    }
    options.module = module?;
    Some(options)
}

fn engine(memory_size: u64) -> Result<Engine> {
    let mut config = Config::new();
    config.allocation_strategy(InstanceAllocationStrategy::OnDemand);
    config.compiler_inlining(Inlining::Yes);
    config.cranelift_opt_level(OptLevel::Speed);
    config.parallel_compilation(true);
    config.signals_based_traps(true);
    config.table_lazy_init(false);
    config.wasm_bulk_memory(true);
    config.wasm_simd(true);
    config.consume_fuel(false);
    config.epoch_interruption(false);
    config.guard_before_linear_memory(true);
    config.memory_guard_size(4 * 1024 * 1024 * 1024);
    config.memory_init_cow(false);
    config.memory_may_move(false);
    config.memory_reservation(memory_size);
    config.memory_reservation_for_growth(memory_size);
    Engine::new(&config)
}

fn read_u32(memory: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(memory[at..at + 4].try_into().unwrap())
}

fn write_u32(memory: &mut [u8], at: usize, value: u32) {
    memory[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// Finds the station by its magic and layout number.
fn station(memory: &[u8]) -> Option<usize> {
    memory
        .windows(STATION_MAGIC.len())
        .enumerate()
        .filter(|(_, window)| *window == STATION_MAGIC)
        .map(|(at, _)| at)
        .find(|&at| at + 64 <= memory.len() && read_u32(memory, at + 16) == STATION_LAYOUT)
}

/// Drives one work through the `wasm-direct` work ABI and answers its wall
/// time in microseconds.
fn drive(store: &mut Store<()>, instance: &Instance, name: &str) -> Result<f64> {
    let alloc = instance.get_typed_func::<(i32, i32), i32>(&mut *store, "wasm-direct::alloc::alloc")?;
    let layout = alloc.call(&mut *store, (FUTURE_LAYOUT_BYTES, FUTURE_LAYOUT_ALIGN))?;
    let prefix = format!("wasm-direct::guest::polydoom::{name}");
    let work_alloc = instance.get_typed_func::<i32, i32>(&mut *store, &format!("{prefix}::alloc"))?;
    let start = instance.get_typed_func::<i32, u32>(&mut *store, &format!("{prefix}::start"))?;
    let poll = instance.get_typed_func::<i32, u32>(&mut *store, &format!("{prefix}::poll"))?;
    let future = work_alloc.call(&mut *store, layout)?;
    let began = Instant::now();
    let mut state = start.call(&mut *store, future)?;
    while state == 0 {
        state = poll.call(&mut *store, future)?;
    }
    Ok(began.elapsed().as_secs_f64() * 1e6)
}

fn run(options: Options) -> Result<()> {
    let engine = engine(options.memory_size)?;
    let loaded = Instant::now();
    let is_cwasm = options.module.extension().is_some_and(|ext| ext == "cwasm");
    let module = if is_cwasm {
        // SAFETY: the artifact is one `--save-cwasm` wrote with this engine
        // configuration.
        unsafe { Module::deserialize_file(&engine, &options.module)? }
    } else {
        Module::from_file(&engine, &options.module)?
    };
    let load_ms = loaded.elapsed().as_secs_f64() * 1e3;
    if let Some(path) = &options.save_cwasm {
        fs::write(path, module.serialize()?)?;
        println!("polydoom-wasm-host: compiled {} in {load_ms:.1} ms into {}", options.module.display(), path.display());
        return Ok(());
    }

    let mut linker: Linker<()> = Linker::new(&engine);
    for import in module.imports() {
        let (ExternType::Func(ty), "env") = (import.ty(), import.module()) else { continue };
        if !import.name().starts_with("wasm-direct::runtime::") {
            continue;
        }
        let answers_id = import.name() == "wasm-direct::runtime::current::id";
        linker.func_new("env", import.name(), ty.clone(), move |_, _, results| {
            for (slot, ty) in results.iter_mut().zip(ty.results()) {
                *slot = match (ty, answers_id) {
                    (ValType::I64, true) => Val::I64(1),
                    (ValType::I64, false) => Val::I64(0),
                    (_, true) => Val::I32(1),
                    _ => Val::I32(0),
                };
            }
            Ok(())
        })?;
    }
    linker.define_unknown_imports_as_traps(&module)?;

    let mut store = Store::new(&engine, ());
    let instantiated = Instant::now();
    let instance = linker.instantiate(&mut store, &module)?;
    let instantiate_ms = instantiated.elapsed().as_secs_f64() * 1e3;
    let memory: Memory = instance.get_memory(&mut store, "memory").expect("memory export");

    let wad = fs::read(&options.wad)?;
    let placed = Instant::now();
    let base = {
        let bytes = memory.data_mut(&mut store);
        let base = station(bytes).expect("station magic in linear memory");
        let capacity = read_u32(bytes, base + OFF_WAD_CAPACITY) as usize;
        assert!(wad.len() <= capacity, "the IWAD outgrows the station buffer");
        let wad_ptr = read_u32(bytes, base + OFF_WAD_PTR) as usize;
        bytes[wad_ptr..wad_ptr + wad.len()].copy_from_slice(&wad);
        write_u32(bytes, base + OFF_WAD_LEN, wad.len() as u32);
        base
    };
    let wad_us = placed.elapsed().as_secs_f64() * 1e6;

    let (boot_work, label) = if options.mode == "w2" { ("pure-boot-w-2", "w2") } else { ("pure-boot-w-1", "w1") };
    let boot_us = match drive(&mut store, &instance, boot_work) {
        Ok(boot_us) => boot_us,
        Err(error) => {
            let bytes = memory.data(&store);
            let mailbox = read_u32(bytes, base + OFF_MAILBOX_PTR) as usize;
            let console_len = (read_u32(bytes, mailbox + MAILBOX_OFF_CONSOLE_LEN) as usize).min(CONSOLE_BYTES);
            let console = &bytes[mailbox + MAILBOX_OFF_CONSOLE..mailbox + MAILBOX_OFF_CONSOLE + console_len];
            eprintln!("polydoom-wasm-host: console at the trap:\n{}", String::from_utf8_lossy(console));
            let words: Vec<u32> = (0..16).map(|index| read_u32(bytes, base + 4 * index)).collect();
            let head: Vec<u32> = (0..12).map(|index| read_u32(bytes, mailbox + 4 * index)).collect();
            eprintln!("polydoom-wasm-host: station at {base:#x} words {words:x?}");
            eprintln!("polydoom-wasm-host: mailbox at {mailbox:#x} head {head:x?} memory {:#x}", bytes.len());
            return Err(error);
        }
    };
    let boot = read_u32(memory.data(&store), base + OFF_BOOT) as i32;
    println!(
        "polydoom-wasm-host: rep {} module {} load_ms {load_ms:.1} instantiate_ms {instantiate_ms:.1} wad_bytes {} wad_write_us {wad_us:.0}",
        options.rep,
        options.module.display(),
        wad.len()
    );
    println!("polydoom-wasm-host: w0 boot_us {boot_us:.0} boot {boot}");
    if boot != 0 {
        eprintln!("polydoom-wasm-host: boot answered {boot}");
    }
    let loop_us = drive(&mut store, &instance, "pure-loop")?;

    let bytes = memory.data(&store);
    let steps = read_u32(bytes, base + OFF_STEPS);
    let first = read_u32(bytes, base + OFF_FIRST_GAMETIC);
    let last = read_u32(bytes, base + OFF_LAST_GAMETIC);
    let status = read_u32(bytes, base + OFF_STATUS);
    println!(
        "polydoom-wasm-host: {label} steps {steps} tics {} first_gametic {first} last_gametic {last} loop_us {loop_us:.0} status {status}",
        last.wrapping_sub(first)
    );
    let mailbox = read_u32(bytes, base + OFF_MAILBOX_PTR) as usize;
    let frame = &bytes[mailbox + MAILBOX_OFF_FRAME..mailbox + MAILBOX_OFF_FRAME + FRAME_BYTES];
    fs::create_dir_all(&options.out)?;
    fs::write(options.out.join(format!("{label}-final.frame")), frame)?;
    let console_len = (read_u32(bytes, mailbox + MAILBOX_OFF_CONSOLE_LEN) as usize).min(CONSOLE_BYTES);
    let console = &bytes[mailbox + MAILBOX_OFF_CONSOLE..mailbox + MAILBOX_OFF_CONSOLE + console_len];
    fs::write(options.out.join(format!("{label}.console")), console)?;
    println!(
        "polydoom-wasm-host: frame {label}-final.frame seq {} gametic {} console_bytes {console_len}",
        read_u32(frame, 0),
        read_u32(frame, 4)
    );
    Ok(())
}

fn main() -> ExitCode {
    let Some(options) = options() else {
        eprintln!("usage: polydoom-wasm-host MODULE --wad PATH --mode w1|w2 --out DIR [--rep N] [--memory-size BYTES] [--save-cwasm PATH]");
        return ExitCode::from(2);
    };
    match run(options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("polydoom-wasm-host: {error:?}");
            ExitCode::FAILURE
        }
    }
}
