//! `rngd-emulate`: runs RNGD PE task code on the emulated PE.
//!
//! - `rngd-emulate routine [ITERATIONS] [--misalign] [--relaxed]` runs the
//!   built-in `pe_loop` routine (SCM + HBM loop, exit through `[0xfffc0]`).
//! - `rngd-emulate raw DIR [--arg VALUE]... [--max N] [--relaxed]` enters a raw
//!   lowering written by `rngd-lower-dump` with guest registers r0.. = args.
//! - `rngd-emulate probe DIR [--frames N] [--pgm OUT] [--relaxed]` renders
//!   frames with the lowered rngd probe `render_frame(world, fb)`.
//! - `rngd-emulate task DIR [--frames N] [--pgm OUT] [--relaxed]` renders
//!   frames through the full EDF task (`task.bin` from `rngd-lower-dump ...
//!   task`): slot 0 = linear memory at HBM offset 0, slot 3 = native stack.

use std::path::PathBuf;

use polydoom_rngd_emulate::{
    HBM_BASE, PE_LOOP, PeEmulator, PeExit, RawImage, RawLayout,
    TASK_SLOT_TABLE, TASK_STACK_TOP, words_to_bytes,
};

fn report(label: &str, exit: &PeExit) {
    println!(
        "{label}: reason={} x0=0x{:x} pc=0x{:x} fault_address=0x{:x} instructions={} hbm_loads={} hbm_stores={} host_ms={:.3} instructions_per_second={:.0}",
        exit.reason,
        exit.x0,
        exit.pc,
        exit.fault_address,
        exit.instructions,
        exit.hbm_loads,
        exit.hbm_stores,
        exit.host_seconds * 1e3,
        exit.instructions_per_second(),
    );
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|arg| arg == name)
}

fn option(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|arg| arg == name)
        .and_then(|at| args.get(at + 1))
        .cloned()
}

fn number(text: &str) -> Result<u64, String> {
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse::<u64>(),
    }
    .map_err(|error| format!("{text}: {error}"))
}

fn routine(args: &[String]) -> Result<(), String> {
    let iterations = args
        .first()
        .filter(|arg| !arg.starts_with("--"))
        .map(|arg| number(arg))
        .transpose()?
        .unwrap_or(10_000_000);
    let mut pe = PeEmulator::new(16 << 20)?;
    pe.strict_alignment = !flag(args, "--relaxed");
    pe.write(0, &words_to_bytes(&PE_LOOP))?;
    let scm_buffer = 0x8_0000;
    let hbm_buffer =
        HBM_BASE + 0x1000 + if flag(args, "--misalign") { 4 } else { 0 };
    let exit = pe.run(
        0,
        TASK_STACK_TOP,
        &[(0, iterations), (1, scm_buffer), (2, hbm_buffer)],
        0,
    )?;
    report("routine", &exit);
    println!(
        "routine: iterations={iterations} sum=0x{:x} tuc_head=0x{:x} scm[0]=0x{:x} hbm[0]=0x{:x}",
        pe.read_u64(scm_buffer + 2048)?,
        pe.read_u64(scm_buffer + 2056)?,
        pe.read_u64(scm_buffer)?,
        pe.read_u64(hbm_buffer)?
    );
    Ok(())
}

fn raw(args: &[String]) -> Result<(), String> {
    let dir = PathBuf::from(args.first().ok_or("raw DIR")?);
    let image = RawImage::load(&dir)?;
    let mut values = Vec::new();
    for (at, arg) in args.iter().enumerate() {
        if arg == "--arg" {
            values.push(number(args.get(at + 1).ok_or("--arg VALUE")?)?);
        }
    }
    let max = option(args, "--max")
        .map(|text| number(&text))
        .transpose()?
        .unwrap_or(0);
    let mut pe = PeEmulator::new(64 << 20)?;
    pe.strict_alignment = !flag(args, "--relaxed");
    let layout = RawLayout::default();
    pe.load_raw(&image, &layout)?;
    let exit = pe.call_raw(&image, &layout, &values, max)?;
    report(&image.name, &exit);
    for n in 0..4 {
        println!("r{n}=0x{:x}", pe.guest_register(&layout, n)?);
    }
    Ok(())
}

const SCREEN: u64 = 320 * 200;
const WORLD: u64 = 0x1_0000;
const NODES: u64 = 0x1_1000;
const COLORMAPS: u64 = 0x1_3000;
const TEXTURE: u64 = 0x1_6000;
const FRAMEBUFFER: u64 = 0x1_7000;

/// Guest inputs of the rngd probe (`rngd_design/probe/src/lib.rs`
/// `probe_frame`) in polyasm32 layout: 4-byte pointers, 20-byte nodes.
fn probe_world(
    pe: &mut PeEmulator,
    view_x: i32,
    view_y: i32,
) -> Result<(), String> {
    const NF_SUBSECTOR: u16 = 0x8000;
    let count: u16 = 255;
    let mut nodes = Vec::new();
    for index in (0..count).rev() {
        let child = |slot: u16| -> u16 {
            let next = index * 2 + slot;
            if next < index || next >= count {
                NF_SUBSECTOR | next
            } else {
                next
            }
        };
        for value in [
            i32::from(index) << 16,
            i32::from(index % 13) << 16,
            (i32::from(index % 5) + 1) << 16,
            (i32::from(index % 3) - 1) << 16,
        ] {
            nodes.extend_from_slice(&value.to_le_bytes());
        }
        nodes.extend_from_slice(&child(0).to_le_bytes());
        nodes.extend_from_slice(&child(1).to_le_bytes());
    }
    let colormaps: Vec<u8> = (0..34 * 256).map(|i| (i % 251) as u8).collect();
    let texture: Vec<u8> = (0..128).map(|i: u32| (i * 7) as u8).collect();
    let mut world = Vec::new();
    for word in [
        NODES as u32,
        u32::from(count),
        COLORMAPS as u32,
        TEXTURE as u32,
        (view_x << 16) as u32,
        (view_y << 16) as u32,
        12,
        0,
    ] {
        world.extend_from_slice(&word.to_le_bytes());
    }
    pe.write(HBM_BASE + NODES, &nodes)?;
    pe.write(HBM_BASE + COLORMAPS, &colormaps)?;
    pe.write(HBM_BASE + TEXTURE, &texture)?;
    pe.write(HBM_BASE + WORLD, &world)
}

fn probe(args: &[String]) -> Result<(), String> {
    let dir = PathBuf::from(args.first().ok_or("probe DIR")?);
    let image = RawImage::load(&dir)?;
    let frames = option(args, "--frames")
        .map(|text| number(&text))
        .transpose()?
        .unwrap_or(10);
    let mut pe = PeEmulator::new(16 << 20)?;
    pe.strict_alignment = !flag(args, "--relaxed");
    let layout = RawLayout::default();
    pe.load_raw(&image, &layout)?;
    println!(
        "probe: {} text={} data={} register_file={} linear_memory={} guest_stack_top={}",
        image.name,
        image.text.len(),
        image.data.len(),
        image.register_file_bytes,
        image.linear_memory_bytes,
        image.guest_stack_top
    );
    let mut total_instructions = 0_u64;
    let mut total_seconds = 0_f64;
    for frame in 0..frames {
        probe_world(&mut pe, 3 + frame as i32, 4)?;
        let exit = pe.call_raw(&image, &layout, &[WORLD, FRAMEBUFFER], 0)?;
        report(&format!("frame {frame}"), &exit);
        if exit.reason != "exit" {
            break;
        }
        if frame > 0 {
            total_instructions += exit.instructions;
            total_seconds += exit.host_seconds;
        }
    }
    if frames > 1 && total_seconds > 0.0 {
        println!(
            "probe: steady frames={} instructions={} host_ms={:.3} instructions_per_second={:.0}",
            frames - 1,
            total_instructions,
            total_seconds * 1e3,
            total_instructions as f64 / total_seconds
        );
    }
    let mut framebuffer = vec![0_u8; SCREEN as usize];
    pe.read(HBM_BASE + FRAMEBUFFER, &mut framebuffer)?;
    let lit = framebuffer.iter().filter(|&&byte| byte != 0).count();
    println!("probe: framebuffer nonzero_pixels={lit}/{SCREEN}");
    if let Some(path) = option(args, "--pgm") {
        let mut pgm = b"P5\n320 200\n255\n".to_vec();
        pgm.extend_from_slice(&framebuffer);
        std::fs::write(&path, pgm)
            .map_err(|error| format!("{path}: {error}"))?;
        println!("probe: wrote {path}");
    }
    Ok(())
}

/// Full EDF task run of the probe's `render_task(&TaskArgs { world, fb })`.
fn task(args: &[String]) -> Result<(), String> {
    let dir = PathBuf::from(args.first().ok_or("task DIR")?);
    let image = RawImage::load(&dir)?;
    if image.task.is_empty() {
        return Err(format!("{} holds no task.bin", dir.display()));
    }
    let frames = option(args, "--frames")
        .map(|text| number(&text))
        .transpose()?
        .unwrap_or(10);
    let stack_offset = 0x0100_0000_u64;
    let mut pe = PeEmulator::new(32 << 20)?;
    pe.strict_alignment = !flag(args, "--relaxed");
    pe.write(HBM_BASE, &image.data)?;
    println!(
        "task: {} task_bytes={} slot_table=0x{TASK_SLOT_TABLE:x} slots=[0x0, 0x0, 0x0, 0x{stack_offset:x}]",
        image.name,
        image.task.len()
    );
    let mut total_instructions = 0_u64;
    let mut total_seconds = 0_f64;
    for frame in 0..frames {
        probe_world(&mut pe, 3 + frame as i32, 4)?;
        let exit = pe.run_task(&image.task, &[0, 0, 0, stack_offset], 0)?;
        report(&format!("task frame {frame}"), &exit);
        if exit.reason != "exit" {
            break;
        }
        if frame > 0 {
            total_instructions += exit.instructions;
            total_seconds += exit.host_seconds;
        }
    }
    if frames > 1 && total_seconds > 0.0 {
        println!(
            "task: steady frames={} instructions={} host_ms={:.3} instructions_per_second={:.0}",
            frames - 1,
            total_instructions,
            total_seconds * 1e3,
            total_instructions as f64 / total_seconds
        );
    }
    let mut framebuffer = vec![0_u8; SCREEN as usize];
    pe.read(HBM_BASE + FRAMEBUFFER, &mut framebuffer)?;
    let lit = framebuffer.iter().filter(|&&byte| byte != 0).count();
    println!(
        "task: framebuffer nonzero_pixels={lit}/{SCREEN} invocation_words=[0x{:x}, 0x{:x}]",
        pe.read_u64(HBM_BASE + 0xf000)?,
        pe.read_u64(HBM_BASE + 0xf008)?
    );
    if let Some(path) = option(args, "--pgm") {
        let mut pgm = b"P5\n320 200\n255\n".to_vec();
        pgm.extend_from_slice(&framebuffer);
        std::fs::write(&path, pgm)
            .map_err(|error| format!("{path}: {error}"))?;
        println!("task: wrote {path}");
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rest = args.get(1..).unwrap_or(&[]);
    let outcome = match args.first().map(String::as_str) {
        Some("routine") => routine(rest),
        Some("raw") => raw(rest),
        Some("probe") => probe(rest),
        Some("task") => task(rest),
        _ => Err("usage: rngd-emulate routine [ITERATIONS] [--misalign] [--relaxed] | raw DIR [--arg V]... [--max N] [--relaxed] | probe DIR [--frames N] [--pgm OUT] [--relaxed] | task DIR [--frames N] [--pgm OUT] [--relaxed]".to_string()),
    };
    if let Err(error) = outcome {
        eprintln!("rngd-emulate: {error}");
        std::process::exit(1);
    }
}
