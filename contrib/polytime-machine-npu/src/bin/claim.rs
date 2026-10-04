//! Claim free RNGD cards through a polylogy lease, start the own PE runtime
//! on them and release them; `--class` prints the RNGD accelerator class
//! polylogy schedules by.

use std::{process::ExitCode, time::{Duration, Instant}};

use polytime_machine_npu::runtime::{ClaimRequest, DeviceClaim, DriverConfig, claim, pe_bootstrap};

fn run() -> Result<(), String> {
    if std::env::args().nth(1).as_deref() == Some("--class") {
        let class = claim::rngd_class(claim::locate_module().ok().as_deref());
        let text = serde_json::to_string_pretty(&class).map_err(|error| error.to_string())?;
        println!("{text}");
        return Ok(());
    }
    let mut args = std::env::args().skip(1);
    let (mut chips, mut clusters, mut hold) = (1usize, 1usize, 0u64);
    while let Some(key) = args.next() {
        let value = args.next().ok_or_else(|| format!("missing value for {key}"))?;
        let number = value.parse::<u64>().map_err(|_| format!("integer {key}"))?;
        match key.as_str() {
            "--chips" => chips = number as usize,
            "--clusters" => clusters = number as usize,
            "--hold-ms" => hold = number,
            _ => return Err(format!(
                "usage: polytime-npu-claim [--chips N] [--clusters N] [--hold-ms N] | --class; {key}")),
        }
    }
    let started = Instant::now();
    let lap = |label: &str, since: Instant| println!("{label} {:.3} ms", since.elapsed().as_secs_f64() * 1e3);
    let claim = DeviceClaim::acquire(ClaimRequest { chips, clusters_per_chip: clusters })
        .map_err(|error| format!("claim: {error}"))?;
    lap("claim", started);
    println!("lease {}", claim.lease().id);
    for function in claim.functions() {
        println!("function {} chip {} pe_mask {:#04x}", function.address, function.chip, function.pe_mask);
    }
    let image = pe_bootstrap::emit_image()?;
    let template = DriverConfig { cache_programs: true, ..DriverConfig::default() };
    let mut sessions = claim.open_sessions(&template).map_err(|error| format!("open: {error}"))?;
    drop(claim);
    for session in &mut sessions {
        let phase = Instant::now();
        session.configure_window().map_err(|error| format!("window: {error}"))?;
        lap("window", phase);
        let phase = Instant::now();
        session.upload_bootstrap(&image).map_err(|error| format!("bootstrap: {error}"))?;
        lap("bootstrap", phase);
        let phase = Instant::now();
        session.start_pe().map_err(|error| format!("PE start: {error}"))?;
        lap("pe-start", phase);
        for group in 0..session.group_count() {
            let mask = session.group_mask(group).unwrap_or(0);
            println!("chip {} group {group} mask {mask:#04x} runtime ready", session.config().chip);
            for row in session.boot_report(mask).map_err(|error| format!("boot report: {error}"))? {
                println!("{row}");
            }
        }
    }
    std::thread::sleep(Duration::from_millis(hold));
    let phase = Instant::now();
    drop(sessions);
    lap("release", phase);
    println!("module loaded after release: {}", std::path::Path::new("/sys/module/furiosa_rngd").exists());
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => { eprintln!("{error}"); ExitCode::FAILURE }
    }
}
