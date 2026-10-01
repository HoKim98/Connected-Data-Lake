use std::{collections::BTreeMap, path::PathBuf, process::ExitCode};

use polytime_machine_npu::runtime::pe_bootstrap;

fn emit() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let mut options = BTreeMap::new();
    while let Some(key) = args.next() {
        if !["--output", "--chip", "--lead-pe", "--peer", "--peers", "--pe-mask", "--fusion-mask", "--kind"].contains(&key.as_str()) {
            return Err(format!("unknown image option: {key}"));
        }
        let value = args.next().ok_or_else(|| format!("missing value for {key}"))?;
        options.insert(key, value);
    }
    let number = |name: &str, default: u32| -> Result<u32, String> {
        options.get(name).map_or(Ok(default), |value| value.parse().map_err(|_| format!("integer {name}")))
    };
    let output = PathBuf::from(options.get("--output").ok_or(
        "usage: polytime-npu-image --output IMAGE.bin [--chip N --lead-pe N --peer N --peers N --pe-mask N]")?);
    let lead = u8::try_from(number("--lead-pe", 0)?).map_err(|_| "lead PE range")?;
    if lead >= 8 { return Err("lead PE range".to_owned()); }
    let mask = u8::try_from(number("--pe-mask", 1 << lead)?).map_err(|_| "PE mask range")?;
    let image = match options.get("--kind").map(String::as_str).unwrap_or("pe") {
        "management-atu" => pe_bootstrap::emit_management_atu(mask, number("--peer", 0)?,
            number("--fusion-mask", u32::from(mask))?)?,
        "pe" => pe_bootstrap::bind_image(&pe_bootstrap::emit_image()?, number("--chip", 0)?, lead,
            number("--peer", 0)?, number("--peers", 1)?, mask, &pe_bootstrap::PeControls::default())?,
        _ => return Err("image kind".to_owned()),
    };
    if let Some(parent) = output.parent().filter(|value| !value.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    std::fs::write(&output, &image).map_err(|error| error.to_string())?;
    println!("{}: {} bytes", output.display(), image.len());
    Ok(())
}

fn main() -> ExitCode {
    match emit() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => { eprintln!("{error}"); ExitCode::FAILURE }
    }
}
