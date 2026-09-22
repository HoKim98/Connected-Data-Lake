//! Execute bounded, owned-window instruction research fixtures.
//! A successful launch is recorded separately from matching expected output.
use polytime_machine_npu::arch::furiosa::rngd::runtime::Session;
use std::{error::Error, path::Path, time::Duration};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 4 {
        return Err(
            "usage: rngd-instruction-probe CHIP BOOT FIRMWARE FIXTURES".into(),
        );
    }
    let chip = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let firmware = std::fs::read(&args[2])?;
    let root = Path::new(&args[3]);
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("manifest.json"))?)?;
    let mut session =
        Session::open(chip, &boot, &firmware, Duration::from_secs(3))?;
    for fixture in manifest.as_array().ok_or("fixtures must be an array")? {
        let name = fixture["name"].as_str().ok_or("fixture has no name")?;
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err("invalid fixture name".into());
        }
        let code = std::fs::read(root.join(format!("{name}.bin")))?;
        let size = fixture["output_bytes"]
            .as_u64()
            .ok_or("missing output size")?;
        if size == 0 || size > 65536 || size % 32 != 0 {
            return Err("invalid output size".into());
        }
        let mut output = vec![0_u8; usize::try_from(size)?];
        let initial = vec![0_u8; output.len()];
        // Fixtures are reviewed task images, restricted by the generator to
        // the runtime's exclusive PE, TUC, and owned SRAM/DRAM windows.
        let status = unsafe {
            session.execute_task(
                &code,
                &[(0xc010400000, &initial)],
                0xc010400000,
                &mut output,
            )
        };
        let words: Vec<_> = output
            .as_chunks::<8>()
            .0
            .iter()
            .map(|b| u64::from_le_bytes(*b))
            .collect();
        let matches = fixture
            .get("expected_u64")
            .and_then(|v| v.as_array())
            .map(|expected| {
                expected.len() == words.len()
                    && expected
                        .iter()
                        .zip(&words)
                        .all(|(a, b)| a.as_u64() == Some(*b))
            });
        println!(
            "{}",
            serde_json::json!({"name": name, "status": format!("{status:?}"), "launch_passed": status.is_ok(), "expected_output_matches": matches, "output_u64": words})
        );
        if status.is_err() {
            drop(session);
            session =
                Session::open(chip, &boot, &firmware, Duration::from_secs(3))?;
        }
    }
    Ok(())
}
