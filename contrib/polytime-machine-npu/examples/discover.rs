//! Read-only discovery against the host's actual sysfs.

use std::io::Write;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let devices =
        polytime_machine_npu::device::discover(std::path::Path::new("/sys"))?;
    let mut stdout = std::io::stdout().lock();
    for device in &devices {
        writeln!(
            stdout,
            "{} npu{} {}",
            device.architecture.name(),
            device.index,
            device.address
        )?;
    }
    if devices.is_empty() {
        return Err("the sysfs root lists zero Furiosa devices".into());
    }
    Ok(())
}
