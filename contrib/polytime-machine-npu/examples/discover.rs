//! Read-only discovery against the host's actual sysfs.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let devices =
        polytime_machine_npu::device::discover(std::path::Path::new("/sys"))?;
    for device in &devices {
        println!(
            "{} npu{} {}",
            device.architecture.name(),
            device.index,
            device.address
        );
    }
    if devices.is_empty() {
        return Err("no Furiosa devices discovered".into());
    }
    Ok(())
}
