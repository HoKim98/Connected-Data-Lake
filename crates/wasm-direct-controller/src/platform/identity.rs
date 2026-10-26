//! Native identity and volume labels do not start a census task.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
pub async fn machine_id() -> String {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Registry::{
            HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW,
        };
        let key: Vec<u16> = "SOFTWARE\\Microsoft\\Cryptography"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let value: Vec<u16> =
            "MachineGuid".encode_utf16().chain(Some(0)).collect();
        let mut buffer = [0u16; 256];
        let mut length = 512u32;
        // Native OS identity bootstrap; buffers remain live for the registry
        // read.
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                core::ptr::null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut length,
            )
        };
        if status == 0 {
            let end = buffer
                .iter()
                .position(|unit| *unit == 0)
                .unwrap_or(buffer.len());
            if let Ok(value) = String::from_utf16(&buffer[..end])
                && !value.is_empty()
            {
                return value;
            }
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(identity) = polylogy_probe::sysfs::text("/etc/machine-id").await
        && !identity.trim().is_empty()
    {
        return identity.trim().to_string();
    }
    super::hostname()
        .await
        .unwrap_or_else(|| String::from("local"))
}

pub fn volume_name(name: &str, mount: &str) -> String {
    let mount = mount.trim_end_matches(['/', '\\']);
    if mount.len() == 2
        && mount.as_bytes()[0].is_ascii_alphabetic()
        && mount.as_bytes()[1] == b':'
    {
        let label = name
            .strip_suffix(&format!("({mount})"))
            .unwrap_or(name)
            .trim();
        let internal =
            label.strip_prefix("PhysicalDrive").is_some_and(|index| {
                !index.is_empty()
                    && index.bytes().all(|byte| byte.is_ascii_digit())
            });
        let label = if label.is_empty() || internal {
            "로컬 디스크"
        } else {
            label
        };
        return format!("{label} ({mount})");
    }
    if mount.is_empty() || mount == "/host" {
        return String::from("시스템 볼륨 (/)");
    }
    if name.trim().is_empty() {
        mount.into()
    } else {
        name.into()
    }
}
