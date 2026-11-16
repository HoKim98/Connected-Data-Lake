//! Native identity and volume labels do not start a census task.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
pub async fn machine_id() -> String {
    cfg_select! {
        windows => {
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
            // Native OS identity bootstrap; buffers remain live for the
            // registry read.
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
        target_os = "linux" => {
            // 교시: "식별가능하고 불변하며 고유한 물리적 값들을 활용해
            // 재현가능한 UUID 를 사용하라."
            // Every container of one image carries the image's
            // /etc/machine-id, so a container answers its own container id.
            if let Some(value) = polylogy_probe::sysfs::text(
                super::consts::CONTAINER_IDENTITY_PATH,
            )
            .await
                && let Some(container) = value.lines().find_map(|line| {
                    line.strip_prefix(super::consts::CONTAINER_IDENTITY_FIELD)?
                        .strip_suffix('"')
                        .filter(|value| !value.is_empty())
                })
            {
                return container.to_string();
            }
            if let Some(identity) =
                polylogy_probe::sysfs::text("/etc/machine-id").await
                && wasm_direct_console::identity::native(&identity).is_some()
            {
                return identity.trim().to_string();
            }
            // 교시: "해당 UUID 는 당연히 머신별 고유값이어야 한다."
            // An image that ships a placeholder /etc/machine-id names every
            // container of that image alike, so the addresses of the
            // machine's physical network devices name the machine.
            let mut addresses = Vec::new();
            for name in
                polylogy_probe::sysfs::names(super::consts::NETWORK_DEVICES)
                    .await
            {
                let device = polylogy_probe::sysfs::join(
                    super::consts::NETWORK_DEVICES,
                    &name,
                );
                if polylogy_probe::sysfs::exists(&polylogy_probe::sysfs::join(
                    &device,
                    super::consts::NETWORK_DEVICE_LINK,
                ))
                .await
                    && let Some(address) = polylogy_probe::sysfs::text(
                        &polylogy_probe::sysfs::join(
                            &device,
                            super::consts::NETWORK_DEVICE_ADDRESS,
                        ),
                    )
                    .await
                {
                    addresses.push(address.trim().to_string());
                }
            }
            if !addresses.is_empty() {
                addresses.sort();
                addresses.dedup();
                let components: Vec<&str> =
                    addresses.iter().map(String::as_str).collect();
                return wasm_direct_console::identity::hardware(
                    super::consts::MACHINE_KIND,
                    &components,
                )
                .replace('-', "");
            }
        }
        _ => {}
    }
    super::hostname()
        .await
        .unwrap_or_else(|| String::from("local"))
}

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라. 고유 UUID 를 지원하는
// 경우 그 값을 그대로 사용하고"
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) async fn machine_uuid() -> String {
    use wasm_direct_console::identity;

    cfg_select! {
        target_os = "linux" => {
            // 교시: "고유 UUID 를 지원하는 경우 그 값을 그대로 사용하고,
            // 그렇지 않다면 식별가능하고 불변하며 고유한 물리적 값들을 활용해
            // 재현가능한 UUID 를 사용하라."
            // An isolated container retains its native machine identity even
            // when the host exposes its physical DMI attributes inside that
            // container.
            if let Some(value) = polylogy_probe::sysfs::text(
                super::consts::CONTAINER_IDENTITY_PATH,
            )
            .await
                && let Some(container) = value.lines().find_map(|line| {
                    line.strip_prefix(super::consts::CONTAINER_IDENTITY_FIELD)?
                        .strip_suffix('"')
                        .filter(|value| !value.is_empty())
                })
            {
                let machine = machine_id().await;
                return identity::native(&machine).unwrap_or_else(|| {
                    identity::hardware(
                        super::consts::CONTAINER_IDENTITY_KIND,
                        &[container],
                    )
                });
            }
            if let Some(value) =
                polylogy_probe::sysfs::text(super::consts::MACHINE_UUID_PATH)
                    .await
                && let Some(uuid) = identity::native(&value)
            {
                return uuid;
            }
        }
        target_os = "macos" => {
            // The kernel answers the IOPlatformUUID of the host.
            let mut id = [0u8; 16];
            let wait = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: gethostuuid writes the complete 16-byte uuid_t on
            // success.
            if unsafe { libc::gethostuuid(id.as_mut_ptr(), &wait) } == 0
                && let Some(uuid) = identity::native(&wasm_direct_fs::hex(&id))
            {
                return uuid;
            }
        }
    }
    let machine = machine_id().await;
    identity::native(&machine)
        .unwrap_or_else(|| identity::hardware("machine", &[&machine]))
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
        return String::from("System volume (/)");
    }
    if name.trim().is_empty() {
        mount.into()
    } else {
        name.into()
    }
}
