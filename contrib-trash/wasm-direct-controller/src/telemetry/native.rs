use alloc::{collections::BTreeMap, string::String};

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라. 고유 UUID 를 지원하는 경우
// 그 값을 그대로 사용하고, 그렇지 않다면 식별가능하고 불변하며 고유한 물리적
// 값들을 활용해 재현가능한 UUID 를 사용하라." These volume queries run only in
// the native inventory helper.
#[cfg(not(target_os = "linux"))]
pub(super) fn volume_id(path: &str) -> String {
    cfg_select! {
        windows => {
            use alloc::{format, vec::Vec};
            use windows_sys::Win32::Storage::FileSystem::{
                GetVolumeInformationW, GetVolumeNameForVolumeMountPointW,
            };
            let path: Vec<u16> = path.encode_utf16().chain([0]).collect();
            let mut name = [0u16; 64];
            // SAFETY: Both UTF-16 buffers remain live throughout the native call.
            if unsafe {
                GetVolumeNameForVolumeMountPointW(
                    path.as_ptr(),
                    name.as_mut_ptr(),
                    name.len() as u32,
                )
            } != 0
            {
                let length = name
                    .iter()
                    .position(|unit| *unit == 0)
                    .unwrap_or(name.len());
                let name = String::from_utf16_lossy(&name[..length]);
                if let Some(value) = name
                    .strip_prefix("\\\\?\\Volume{")
                    .and_then(|value| value.strip_suffix("}\\"))
                {
                    if let Some(uuid) = wasm_direct_console::identity::native(value)
                    {
                        return uuid;
                    }
                }
            }
            let mut serial = 0;
            // SAFETY: Only the volume serial output is requested.
            if unsafe {
                GetVolumeInformationW(
                    path.as_ptr(),
                    core::ptr::null_mut(),
                    0,
                    &mut serial,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    0,
                )
            } != 0
            {
                return format!("volume-serial:{serial:08x}");
            }
        }
        target_os = "macos" => {
            use alloc::{ffi::CString, format};
            if let Ok(path) = CString::new(path) {
                // 교시: "고유 UUID 를 지원하는 경우 그 값을 그대로 사용하고"
                // APFS and HFS+ answer the native volume UUID of the mount.
                let mut list = libc::attrlist {
                    bitmapcount: libc::ATTR_BIT_MAP_COUNT,
                    reserved: 0,
                    commonattr: 0,
                    volattr: libc::ATTR_VOL_INFO | libc::ATTR_VOL_UUID,
                    dirattr: 0,
                    fileattr: 0,
                    forkattr: 0,
                };
                let mut buffer = [0u32; 5];
                // SAFETY: getattrlist writes the length word and the uuid_t
                // into the live buffer of the requested size.
                if unsafe {
                    libc::getattrlist(
                        path.as_ptr(),
                        core::ptr::addr_of_mut!(list).cast(),
                        buffer.as_mut_ptr().cast(),
                        core::mem::size_of_val(&buffer),
                        0,
                    )
                } == 0
                {
                    let mut id = [0u8; 16];
                    // SAFETY: the uuid_t follows the length word in the buffer.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            buffer[1..].as_ptr().cast::<u8>(),
                            id.as_mut_ptr(),
                            id.len(),
                        )
                    };
                    return wasm_direct_fs::hex(&id);
                }
                let mut stat = core::mem::MaybeUninit::<libc::statfs>::uninit();
                // SAFETY: statfs writes the complete SDK structure on success.
                if unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) } == 0 {
                    let stat = unsafe { stat.assume_init() };
                    let mut id = [0u8; core::mem::size_of::<libc::fsid_t>()];
                    // SAFETY: fsid_t is an initialized, opaque native identifier.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            core::ptr::addr_of!(stat.f_fsid).cast::<u8>(),
                            id.as_mut_ptr(),
                            id.len(),
                        )
                    };
                    return format!("fsid:{}", wasm_direct_fs::hex(&id));
                }
            }
        }
        unix => {
            use alloc::{ffi::CString, format};
            if let Ok(path) = CString::new(path) {
                let mut stat = core::mem::MaybeUninit::<libc::statfs>::uninit();
                // SAFETY: statfs writes the complete SDK structure on success.
                if unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) } == 0 {
                    let stat = unsafe { stat.assume_init() };
                    let mut id = [0u8; core::mem::size_of::<libc::fsid_t>()];
                    // SAFETY: fsid_t is an initialized, opaque native identifier.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            core::ptr::addr_of!(stat.f_fsid).cast::<u8>(),
                            id.as_mut_ptr(),
                            id.len(),
                        )
                    };
                    return format!("fsid:{}", wasm_direct_fs::hex(&id));
                }
            }
        }
    }
    String::new()
}

#[derive(Copy, Clone, Debug, Default)]
pub(super) struct Link {
    pub receive: Option<u64>,
    pub transmit: Option<u64>,
}

fn capacity(value: u64) -> Option<u64> {
    (value != 0 && value != u64::MAX).then_some(value)
}

/// Native monotonic counter, in nanoseconds. Wall-clock adjustments must not
/// change the interval used for a byte rate.
pub(crate) fn now() -> Option<u64> {
    cfg_select! {
        windows => {
            use windows_sys::Win32::System::Performance::{
                QueryPerformanceCounter, QueryPerformanceFrequency,
            };
            let mut counter = 0;
            let mut frequency = 0;
            // The core IOCP clock uses the same performance-counter conversion.
            // SAFETY: Both output pointers refer to initialized local integers.
            if unsafe { QueryPerformanceCounter(&mut counter) } == 0
                || unsafe { QueryPerformanceFrequency(&mut frequency) } == 0
                || counter < 0
                || frequency <= 0
            {
                return None;
            }
            let nanos = u128::from(counter.cast_unsigned()) * 1_000_000_000
                / u128::from(frequency.cast_unsigned());
            nanos.try_into().ok()
        }
        unix => {
            let mut value = core::mem::MaybeUninit::<libc::timespec>::uninit();
            // SAFETY: The kernel fills a timespec at the declared output pointer.
            if unsafe {
                libc::clock_gettime(libc::CLOCK_MONOTONIC, value.as_mut_ptr())
            } != 0
            {
                return None;
            }
            let value = unsafe { value.assume_init() };
            u64::try_from(value.tv_sec)
                .ok()?
                .checked_mul(1_000_000_000)?
                .checked_add(u64::try_from(value.tv_nsec).ok()?)
        }
    }
}

pub(super) async fn links(names: &[String]) -> BTreeMap<String, Link> {
    cfg_select! {
        target_os = "linux" => {
            let mut links = BTreeMap::new();
            for name in names {
                if name.contains(['/', '\\', '\0'])
                    || matches!(name.as_str(), "." | "..")
                {
                    continue;
                }
                let path = alloc::format!("/sys/class/net/{name}/speed");
                let value = polylogy_probe::sysfs::text(&path)
                    .await
                    .and_then(|value| value.trim().parse::<u64>().ok())
                    .and_then(|value| value.checked_mul(1_000_000))
                    .and_then(capacity);
                links.insert(
                    name.clone(),
                    Link {
                        receive: value,
                        transmit: value,
                    },
                );
            }
            links
        }
        windows => {
            use windows_sys::Win32::NetworkManagement::IpHelper::{
                FreeMibTable, GetIfTable2, MIB_IF_TABLE2,
            };
            struct Table(*mut MIB_IF_TABLE2);
            impl Drop for Table {
                fn drop(&mut self) {
                    // SAFETY: GetIfTable2 allocated this table; the guard owns it.
                    unsafe { FreeMibTable(self.0.cast()) };
                }
            }
            let mut links = BTreeMap::new();
            let mut table = core::ptr::null_mut();
            // SAFETY: The API receives a valid output pointer for its allocation.
            if unsafe { GetIfTable2(&mut table) } != 0 || table.is_null() {
                return links;
            }
            let table = Table(table);
            // SAFETY: Table uses the SDK's aligned row layout and declared count.
            let rows = unsafe {
                core::slice::from_raw_parts(
                    (*table.0).Table.as_ptr(),
                    (*table.0).NumEntries as usize,
                )
            };
            for row in rows {
                let end = row
                    .Alias
                    .iter()
                    .position(|unit| *unit == 0)
                    .unwrap_or(row.Alias.len());
                let Ok(name) = String::from_utf16(&row.Alias[..end]) else {
                    continue;
                };
                if names.contains(&name) {
                    links.insert(
                        name,
                        Link {
                            receive: capacity(row.ReceiveLinkSpeed),
                            transmit: capacity(row.TransmitLinkSpeed),
                        },
                    );
                }
            }
            links
        }
        target_os = "macos" => {
            let mut links = BTreeMap::new();
            for name in names {
                let Ok(encoded) = alloc::ffi::CString::new(name.as_bytes()) else {
                    continue;
                };
                // SAFETY: The interface name is NUL-terminated for the OS call.
                let index = unsafe { libc::if_nametoindex(encoded.as_ptr()) };
                if index == 0 {
                    continue;
                }
                let Ok(index) = i32::try_from(index) else {
                    continue;
                };
                let mut mib = [
                    libc::CTL_NET,
                    libc::PF_LINK,
                    libc::NETLINK_GENERIC,
                    libc::IFMIB_IFDATA,
                    index,
                    libc::IFDATA_GENERAL,
                ];
                let mut data = core::mem::MaybeUninit::<libc::ifmibdata>::uninit();
                let mut length = core::mem::size_of::<libc::ifmibdata>();
                // SAFETY: sysctl writes at most length bytes into the sized buffer.
                let status = unsafe {
                    libc::sysctl(
                        mib.as_mut_ptr(),
                        mib.len() as u32,
                        data.as_mut_ptr().cast(),
                        &mut length,
                        core::ptr::null_mut(),
                        0,
                    )
                };
                if status != 0 || length < core::mem::size_of::<libc::ifmibdata>() {
                    continue;
                }
                let data = unsafe { data.assume_init() };
                let value = capacity(data.ifmd_data.ifi_baudrate);
                links.insert(
                    name.clone(),
                    Link {
                        receive: value,
                        transmit: value,
                    },
                );
            }
            links
        }
    }
}
