//! Native inventory for the one-shot Host probe. Device queries stay outside
//! the resident runtime that may serve the volumes being inspected.
use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::{mem, net::IpAddr, ptr};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_direct_console::telemetry::Disk;
use wasm_direct_core::{
    error::{Error, bail},
    result::Result,
};
use windows_sys::Win32::{
    Foundation::*,
    NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
    Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, NlnsIncomplete, NlnsUnreachable,
        SOCKADDR_INET,
    },
    Storage::FileSystem::*,
    System::{
        IO::DeviceIoControl,
        Ioctl::{self, *},
    },
};

#[derive(Deserialize, Serialize)]
pub struct Snapshot {
    pub(super) volumes: Vec<Disk>,
    pub(super) topology: Value,
    pub(super) blocks: Vec<Value>,
    pub(super) machine_uuid: Option<String>,
}

struct Table<T>(*mut T);
impl<T> Drop for Table<T> {
    fn drop(&mut self) {
        // SAFETY: An IP Helper table owns the allocation returned by the API.
        if !self.0.is_null() {
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }
}

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: The guard owns a successful CreateFileW result.
        unsafe { CloseHandle(self.0) };
    }
}

pub(super) async fn read(settings: &crate::Settings) -> Result<Snapshot> {
    let result = settings
        .tools()
        .probe(crate::tool::Probe::Inventory)
        .await?;
    if !result.ok() {
        bail!(
            InvalidData,
            "Windows inventory could not be read: {}",
            result.reason()
        );
    }
    Ok(serde_json::from_str(&result.stdout)?)
}

/// Only the native helper entry point calls synchronous OS inventory APIs.
// 교시: "추가 교시하기 전까지 WSL 는 컨트롤러 관여 금지다."
pub fn snapshot() -> Result<Snapshot> {
    let volumes = crate::telemetry::disk_snapshot();
    Ok(Snapshot {
        topology: topology()?,
        blocks: blocks(&volumes)?,
        volumes,
        machine_uuid: machine_uuid(),
    })
}

fn topology() -> Result<Value> {
    // 교시: "Unsupported, Other 같은 코드는 STATUS.md 에서 각각
    // 부재/구현중 상태가 아니라면 사용할 수 없다."
    let mut interfaces = ptr::null_mut();
    // SAFETY: The output pointer receives the API-owned, aligned table.
    let status = unsafe { GetIfTable2(&mut interfaces) };
    if status != 0 || interfaces.is_null() {
        return Err(Error::from_raw_os_error(if status == 0 {
            ERROR_INVALID_DATA as i32
        } else {
            status as i32
        }));
    }
    let interfaces = Table(interfaces);
    let mut names = BTreeMap::new();
    let mut identifiers = BTreeMap::new();
    // 교시: "모든 리소스 상태는 신호등 트리아지로 표현한다."
    let mut links = BTreeMap::new();
    // SAFETY: SDK row alignment and count describe the allocated table.
    for row in unsafe {
        core::slice::from_raw_parts(
            (*interfaces.0).Table.as_ptr(),
            (*interfaces.0).NumEntries as usize,
        )
    } {
        let end = row
            .Alias
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(row.Alias.len());
        names.insert(
            row.InterfaceIndex,
            String::from_utf16_lossy(&row.Alias[..end]),
        );
        identifiers.insert(
            String::from_utf16_lossy(&row.Alias[..end]),
            guid(row.InterfaceGuid),
        );
        links.insert(guid(row.InterfaceGuid), row.OperStatus == IfOperStatusUp);
    }
    let mut routes = ptr::null_mut();
    // SAFETY: AF_UNSPEC includes both IP families in the returned table.
    let status = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut routes) };
    if (status != 0 && status != ERROR_NOT_FOUND)
        || (status == 0 && routes.is_null())
    {
        return Err(Error::from_raw_os_error(if status == 0 {
            ERROR_INVALID_DATA as i32
        } else {
            status as i32
        }));
    }
    let routes = Table(routes);
    let mut observed_routes = Vec::new();
    let rows = if status == ERROR_NOT_FOUND {
        &[]
    } else {
        // SAFETY: SDK row alignment and count describe the allocated table.
        unsafe {
            core::slice::from_raw_parts(
                (*routes.0).Table.as_ptr(),
                (*routes.0).NumEntries as usize,
            )
        }
    };
    for row in rows {
        let (Some(destination), Some(next)) = (
            address(&row.DestinationPrefix.Prefix),
            address(&row.NextHop),
        ) else {
            continue;
        };
        observed_routes.push(json!({
            "DestinationPrefix": format!("{destination}/{}", row.DestinationPrefix.PrefixLength),
            "NextHop": next.to_string(),
            "InterfaceAlias": names.get(&row.InterfaceIndex),
            "InterfaceIndex": row.InterfaceIndex,
            "RouteMetric": row.Metric,
        }));
    }
    let mut neighbors = ptr::null_mut();
    // SAFETY: The output pointer receives the API-owned, aligned table.
    let status = unsafe { GetIpNetTable2(AF_UNSPEC, &mut neighbors) };
    if (status != 0 && status != ERROR_NOT_FOUND)
        || (status == 0 && neighbors.is_null())
    {
        return Err(Error::from_raw_os_error(if status == 0 {
            ERROR_INVALID_DATA as i32
        } else {
            status as i32
        }));
    }
    let neighbors = Table(neighbors);
    let mut observed_neighbors = Vec::new();
    let rows = if status == ERROR_NOT_FOUND {
        &[]
    } else {
        // SAFETY: SDK row alignment and count describe the allocated table.
        unsafe {
            core::slice::from_raw_parts(
                (*neighbors.0).Table.as_ptr(),
                (*neighbors.0).NumEntries as usize,
            )
        }
    };
    for row in rows {
        let Some(address) = address(&row.Address) else {
            continue;
        };
        let length = usize::try_from(row.PhysicalAddressLength)
            .unwrap_or(usize::MAX)
            .min(row.PhysicalAddress.len());
        // 교시: "로컬 네트워크 토폴로지 자동 조사"
        // Unresolved ARP entries and multicast destinations are not peers.
        if matches!(row.State, NlnsIncomplete | NlnsUnreachable)
            || address.is_unspecified()
            || address.is_multicast()
            || address.is_loopback()
            || length == 0
            || row.PhysicalAddress[0] & 1 != 0
            || row.PhysicalAddress[..length].iter().all(|byte| *byte == 0)
        {
            continue;
        }
        let mac = row.PhysicalAddress[..length]
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join("-");
        observed_neighbors.push(json!({
            "IPAddress": address.to_string(),
            "LinkLayerAddress": mac,
            "InterfaceAlias": names.get(&row.InterfaceIndex),
            "InterfaceIndex": row.InterfaceIndex,
            "State": row.State,
        }));
    }
    Ok(
        json!({"routes": observed_routes, "neighbors": observed_neighbors, "interfaces": identifiers, "links": links}),
    )
}

// 교시: "고유 UUID 를 지원하는 경우 그 값을 그대로 사용하고"
fn guid(value: windows_sys::core::GUID) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        value.data1,
        value.data2,
        value.data3,
        value.data4[0],
        value.data4[1],
        value.data4[2],
        value.data4[3],
        value.data4[4],
        value.data4[5],
        value.data4[6],
        value.data4[7]
    )
}

fn machine_uuid() -> Option<String> {
    use windows_sys::Win32::System::SystemInformation::{
        GetSystemFirmwareTable, RSMB,
    };
    // SAFETY: The first call queries the required size; the second owns that
    // buffer.
    let length = unsafe { GetSystemFirmwareTable(RSMB, 0, ptr::null_mut(), 0) };
    if length < 8 {
        return None;
    }
    let mut bytes = vec![0u8; length as usize];
    if unsafe { GetSystemFirmwareTable(RSMB, 0, bytes.as_mut_ptr(), length) }
        != length
    {
        return None;
    }
    let mut offset = 8;
    while let Some(header) = bytes.get(offset..offset + 4) {
        let length = header[1] as usize;
        if length < 4 {
            break;
        }
        if header[0] == 1 && length >= 24 {
            let value = field::<windows_sys::core::GUID>(&bytes, offset + 8)?;
            return wasm_direct_console::identity::native(&guid(value));
        }
        offset += length;
        while bytes
            .get(offset..offset + 2)
            .is_some_and(|pair| pair != [0, 0])
        {
            offset += 1;
        }
        offset += 2;
    }
    None
}

fn address(address: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: The family tag selects the corresponding SDK union member.
    unsafe {
        match address.si_family {
            AF_INET => Some(IpAddr::from(
                address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            )),
            AF_INET6 => Some(IpAddr::from(address.Ipv6.sin6_addr.u.Byte)),
            _ => None,
        }
    }
}

fn blocks(volumes: &[Disk]) -> Result<Vec<Value>> {
    let mut names = vec![0u16; 4096];
    let length = loop {
        // SAFETY: The mutable buffer is valid for the declared UTF-16 count.
        let length = unsafe {
            QueryDosDeviceW(ptr::null(), names.as_mut_ptr(), names.len() as u32)
        };
        if length != 0 {
            break length as usize;
        }
        let error = unsafe { GetLastError() };
        if error != ERROR_INSUFFICIENT_BUFFER || names.len() >= 1_048_576 {
            return Err(Error::from_raw_os_error(error as i32));
        }
        names.resize(names.len() * 2, 0);
    };
    let mut numbers = Vec::new();
    for name in names[..length].split(|unit| *unit == 0) {
        let name = String::from_utf16_lossy(name);
        if let Some(number) = name
            .strip_prefix("PhysicalDrive")
            .and_then(|value| value.parse::<u32>().ok())
        {
            numbers.push(number);
        }
    }
    numbers.sort_unstable();
    numbers.dedup();
    let mut blocks: Vec<_> = numbers.into_iter().map(block).collect();
    // 교시: "로컬/원격의 모든 등록된 디스크를 드라이브 문자 형태로
    // 마운트할 수 있어야 한다."
    // An active volume exports its existing filesystem through FS-over-
    // WebSocket. Its physical device keeps its own UUID and inventory row.
    for volume in volumes {
        let Some(number) = volume_device(&volume.mount_point) else {
            continue;
        };
        let Some(block) = blocks
            .iter_mut()
            .find(|block| block["Number"].as_u64() == Some(u64::from(number)))
        else {
            continue;
        };
        if block["totalBytes"].as_u64().unwrap_or(0) >= volume.total_bytes {
            continue;
        }
        block["mountPoint"] = json!(volume.mount_point);
        block["filesystem"] = json!(volume.filesystem);
        block["filesystemRoot"] = json!(false);
        block["totalBytes"] = json!(volume.total_bytes);
        block["availableBytes"] = json!(volume.available_bytes);
    }
    Ok(blocks)
}

fn volume_device(root: &str) -> Option<u32> {
    let path: Vec<_> = format!("\\\\.\\{}", root.trim_end_matches('\\'))
        .encode_utf16()
        .chain([0])
        .collect();
    // SAFETY: The volume handle is used only for its physical device number.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let bytes =
        control(&Handle(handle), IOCTL_STORAGE_GET_DEVICE_NUMBER, &[]).ok()?;
    field(&bytes, mem::offset_of!(STORAGE_DEVICE_NUMBER, DeviceNumber))
}

fn block(number: u32) -> Value {
    let path = format!("\\\\.\\PhysicalDrive{number}")
        .encode_utf16()
        .chain([0])
        .collect::<Vec<_>>();
    let mut block = json!({"Number": number});
    // SAFETY: Metadata queries need no read/write access to disk contents.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        block["DiscoveryError"] = json!(unsafe { GetLastError() });
        return block;
    }
    let handle = Handle(handle);
    if let Ok(bytes) = property(&handle, StorageDeviceProperty) {
        let vendor = descriptor_string(
            &bytes,
            mem::offset_of!(STORAGE_DEVICE_DESCRIPTOR, VendorIdOffset),
        );
        let product = descriptor_string(
            &bytes,
            mem::offset_of!(STORAGE_DEVICE_DESCRIPTOR, ProductIdOffset),
        );
        let name = [vendor.trim(), product.trim()]
            .into_iter()
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        if !name.is_empty() {
            block["FriendlyName"] = json!(name);
        }
        block["SerialNumber"] = json!(descriptor_string(
            &bytes,
            mem::offset_of!(STORAGE_DEVICE_DESCRIPTOR, SerialNumberOffset),
        ));
    }
    if let Ok(bytes) = control(&handle, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[])
        && let Some(size) =
            field::<i64>(&bytes, mem::offset_of!(DISK_GEOMETRY_EX, DiskSize))
        && size >= 0
    {
        block["Size"] = json!(size as u64);
        // 교시: "블록 디바이스의 경우, NVMe-over-WebSocket 기술을 통해 공급될
        // 수 있어야 한다."
        block["LogicalSectorSize"] = json!(field::<u32>(
            &bytes,
            mem::offset_of!(DISK_GEOMETRY_EX, Geometry)
                + mem::offset_of!(DISK_GEOMETRY, BytesPerSector)
        ));
    }
    if let Ok(bytes) = control(&handle, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, &[])
        && let Some(style) = field::<i32>(
            &bytes,
            mem::offset_of!(DRIVE_LAYOUT_INFORMATION_EX, PartitionStyle),
        )
    {
        block["PartitionStyle"] = json!(match style {
            PARTITION_STYLE_MBR => "MBR",
            PARTITION_STYLE_GPT => "GPT",
            _ => "RAW",
        });
        if style == PARTITION_STYLE_GPT {
            let offset =
                mem::offset_of!(DRIVE_LAYOUT_INFORMATION_EX, Anonymous)
                    + mem::offset_of!(DRIVE_LAYOUT_INFORMATION_GPT, DiskId);
            if let Some(value) =
                field::<windows_sys::core::GUID>(&bytes, offset)
            {
                block["uuid"] = json!(guid(value));
            }
        }
    }
    if let Ok(bytes) = control(&handle, IOCTL_DISK_GET_DISK_ATTRIBUTES, &[])
        && let Some(attributes) = field::<u64>(
            &bytes,
            mem::offset_of!(GET_DISK_ATTRIBUTES, Attributes),
        )
    {
        block["IsOffline"] = json!(attributes & DISK_ATTRIBUTE_OFFLINE != 0);
        block["IsReadOnly"] = json!(attributes & DISK_ATTRIBUTE_READ_ONLY != 0);
    }
    if let Ok(bytes) = property(&handle, StorageDeviceManagementStatus) {
        let count = field::<u32>(
            &bytes,
            mem::offset_of!(
                STORAGE_DEVICE_MANAGEMENT_STATUS,
                NumberOfOperationalStatus
            ),
        )
        .unwrap_or_default()
        .min(STORAGE_DEVICE_MAX_OPERATIONAL_STATUS);
        let statuses = (0..count)
            .filter_map(|index| {
                field::<i32>(
                    &bytes,
                    mem::offset_of!(
                        STORAGE_DEVICE_MANAGEMENT_STATUS,
                        OperationalStatus
                    ) + index as usize * mem::size_of::<i32>(),
                )
            })
            .map(|status| match status {
                Ioctl::DiskOpStatusOk if block["IsOffline"] == false => {
                    "Online"
                }
                Ioctl::DiskOpStatusOk if block["IsOffline"] == true => {
                    "Offline"
                }
                Ioctl::DiskOpStatusOk => "OK",
                Ioctl::DiskOpStatusPredictingFailure => "Predictive Failure",
                Ioctl::DiskOpStatusInService => "In Service",
                Ioctl::DiskOpStatusHardwareError => "Error",
                Ioctl::DiskOpStatusNotUsable => "Not Ready",
                Ioctl::DiskOpStatusTransientError => "Transient Error",
                Ioctl::DiskOpStatusMissing => "Lost Communication",
                _ => "Unknown",
            })
            .collect::<Vec<_>>();
        if statuses.len() == 1 {
            block["OperationalStatus"] = json!(statuses[0]);
        } else if !statuses.is_empty() {
            block["OperationalStatus"] = json!(statuses);
        }
    }
    block
}

fn property(
    handle: &Handle,
    property: STORAGE_PROPERTY_ID,
) -> core::result::Result<Vec<u8>, u32> {
    let mut query = [0u8; mem::size_of::<STORAGE_PROPERTY_QUERY>()];
    let offset = mem::offset_of!(STORAGE_PROPERTY_QUERY, PropertyId);
    query[offset..offset + 4].copy_from_slice(&property.to_ne_bytes());
    let offset = mem::offset_of!(STORAGE_PROPERTY_QUERY, QueryType);
    query[offset..offset + 4]
        .copy_from_slice(&PropertyStandardQuery.to_ne_bytes());
    control(handle, IOCTL_STORAGE_QUERY_PROPERTY, &query)
}

fn control(
    handle: &Handle,
    code: u32,
    input: &[u8],
) -> core::result::Result<Vec<u8>, u32> {
    let mut bytes = vec![0u8; 4096];
    loop {
        let mut length = 0;
        // SAFETY: Both buffers are sized for the synchronous helper call.
        let status = unsafe {
            DeviceIoControl(
                handle.0,
                code,
                input.as_ptr().cast(),
                input.len() as u32,
                bytes.as_mut_ptr().cast(),
                bytes.len() as u32,
                &mut length,
                ptr::null_mut(),
            )
        };
        if status != 0 {
            if length as usize > bytes.len() {
                return Err(ERROR_INVALID_DATA);
            }
            bytes.truncate(length as usize);
            return Ok(bytes);
        }
        let error = unsafe { GetLastError() };
        if !matches!(error, ERROR_INSUFFICIENT_BUFFER | ERROR_MORE_DATA)
            || bytes.len() >= 1_048_576
        {
            return Err(error);
        }
        bytes.resize(bytes.len() * 2, 0);
    }
}

fn descriptor_string(bytes: &[u8], offset: usize) -> String {
    let Some(offset) =
        field::<u32>(bytes, offset).filter(|offset| *offset != 0)
    else {
        return String::new();
    };
    let Some(bytes) = bytes.get(offset as usize..) else {
        return String::new();
    };
    let length = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..length]).trim().to_string()
}

/// Used only with integer fields; all integer bit patterns are valid.
fn field<T: Copy>(bytes: &[u8], offset: usize) -> Option<T> {
    let bytes = bytes.get(offset..offset.checked_add(mem::size_of::<T>())?)?;
    // SAFETY: The checked slice contains the complete, possibly unaligned
    // field.
    Some(unsafe { ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}
