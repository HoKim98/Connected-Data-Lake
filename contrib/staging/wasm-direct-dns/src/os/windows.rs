//! The external items of Windows that `Resolver` must use.

use alloc::{string::String, vec, vec::Vec};
use core::{ffi::c_void, ptr};

use wasm_direct_core::{
    error::{ErrorKind, bail},
    primitive::Primitive,
    result::Result,
};

// 교시: "Ops 는 등록한 계정 관리 시스템의 공유하기 버튼을 눌러서 익명링크를
// 얻는다." and "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern import
// 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대
// 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음
// src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: Windows keeps the DNS servers of the machine in the IP Helper of
// the kernel and in the registry, one value per interface
// (`Tcpip\Parameters\Interfaces\{GUID}\NameServer` and `DhcpNameServer`);
// no resolv.conf file holds them. wasm-direct-core offers no network parameter
// or registry work: its builtins are clock, epipe, fs, fs_stream, pipe,
// process, process_pipe, socket, socket_stream, stdio and time. The process
// builtins reach the servers through a start of `ipconfig /all` (37.9 ms for
// each start in DataPond-VM, 20 starts) or `netsh interface ipv4 show
// dnsservers` (190 ms for each, 5 starts), whose output stands in the
// language of the machine, against 16.5 ms for an in-process IP Helper read
// of every interface there through .NET (20 reads), so the in-process call
// of the IP Helper takes the work.
#[link(name = "iphlpapi")]
unsafe extern "system" {
    /// Fills `info`, a buffer of `len` bytes, with the network parameters of
    /// the machine, or answers `ERROR_BUFFER_OVERFLOW` with the length it
    /// needs in `len` (GetNetworkParams of iphlpapi.h).
    pub(crate) unsafe fn GetNetworkParams(
        info: *mut FixedInfo,
        len: *mut u32,
    ) -> u32;
}

// DataBasePath is a registry value. The filesystem builtins only read files,
// and a process builtin would need to start reg.exe and parse its output.
// RegGetValueW reads the native Unicode value and expands Windows variables.
#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegGetValueW(
        root: isize,
        key: *const u16,
        value: *const u16,
        flags: u32,
        kind: *mut u32,
        data: *mut c_void,
        bytes: *mut u32,
    ) -> i32;
}

pub(crate) fn tcpip_database_directory() -> Result<Option<String>> {
    const LOCAL_MACHINE: isize = -2_147_483_646;
    const STRING_TYPES: u32 = 0x0000_0002 | 0x0000_0004;
    const FILE_NOT_FOUND: i32 = 2;

    let key: Vec<u16> =
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\0"
            .encode_utf16()
            .collect();
    let name: Vec<u16> = "DataBasePath\0".encode_utf16().collect();
    let read = |data, bytes| {
        // SAFETY: Both names are NUL-terminated. The caller supplies either a
        // null data pointer for the size query or a buffer of `*bytes` bytes.
        unsafe {
            RegGetValueW(
                LOCAL_MACHINE,
                key.as_ptr(),
                name.as_ptr(),
                STRING_TYPES,
                ptr::null_mut(),
                data,
                bytes,
            )
        }
    };
    let mut bytes = 0;
    match read(ptr::null_mut(), &mut bytes) {
        FILE_NOT_FOUND => return Ok(None),
        0 => {}
        status => bail!(
            Other,
            "Windows TCP/IP database path query returned {status}"
        ),
    }
    let mut units = vec![0u16; bytes.to_usize_or_max().div_ceil(2)];
    match read(units.as_mut_ptr().cast(), &mut bytes) {
        FILE_NOT_FOUND => return Ok(None),
        0 => {}
        status => {
            bail!(Other, "Windows TCP/IP database path read returned {status}")
        }
    }
    let count = bytes.to_usize_or_max() / 2;
    let Some(path) = units
        .get(..count)
        .and_then(|units| units.strip_suffix(&[0]))
    else {
        bail!(
            InvalidData,
            "Windows TCP/IP database path is not terminated"
        );
    };
    if bytes % 2 != 0 || path.is_empty() || path.contains(&0) {
        bail!(InvalidData, "Windows TCP/IP database path is malformed");
    }
    let path = String::from_utf16(path).map_err(|_| ErrorKind::InvalidData)?;
    Ok(Some(path))
}

/// One entry of a list of IPv4 addresses in text (`IP_ADDR_STRING` of
/// iptypes.h).
#[repr(C)]
pub(crate) struct IpAddrString {
    /// The next entry, null at the end of the list.
    pub(crate) next: *const IpAddrString,
    /// The address in dotted decimal with its NUL.
    pub(crate) ip_address: [u8; 16],
    /// The mask in dotted decimal with its NUL.
    pub(crate) ip_mask: [u8; 16],
    /// The context of the entry.
    pub(crate) context: u32,
}

/// The network parameters of the machine (`FIXED_INFO` of iptypes.h).
#[repr(C)]
pub(crate) struct FixedInfo {
    /// The host name, `MAX_HOSTNAME_LEN + 4` bytes.
    pub(crate) host_name: [u8; 132],
    /// The domain name, `MAX_DOMAIN_NAME_LEN + 4` bytes.
    pub(crate) domain_name: [u8; 132],
    /// The DNS server in use.
    pub(crate) current_dns_server: *const IpAddrString,
    /// The DNS servers, the first entry of their list.
    pub(crate) dns_server_list: IpAddrString,
    /// The NetBIOS node type.
    pub(crate) node_type: u32,
    /// The NetBIOS scope, `MAX_SCOPE_ID_LEN + 4` bytes.
    pub(crate) scope_id: [u8; 260],
    /// The routing switch.
    pub(crate) enable_routing: u32,
    /// The ARP proxy switch.
    pub(crate) enable_proxy: u32,
    /// The DNS switch for NetBIOS names.
    pub(crate) enable_dns: u32,
}
