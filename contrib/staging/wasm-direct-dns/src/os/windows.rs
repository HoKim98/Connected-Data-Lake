//! The external items of Windows that `Resolver` must use.

// 교시: "Ops 는 등록한 계정 관리 시스템의 공유하기 버튼을 눌러서 익명링크를
// 얻는다." and "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern import
// 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대
// 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음
// src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: Windows keeps the DNS servers of the machine in the IP Helper of
// the kernel and in the registry, one value per interface
// (`Tcpip\Parameters\Interfaces\{GUID}\NameServer` and `DhcpNameServer`);
// no file holds them (`C:\Windows\System32\drivers\etc\resolv.conf` stands
// absent in DataPond-VM). wasm-direct-core offers no network parameter or
// registry work: its builtins are clock, epipe, fs, fs_stream, pipe,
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

// 교시: "단하나의하드코딩도용납안한다" Ground: the hosts file stands under the
// system directory of Windows, on the volume and in the folder the machine
// installed to, so no path written here holds it. wasm-direct-core offers no
// work that names the system directory (its builtins are clock, epipe, fs,
// fs_stream, pipe, process, process_pipe, socket, socket_stream, stdio and
// time), and this library takes no environment of its caller, so the one
// call of kernel32 that answers it in the process takes the work, once for
// each `Resolver::open`.
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Writes the system directory of the machine in UTF-16, without its
    /// NUL, into `buffer` of `size` units and answers its length, or answers
    /// the size it needs, or zero for a fault (GetSystemWindowsDirectoryW of
    /// sysinfoapi.h).
    pub(crate) unsafe fn GetSystemWindowsDirectoryW(
        buffer: *mut u16,
        size: u32,
    ) -> u32;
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
