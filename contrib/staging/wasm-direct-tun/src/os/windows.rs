//! The external items of Windows that `Tun` must use.

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능 VPN
// 을 뚫어 사용하라고 했다." and "반드시 사용해야만 하는 OS-의존성 외부
// 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히
// wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을
// 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야
// 한다."
//
// Ground: a device of the TAP-Windows6 driver stands at
// `\\.\Global\<GUID>.tap`, where `<GUID>` is the instance GUID of its
// network interface, and the name of the interface that Windows shows and
// the installer gives reaches that GUID only through the conversions of the
// IP helper: `ConvertInterfaceAliasToLuid` turns the name into the locally
// unique identifier of the interface and `ConvertInterfaceLuidToGuid` turns
// that into its GUID. wasm-direct-core offers no work that names an
// interface: its builtins are clock, epipe, fs, fs_stream, pipe, process,
// process_pipe, socket, socket_stream, stdio and time, and its one control
// work, `builtins::fs::device_control`, runs on a descriptor the eDMA open
// already holds; the eDMA open of the device under the name of the
// interface answers `NotFound`, as the case of `Tun` shows on every run.
#[link(name = "iphlpapi")]
unsafe extern "system" {
    /// Writes the locally unique identifier of the interface named `alias`,
    /// UTF-16 with its NUL, into `luid`, or answers a nonzero status on a
    /// failure (ConvertInterfaceAliasToLuid).
    pub(crate) unsafe fn ConvertInterfaceAliasToLuid(
        alias: *const u16,
        luid: *mut u64,
    ) -> u32;

    /// Writes the GUID of the interface of the locally unique identifier
    /// `luid` into the 16 bytes of `guid`, or answers a nonzero status on a
    /// failure (ConvertInterfaceLuidToGuid).
    pub(crate) unsafe fn ConvertInterfaceLuidToGuid(
        luid: *const u64,
        guid: *mut [u8; 16],
    ) -> u32;

    /// Fills `row` with the state of the unicast address its `address`
    /// names on the interface of its `luid`, or answers a nonzero status,
    /// `ERROR_NOT_FOUND` while the interface holds no such address
    /// (GetUnicastIpAddressEntry).
    pub(crate) unsafe fn GetUnicastIpAddressEntry(row: *mut AddressRow) -> u32;

    /// Fills `row` with the state of the IP interface of its `family` on the
    /// interface of its `luid`, or answers a nonzero status on a failure
    /// (GetIpInterfaceEntry).
    pub(crate) unsafe fn GetIpInterfaceEntry(row: *mut InterfaceRow) -> u32;

    /// Writes the settable values of `row`, its MTU among them, to the IP
    /// interface of its `family` on the interface of its `luid`, or answers
    /// a nonzero status on a failure (SetIpInterfaceEntry).
    pub(crate) unsafe fn SetIpInterfaceEntry(row: *mut InterfaceRow) -> u32;
}

// Ground: the MTU of an interface of the TAP-Windows6 driver that Windows
// routes by stands in its IP interface row (`NlMtu`), which only the IP
// helper reads and writes; the driver answers the MTU it frames with
// (`TAP_WIN_IOCTL_GET_MTU`) and takes none, and wasm-direct-core offers no
// work that names an interface (the builtins named above).
// 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
/// The row of the IP interface of one address family of an interface, laid
/// out as `MIB_IPINTERFACE_ROW` of `netioapi.h`: 168 bytes.
#[derive(Default)]
#[repr(C)]
pub(crate) struct InterfaceRow {
    pub(crate) family: u16,
    pub(crate) luid: u64,
    pub(crate) index: u32,
    pub(crate) reassembly: u32,
    pub(crate) identifier: u64,
    pub(crate) advertisement: [u32; 2],
    pub(crate) switches: [u8; 9],
    pub(crate) discovery: i32,
    pub(crate) transmits: u32,
    pub(crate) base_reachable: u32,
    pub(crate) retransmit: u32,
    pub(crate) path_timeout: u32,
    pub(crate) link_local: i32,
    pub(crate) link_local_timeout: u32,
    pub(crate) zones: [u32; 16],
    pub(crate) site_prefix: u32,
    pub(crate) metric: u32,
    pub(crate) mtu: u32,
    pub(crate) supports: [u8; 4],
    pub(crate) reachable: u32,
    pub(crate) offload: [u8; 2],
    pub(crate) default_routes: u8,
}

// Ground: the address the DHCP answers of the driver hand stands usable
// once Windows holds it in the preferred state under the lease of this open
// of the device; a UDP bind of the address answers Ok on the address a
// former open left as well, since Windows drops the address of a
// disconnected media later, and the bind of the case right after it then
// answers `Other` (DataPond-VM: `vpn::cases` at
// `vpn/mod.rs:1328`, 0.06 s in). An open within seconds of the former one
// finds that row preferred with a lease a few seconds old; Windows removes
// it 20 to 30 ms after the media connects and makes a new row at the lease
// 40 to 70 ms after (rows read every 10 ms in five runs, DataPond-VM),
// and a socket bound to the removed row receives nothing (7 of 8
// such runs held at their first packet, 4 of 4 passed after 60 s of a
// closed device), so the creation stamp of the row tells the row of this
// open from the former one. wasm-direct-core offers no work that reads
// the state or the lease of an address of an interface (the builtins named
// above), so only the IP helper shows it.
/// The row of one unicast IPv4 address of an interface, laid out as
/// `MIB_UNICASTIPADDRESS_ROW` of `netioapi.h` with its `SOCKADDR_INET` in
/// the `SOCKADDR_IN` form: 80 bytes.
#[derive(Default)]
#[repr(C)]
pub(crate) struct AddressRow {
    pub(crate) family: u16,
    pub(crate) port: u16,
    pub(crate) address: [u8; 4],
    pub(crate) zero: [u8; 20],
    pub(crate) luid: u64,
    pub(crate) index: u32,
    pub(crate) prefix_origin: i32,
    pub(crate) suffix_origin: i32,
    pub(crate) valid: u32,
    pub(crate) preferred: u32,
    pub(crate) on_link: u8,
    pub(crate) skip: u8,
    pub(crate) dad: i32,
    pub(crate) scope: u32,
    pub(crate) created: i64,
}
