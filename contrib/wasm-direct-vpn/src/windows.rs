//! WireGuardNT owns Windows kernel packet queues and native interfaces.

use super::{
    Network, Options, Peer,
    consts::{KEY_BYTES, windows::*},
};
use alloc::{
    boxed::Box, collections::BTreeMap, format, string::String, vec, vec::Vec,
};
use core::{
    ffi::c_void,
    mem,
    net::{Ipv4Addr, SocketAddrV4},
    ptr,
};
use wasm_direct_core::{
    error::{Error, ErrorKind, bail},
    result::Result,
};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_OBJECT_ALREADY_EXISTS, FreeLibrary, HMODULE},
        NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
        Networking::WinSock::{
            AF_INET, IN_ADDR, IN_ADDR_0, IpDadStatePreferred,
            MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_INET,
        },
        System::LibraryLoader::{
            GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
            LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
        },
    },
    core::GUID,
};

type Adapter = *mut c_void;
type Create =
    unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> Adapter;
type Close = unsafe extern "system" fn(Adapter);
type Luid = unsafe extern "system" fn(Adapter, *mut NET_LUID_LH);
type State = unsafe extern "system" fn(Adapter, u32) -> i32;
type Set = unsafe extern "system" fn(Adapter, *const Configuration, u32) -> i32;
type Get =
    unsafe extern "system" fn(Adapter, *mut Configuration, *mut u32) -> i32;

#[repr(C, align(8))]
struct Configuration {
    flags: u32,
    port: u16,
    private_key: [u8; KEY_BYTES],
    public_key: [u8; KEY_BYTES],
    count: u32,
}

#[repr(C, align(8))]
struct NativePeer {
    flags: u32,
    reserved: u32,
    public_key: [u8; KEY_BYTES],
    preshared_key: [u8; KEY_BYTES],
    keepalive: u16,
    endpoint: SOCKADDR_INET,
    transmitted: u64,
    received: u64,
    handshake: u64,
    count: u32,
}

#[repr(C, align(8))]
struct Allowed {
    address: [u8; 16],
    family: u16,
    cidr: u8,
    flags: u32,
}

#[repr(C)]
struct Update {
    configuration: Configuration,
    peer: NativePeer,
    address: Allowed,
}

pub(super) struct Interface {
    library: HMODULE,
    adapter: Adapter,
    luid: NET_LUID_LH,
    close: Close,
    set: Set,
    get: Get,
    networks: BTreeMap<[u8; KEY_BYTES], Vec<Network>>,
}

impl Interface {
    // 교시: "이렇게 생성한 인터페이스는 Windows/Linux/맥에서 네트워크
    // 인터페이스로 인식될 수 있어야 하며"
    pub(super) fn open(
        id: &str,
        key: &[u8; KEY_BYTES],
        port: u16,
        address: Ipv4Addr,
        options: Options,
        library: &str,
    ) -> Result<(Self, [u8; KEY_BYTES], u16)> {
        let path: Vec<u16> = library.encode_utf16().chain(Some(0)).collect();
        // SAFETY: The pinned absolute DLL pathname remains NUL-terminated.
        let module = unsafe {
            LoadLibraryExW(
                path.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(Error::last_os_error());
        }
        let opened = (|| {
            // SAFETY: Each named WireGuardNT SDK export has the declared ABI.
            unsafe {
                let create: Create =
                    export(module, b"WireGuardCreateAdapter\0")?;
                let close: Close = export(module, b"WireGuardCloseAdapter\0")?;
                let luid: Luid = export(module, b"WireGuardGetAdapterLUID\0")?;
                let set: Set = export(module, b"WireGuardSetConfiguration\0")?;
                let get: Get = export(module, b"WireGuardGetConfiguration\0")?;
                let state: State =
                    export(module, b"WireGuardSetAdapterState\0")?;
                let name: Vec<u16> = format!("{ADAPTER_NAME} {id}")
                    .encode_utf16()
                    .chain(Some(0))
                    .collect();
                let pool: Vec<u16> =
                    ADAPTER_NAME.encode_utf16().chain(Some(0)).collect();
                let compact =
                    id.chars().filter(|ch| *ch != '-').collect::<String>();
                let uuid = u128::from_str_radix(&compact, 16)
                    .map_err(|_| ErrorKind::InvalidInput)?;
                let uuid = GUID::from_u128(uuid);
                // 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시
                // 자동으로 제거되도록 하라."
                // Creating the adapter makes CloseAdapter remove this
                // interface.
                let adapter = create(name.as_ptr(), pool.as_ptr(), &uuid);
                if adapter.is_null() {
                    return Err(Error::last_os_error());
                }
                let mut native = Self {
                    library: module,
                    adapter,
                    luid: mem::zeroed(),
                    close,
                    set,
                    get,
                    networks: BTreeMap::new(),
                };
                luid(adapter, &mut native.luid);
                let result = (|| {
                    let mut configuration: Box<Configuration> =
                        Box::new_zeroed().assume_init();
                    configuration.flags = INTERFACE_HAS_PRIVATE_KEY
                        | INTERFACE_HAS_LISTEN_PORT
                        | INTERFACE_REPLACE_PEERS;
                    configuration.port = port;
                    configuration.private_key = *key;
                    let size = mem::size_of::<Configuration>() as u32;
                    let configured = set(adapter, &*configuration, size);
                    configuration.private_key.fill(0);
                    if configured == 0 {
                        return Err(Error::last_os_error());
                    }
                    let mut row: MIB_UNICASTIPADDRESS_ROW = mem::zeroed();
                    InitializeUnicastIpAddressEntry(&mut row);
                    row.InterfaceLuid = native.luid;
                    row.Address = socket(address, 0);
                    row.OnLinkPrefixLength = IPV4_HOST_PREFIX;
                    row.DadState = IpDadStatePreferred;
                    accepted(CreateUnicastIpAddressEntry(&row))?;
                    let mut interface: MIB_IPINTERFACE_ROW = mem::zeroed();
                    InitializeIpInterfaceEntry(&mut interface);
                    interface.Family = AF_INET;
                    interface.InterfaceLuid = native.luid;
                    status(GetIpInterfaceEntry(&mut interface))?;
                    interface.NlMtu = options.mtu;
                    interface.SitePrefixLength = 0;
                    interface.DadTransmits = 0;
                    interface.UseAutomaticMetric = false;
                    interface.Metric = 0;
                    status(SetIpInterfaceEntry(&mut interface))?;
                    if state(adapter, ADAPTER_UP) == 0 {
                        return Err(Error::last_os_error());
                    }
                    // 교시: "VPN 명세를 준수하라."
                    // An automatic UDP port is assigned when the adapter
                    // enters the up state. Publish that native endpoint.
                    let mut received = size;
                    if get(adapter, &mut *configuration, &mut received) == 0 {
                        return Err(Error::last_os_error());
                    }
                    let public_key = configuration.public_key;
                    let port = configuration.port;
                    configuration.private_key.fill(0);
                    Ok((public_key, port))
                })();
                match result {
                    Ok((key, port)) => Ok((native, key, port)),
                    Err(error) => {
                        native.library = ptr::null_mut();
                        drop(native);
                        Err(error)
                    }
                }
            }
        })();
        if opened.is_err() {
            unsafe { FreeLibrary(module) };
        }
        opened
    }

    // 교시: "반드시 홀펀칭해 고성능 VPN 을 뚫어 사용하라고 했다."
    pub(super) fn connect(&self, peer: &Peer, options: Options) -> Result<()> {
        // SAFETY: The SDK packet uses its exact C layout and zeroed reserved
        // fields.
        unsafe {
            let mut update: Box<Update> = Box::new_zeroed().assume_init();
            update.configuration.count = 1;
            update.peer.flags = PEER_HAS_PUBLIC_KEY
                | PEER_HAS_PRESHARED_KEY
                | PEER_HAS_KEEPALIVE
                | PEER_HAS_ENDPOINT
                | PEER_REPLACE_ALLOWED_IPS;
            update.peer.public_key = peer.public_key;
            update.peer.preshared_key =
                options.preshared_key.unwrap_or([0; KEY_BYTES]);
            update.peer.keepalive = options.keepalive;
            update.peer.endpoint =
                socket(*peer.endpoint.ip(), peer.endpoint.port());
            update.peer.count = 1;
            update.address.family = AF_INET;
            update.address.cidr = IPV4_HOST_PREFIX;
            update.address.address[..4].copy_from_slice(&peer.address.octets());
            let result = (self.set)(
                self.adapter,
                &update.configuration,
                mem::size_of::<Update>() as u32,
            );
            update.peer.preshared_key.fill(0);
            if result == 0 {
                return Err(Error::last_os_error());
            }
            let mut row: MIB_IPFORWARD_ROW2 = mem::zeroed();
            InitializeIpForwardEntry(&mut row);
            row.InterfaceLuid = self.luid;
            row.DestinationPrefix.Prefix = socket(peer.address, 0);
            row.DestinationPrefix.PrefixLength = IPV4_HOST_PREFIX;
            row.NextHop = socket(Ipv4Addr::UNSPECIFIED, 0);
            row.Protocol = MIB_IPPROTO_NETMGMT;
            row.Metric = 0;
            accepted(CreateIpForwardEntry2(&row))
        }
    }

    // 교시: "원격 데스크톱은 끊기는 일이 없어야 한다."
    // This retires one vanished process's transport state. The owner keeps
    // its identity, configured keys and routes for the new instance.
    pub(super) fn forget_peer(
        &self,
        public_key: &[u8; KEY_BYTES],
    ) -> Result<()> {
        // SAFETY: The SDK receives one aligned peer without address entries.
        unsafe {
            let mut update: Box<Update> = Box::new_zeroed().assume_init();
            update.configuration.count = 1;
            update.peer.flags = PEER_HAS_PUBLIC_KEY | PEER_REMOVE;
            update.peer.public_key = *public_key;
            if (self.set)(
                self.adapter,
                &update.configuration,
                (mem::size_of::<Configuration>() + mem::size_of::<NativePeer>())
                    as u32,
            ) == 0
            {
                return Err(Error::last_os_error());
            }
        }
        Ok(())
    }

    // 교시: "반드시 홀펀칭해 고성능 VPN 을 뚫어 사용하라고 했다."
    // Only an authenticated native handshake supplies a learned endpoint.
    pub(super) fn peer_endpoint(
        &self,
        public_key: &[u8; KEY_BYTES],
    ) -> Result<Option<SocketAddrV4>> {
        let mut size = 0;
        // SAFETY: The SDK first reports its complete allocation size.
        unsafe { (self.get)(self.adapter, ptr::null_mut(), &mut size) };
        if (size as usize) < mem::size_of::<Configuration>() {
            return Err(Error::last_os_error());
        }
        let mut words = vec![0u64; (size as usize).div_ceil(NATIVE_ALIGNMENT)];
        let result = (|| {
            // SAFETY: The aligned allocation covers the requested SDK
            // snapshot. Every variable-length peer is bounded below.
            unsafe {
                let bytes = words.as_mut_ptr().cast::<u8>();
                if (self.get)(
                    self.adapter,
                    bytes.cast::<Configuration>(),
                    &mut size,
                ) == 0
                {
                    return Err(Error::last_os_error());
                }
                let configuration = &*bytes.cast::<Configuration>();
                let mut offset = mem::size_of::<Configuration>();
                for _ in 0..configuration.count {
                    if offset + mem::size_of::<NativePeer>() > size as usize {
                        bail!(InvalidData, "invalid native peer length")
                    }
                    let peer = &*bytes.add(offset).cast::<NativePeer>();
                    if peer.public_key == *public_key {
                        return Ok((peer.handshake != 0
                            && peer.endpoint.si_family == AF_INET)
                            .then(|| {
                                let endpoint = peer.endpoint.Ipv4;
                                SocketAddrV4::new(
                                    Ipv4Addr::from(
                                        endpoint
                                            .sin_addr
                                            .S_un
                                            .S_addr
                                            .to_ne_bytes(),
                                    ),
                                    u16::from_be(endpoint.sin_port),
                                )
                            }));
                    }
                    offset += mem::size_of::<NativePeer>()
                        + peer.count as usize * mem::size_of::<Allowed>();
                }
                Ok(None)
            }
        })();
        // The SDK snapshot also contains private and additional keys.
        words.fill(0);
        result
    }

    // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
    pub(super) fn configure(&self, mtu: u32) -> Result<()> {
        // SAFETY: The initialized row names this owned native interface.
        unsafe {
            let mut interface: MIB_IPINTERFACE_ROW = mem::zeroed();
            InitializeIpInterfaceEntry(&mut interface);
            interface.Family = AF_INET;
            interface.InterfaceLuid = self.luid;
            status(GetIpInterfaceEntry(&mut interface))?;
            interface.NlMtu = mtu;
            interface.SitePrefixLength = 0;
            status(SetIpInterfaceEntry(&mut interface))
        }
    }

    // 교시: "VPN 명세를 준수하라." UPDATE_ONLY does not replace the
    // endpoint, allowed addresses or the established transport keypairs.
    pub(super) fn configure_peer(
        &self,
        public_key: &[u8; KEY_BYTES],
        options: Options,
    ) -> Result<()> {
        // SAFETY: The SDK receives one exact-layout peer with no trailing
        // allowed-address entries and zeroed reserved fields.
        unsafe {
            let mut update: Box<Update> = Box::new_zeroed().assume_init();
            update.configuration.count = 1;
            update.peer.flags = PEER_HAS_PUBLIC_KEY
                | PEER_HAS_PRESHARED_KEY
                | PEER_HAS_KEEPALIVE
                | PEER_UPDATE_ONLY;
            update.peer.public_key = *public_key;
            update.peer.preshared_key =
                options.preshared_key.unwrap_or([0; KEY_BYTES]);
            update.peer.keepalive = options.keepalive;
            let result = (self.set)(
                self.adapter,
                &update.configuration,
                (mem::size_of::<Configuration>() + mem::size_of::<NativePeer>())
                    as u32,
            );
            update.peer.preshared_key.fill(0);
            if result == 0 {
                return Err(Error::last_os_error());
            }
            Ok(())
        }
    }

    // 교시: "한 컨트롤러가 다른 컨트롤러의 망을 사용할 수 있어야 한다."
    // Only this task owns these routes. Native updates retain the endpoint,
    // handshake and key material while replacing the selected LAN prefixes.
    pub(super) fn networks(
        &mut self,
        public_key: &[u8; KEY_BYTES],
        address: Ipv4Addr,
        networks: &[Network],
    ) -> Result<()> {
        for network in networks {
            if network.prefix == 0 || network.prefix > IPV4_HOST_PREFIX {
                bail!(InvalidInput, "invalid VPN network prefix")
            }
            let mask = u32::MAX << (IPV4_HOST_PREFIX - network.prefix);
            if u32::from(network.address) & mask != u32::from(network.address) {
                bail!(InvalidInput, "VPN network contains host bits")
            }
            for (key, owned) in &self.networks {
                if key != public_key
                    && owned.iter().any(|other| {
                        let prefix = other.prefix.min(network.prefix);
                        let mask = u32::MAX << (IPV4_HOST_PREFIX - prefix);
                        u32::from(other.address) & mask
                            == u32::from(network.address) & mask
                    })
                {
                    bail!(AddrInUse, "VPN peers select overlapping networks")
                }
            }
        }
        let previous =
            self.networks.get(public_key).cloned().unwrap_or_default();
        let mut added = Vec::new();
        let mut removed = Vec::new();
        let result = (|| {
            for network in networks {
                if !previous.contains(network) {
                    let row = self.route(*network);
                    // SAFETY: The complete row names only this interface.
                    accepted(unsafe { CreateIpForwardEntry2(&row) })?;
                    added.push(*network);
                }
            }
            self.allowed(public_key, address, networks)?;
            for network in &previous {
                if !networks.contains(network) {
                    let row = self.route(*network);
                    // SAFETY: This row was created by this route owner.
                    status(unsafe { DeleteIpForwardEntry2(&row) })?;
                    removed.push(*network);
                }
            }
            Ok(())
        })();
        if let Err(error) = result {
            for network in removed {
                let row = self.route(network);
                accepted(unsafe { CreateIpForwardEntry2(&row) })?;
            }
            self.allowed(public_key, address, &previous)?;
            for network in added {
                let row = self.route(network);
                status(unsafe { DeleteIpForwardEntry2(&row) })?;
            }
            return Err(error);
        }
        self.networks.insert(*public_key, networks.to_vec());
        Ok(())
    }

    fn route(&self, network: Network) -> MIB_IPFORWARD_ROW2 {
        // SAFETY: Initialization establishes the SDK lifetime defaults.
        unsafe {
            let mut row = mem::zeroed();
            InitializeIpForwardEntry(&mut row);
            row.InterfaceLuid = self.luid;
            row.DestinationPrefix.Prefix = socket(network.address, 0);
            row.DestinationPrefix.PrefixLength = network.prefix;
            row.NextHop = socket(Ipv4Addr::UNSPECIFIED, 0);
            row.Protocol = MIB_IPPROTO_NETMGMT;
            row.Metric = 0;
            row
        }
    }

    fn allowed(
        &self,
        public_key: &[u8; KEY_BYTES],
        address: Ipv4Addr,
        networks: &[Network],
    ) -> Result<()> {
        let header =
            mem::size_of::<Configuration>() + mem::size_of::<NativePeer>();
        let size = header + (networks.len() + 1) * mem::size_of::<Allowed>();
        let mut words = vec![0u64; size.div_ceil(NATIVE_ALIGNMENT)];
        // SAFETY: u64 storage preserves the SDK's eight-byte alignment.
        // Each exact-layout entry is within the complete allocation.
        unsafe {
            let bytes = words.as_mut_ptr().cast::<u8>();
            let configuration = &mut *bytes.cast::<Configuration>();
            configuration.count = 1;
            let peer = &mut *bytes
                .add(mem::size_of::<Configuration>())
                .cast::<NativePeer>();
            peer.flags = PEER_HAS_PUBLIC_KEY
                | PEER_UPDATE_ONLY
                | PEER_REPLACE_ALLOWED_IPS;
            peer.public_key = *public_key;
            peer.count = (networks.len() + 1) as u32;
            for (index, network) in core::iter::once(Network {
                address,
                prefix: IPV4_HOST_PREFIX,
            })
            .chain(networks.iter().copied())
            .enumerate()
            {
                let allowed = &mut *bytes
                    .add(header + index * mem::size_of::<Allowed>())
                    .cast::<Allowed>();
                allowed.family = AF_INET;
                allowed.cidr = network.prefix;
                allowed.address[..4].copy_from_slice(&network.address.octets());
            }
            if (self.set)(self.adapter, configuration, size as u32) == 0 {
                return Err(Error::last_os_error());
            }
        }
        Ok(())
    }
}

impl Drop for Interface {
    fn drop(&mut self) {
        // SAFETY: This object owns the adapter and its loaded SDK module.
        unsafe {
            for networks in self.networks.values() {
                for network in networks {
                    DeleteIpForwardEntry2(&self.route(*network));
                }
            }
            (self.close)(self.adapter);
            if !self.library.is_null() {
                FreeLibrary(self.library);
            }
        }
    }
}

fn socket(address: Ipv4Addr, port: u16) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: port.to_be(),
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(address.octets()),
                },
            },
            sin_zero: [0; 8],
        },
    }
}

fn status(value: u32) -> Result<()> {
    if value == 0 {
        Ok(())
    } else {
        Err(Error::from_raw_os_error(value as i32))
    }
}

fn accepted(value: u32) -> Result<()> {
    if value == ERROR_OBJECT_ALREADY_EXISTS {
        Ok(())
    } else {
        status(value)
    }
}

unsafe fn export<T: Copy>(library: HMODULE, name: &[u8]) -> Result<T> {
    // SAFETY: The caller names an SDK export and its exact declared ABI.
    let pointer = unsafe { GetProcAddress(library, name.as_ptr()) }
        .ok_or(ErrorKind::NotFound)?;
    if mem::size_of::<T>() != mem::size_of_val(&pointer) {
        bail!(InvalidData, "invalid WireGuardNT export ABI")
    }
    Ok(unsafe { mem::transmute_copy(&pointer) })
}
