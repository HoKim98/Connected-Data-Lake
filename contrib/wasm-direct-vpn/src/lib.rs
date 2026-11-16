//! Native WireGuard interfaces and UDP endpoint discovery on core eDMA.
#![no_std]

extern crate alloc;

mod consts;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
mod stun;
#[cfg(windows)]
mod windows;

use self::consts::{DEFAULT_KEEPALIVE, DEFAULT_MTU, KEY_BYTES};
use core::net::{Ipv4Addr, SocketAddrV4};
use wasm_direct_core::result::Result;

pub use stun::{Observation, observe};

type Native = cfg_select! {
    target_os = "linux" => linux::Interface,
    target_os = "macos" => macos::Interface,
    windows => windows::Interface,
    _ => (),
};

// 교시: "Wireguard 를 응용하되, 전 구간 암호화가 보장되어야 하며,
// 암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
#[derive(Copy, Clone)]
pub struct Options {
    pub mtu: u32,
    pub keepalive: u16,
    pub preshared_key: Option<[u8; KEY_BYTES]>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            mtu: DEFAULT_MTU,
            keepalive: DEFAULT_KEEPALIVE,
            preshared_key: None,
        }
    }
}

pub struct Peer {
    pub public_key: [u8; KEY_BYTES],
    pub address: Ipv4Addr,
    pub endpoint: SocketAddrV4,
}

// 교시: "한 컨트롤러가 다른 컨트롤러의 망을 사용할 수 있어야 한다."
#[cfg(windows)]
#[derive(Copy, Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct Network {
    pub address: Ipv4Addr,
    pub prefix: u8,
}

// 교시: "이렇게 생성한 인터페이스는 Windows/Linux/맥에서 네트워크
// 인터페이스로 인식될 수 있어야 하며"
pub struct Tunnel {
    native: Native,
    pub public_key: [u8; KEY_BYTES],
    pub port: u16,
    pub address: Ipv4Addr,
}

impl Tunnel {
    pub async fn open(
        name: &str,
        private_key: &[u8; KEY_BYTES],
        port: u16,
        address: Ipv4Addr,
        options: Options,
        library: &str,
    ) -> Result<Self> {
        cfg_select! {
            target_os = "linux" => {
                let _ = library;
                let (native, public_key, port) = linux::Interface::open(
                    &alias(name),
                    private_key,
                    port,
                    address,
                    options,
                )
                .await?;
                Ok(Self {
                    native,
                    public_key,
                    port,
                    address,
                })
            }
            windows => {
                let (native, public_key, port) = windows::Interface::open(
                    name,
                    private_key,
                    port,
                    address,
                    options,
                    library,
                )?;
                Ok(Self {
                    native,
                    public_key,
                    port,
                    address,
                })
            }
            target_os = "macos" => {
                let _ = (name, library);
                let (native, public_key, port) = macos::Interface::open(
                    private_key,
                    port,
                    address,
                    options,
                )
                .await?;
                Ok(Self {
                    native,
                    public_key,
                    port,
                    address,
                })
            }
        }
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    // A successor resident takes the tunnel its predecessor hands over
    // through the namespace descriptor it holds from its start.
    #[cfg(target_os = "linux")]
    pub fn hold(namespace: &str) -> Result<i32> {
        linux::Interface::hold(namespace)
    }

    #[cfg(target_os = "linux")]
    pub async fn adopt(
        name: &str,
        held: i32,
        address: Ipv4Addr,
    ) -> Result<Self> {
        let (native, public_key, port) =
            linux::Interface::adopt(&alias(name), held).await?;
        Ok(Self {
            native,
            public_key,
            port,
            address,
        })
    }

    // The namespace descriptor of this tunnel, named in a handover.
    #[cfg(target_os = "linux")]
    pub fn namespace(&self) -> i32 {
        self.native.namespace() as i32
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    // A handed tunnel keeps every device and peer for its successor.
    #[cfg(target_os = "linux")]
    pub async fn leave(self) -> Result<()> {
        self.native.leave().await
    }

    // 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해
    // 고성능 VPN 을 뚫어 사용하라고 했다. VPN 홀펀칭 외 목적의 중계란 없다."
    pub async fn connect(&self, peer: &Peer, options: Options) -> Result<()> {
        cfg_select! {
            any(target_os = "linux", target_os = "macos") => {
                self.native.connect(peer, options).await
            }
            windows => {
                self.native.connect(peer, options)
            }
        }
    }

    // 교시: "원격 데스크톱은 끊기는 일이 없어야 한다."
    // A restarted controller no longer owns the previous transport keys.
    // Its new instance establishes a fresh handshake with the same identity.
    #[cfg(windows)]
    pub async fn forget_peer(
        &self,
        public_key: &[u8; KEY_BYTES],
    ) -> Result<()> {
        self.native.forget_peer(public_key)
    }

    // 교시: "반드시 홀펀칭해 고성능 VPN 을 뚫어 사용하라고 했다."
    #[cfg(windows)]
    pub async fn peer_endpoint(
        &self,
        public_key: &[u8; KEY_BYTES],
    ) -> Result<Option<SocketAddrV4>> {
        self.native.peer_endpoint(public_key)
    }

    // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
    pub async fn configure(&self, mtu: u32) -> Result<()> {
        cfg_select! {
            any(target_os = "linux", target_os = "macos") => {
                self.native.configure(mtu).await
            }
            windows => {
                self.native.configure(mtu)
            }
        }
    }

    // 교시: "사용자가 직접 종료하거나 장소를 떠나기 전까진 반드시
    // 연결되어있어야 한다." Updating handshake options preserves the
    // current transport keys, peer routes and the native UDP socket.
    pub async fn configure_peer(
        &self,
        public_key: &[u8; KEY_BYTES],
        options: Options,
    ) -> Result<()> {
        cfg_select! {
            any(target_os = "linux", target_os = "macos") => {
                self.native.configure_peer(public_key, options).await
            }
            windows => {
                self.native.configure_peer(public_key, options)
            }
        }
    }

    // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
    // 서브시스템이기도 하다." The owner submits a complete route set.
    #[cfg(windows)]
    pub async fn networks(
        &mut self,
        public_key: &[u8; KEY_BYTES],
        address: Ipv4Addr,
        networks: &[Network],
    ) -> Result<()> {
        self.native.networks(public_key, address, networks)
    }

    pub async fn close(self) -> Result<()> {
        cfg_select! {
            any(target_os = "linux", target_os = "macos") => {
                self.native.close().await
            }
            windows => {
                drop(self);
                Ok(())
            }
        }
    }
}

// 교시: "이렇게 생성한 인터페이스는 Windows/Linux/맥에서 네트워크
// 인터페이스로 인식될 수 있어야 하며"
// The host interface name of a tunnel: its identity within IFNAMSIZ.
#[cfg(target_os = "linux")]
fn alias(name: &str) -> alloc::string::String {
    alloc::format!(
        "wd{}",
        name.chars()
            .filter(|ch| *ch != '-')
            .take(12)
            .collect::<alloc::string::String>()
    )
}
