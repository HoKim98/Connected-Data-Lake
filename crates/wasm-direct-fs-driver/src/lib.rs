//! Filesystem driver host shared by the Linux FUSE and Windows WinFsp
//! frontends.
extern crate alloc;

mod consts;
#[cfg(all(windows, feature = "platform"))]
mod lifetime;

#[cfg(feature = "platform")]
pub mod block;
pub mod filesystem;
#[cfg(windows)]
pub mod network;
#[cfg(feature = "platform")]
pub mod platform;
pub mod remote;
// 교시: "VPN 장치 아이콘에도 드라이브와 같은 조치를 한다."
#[cfg(all(windows, feature = "shell-icon"))]
pub mod shell_icon;
