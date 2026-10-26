//! Shared data types for the console and replaceable controller implementation.
#![no_std]

extern crate alloc;

mod consts;

use alloc::string::String;
use serde::{Deserialize, Serialize};

// 교시: "통신 상황에서도 마찬가지로, 상대방이 나와 같은 버전을 사용하고"
// The console and engine serialize one shared Rust definition.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Profile {
    pub display_name: String,
    pub group_by: String,
}

// 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은
// stateless frontend 일 뿐이다."
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Operation {
    Resources,
    Mount,
    Umount,
    Shares,
    Files,
    Shutdown,
    Desktop,
    DesktopStart,
    DesktopStop,
    FilesystemStart,
    FilesystemExport,
    PeerInfo,
    Vpn,
    Modec,
}

impl Operation {
    pub const fn route(self) -> (&'static str, &'static str) {
        match self {
            Self::Resources => consts::RESOURCES,
            Self::Mount => consts::MOUNT,
            Self::Umount => consts::UMOUNT,
            Self::Shares => consts::SHARES,
            Self::Files => consts::FILES,
            Self::Shutdown => consts::SHUTDOWN,
            Self::Desktop => consts::DESKTOP,
            Self::DesktopStart => consts::DESKTOP_START,
            Self::DesktopStop => consts::DESKTOP_STOP,
            Self::FilesystemStart => consts::FILESYSTEM_START,
            Self::FilesystemExport => consts::FILESYSTEM_EXPORT,
            Self::PeerInfo => consts::PEER,
            Self::Vpn => consts::VPN,
            Self::Modec => consts::MODEC,
        }
    }
}
