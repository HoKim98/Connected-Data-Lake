//! The operating system of the machine of a controller.

use core::fmt;

use serde::{Deserialize, Serialize};

// 교시: "모든 타입과 아키텍처의 운영체계가 모두 하나의 계정에 연결되어
// 네트워크, 가상사설망, 파일시스템, 원격데스크톱 등이 동작해야 한다."
/// The operating system of the machine of a controller, in the JSON form the
/// dashboard reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Platform(System);

impl Platform {
    /// The "linux" platform.
    pub const LINUX: Self = Self(System::Linux);
    /// The "macos" platform.
    pub const MACOS: Self = Self(System::MacOs);
    /// The "windows" platform.
    pub const WINDOWS: Self = Self(System::Windows);
}

impl fmt::Display for Platform {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self.0 {
            System::Linux => "Linux",
            System::MacOs => "macOS",
            System::Windows => "Windows",
        })
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum System {
    Linux,
    MacOs,
    Windows,
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        serde::{BytesDeserialize, BytesSerialize},
    };

    use super::Platform;

    #[test]
    fn platforms_of_machines() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            for (platform, form) in [
                (Platform::LINUX, &br#""linux""#[..]),
                (Platform::MACOS, br#""macos""#),
                (Platform::WINDOWS, br#""windows""#),
            ] {
                assert_eq!(platform.to_json_bytes().await.unwrap(), form);
                let read: Platform = form.parse_json_bytes().await.unwrap();
                assert_eq!(read, platform);
            }
            assert_ne!(Platform::LINUX, Platform::WINDOWS);
            for form in [
                &br#""Linux""#[..],
                br#""darwin""#,
                br#""macOS""#,
                br#""""#,
                b"0",
                b"null",
            ] {
                let platform = form.parse_json_bytes::<Platform>().await;
                assert!(platform.is_err());
            }
        });
    }
}
