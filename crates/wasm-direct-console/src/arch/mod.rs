//! The processor architecture of the machine of a controller.

use core::fmt;

use serde::{Deserialize, Serialize};

// 교시: "모든 타입과 아키텍처의 운영체계가 모두 하나의 계정에 연결되어
// 네트워크, 가상사설망, 파일시스템, 원격데스크톱 등이 동작해야 한다."
/// The processor architecture of the machine of a controller, in the JSON
/// form the dashboard reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Arch(Isa);

impl Arch {
    /// The "aarch64" architecture.
    pub const AARCH64: Self = Self(Isa::Aarch64);
    /// The "x86_64" architecture.
    pub const X86_64: Self = Self(Isa::X86_64);
}

impl fmt::Display for Arch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self.0 {
            Isa::Aarch64 => "aarch64",
            Isa::X86_64 => "x86_64",
        })
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Isa {
    Aarch64,
    X86_64,
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        serde::{BytesDeserialize, BytesSerialize},
    };

    use super::Arch;

    #[test]
    fn architectures_of_machines() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            for (arch, form) in [
                (Arch::AARCH64, &br#""aarch64""#[..]),
                (Arch::X86_64, br#""x86_64""#),
            ] {
                assert_eq!(arch.to_json_bytes().await.unwrap(), form);
                let read: Arch = form.parse_json_bytes().await.unwrap();
                assert_eq!(read, arch);
            }
            assert_ne!(Arch::AARCH64, Arch::X86_64);
            for form in [
                &br#""arm64""#[..],
                br#""x64""#,
                br#""x86-64""#,
                br#""X86_64""#,
                br#""""#,
                b"null",
            ] {
                let arch = form.parse_json_bytes::<Arch>().await;
                assert!(arch.is_err());
            }
        });
    }
}
