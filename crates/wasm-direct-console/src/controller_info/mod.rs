//! The identity of a controller and of its machine.

use alloc::{string::String, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::{arch::Arch, platform::Platform};

// 교시: "여기서 key 값은 컨트롤러의 UUID 를 사용한다." "해당 UUID 는 당연히
// 머신별 고유값이어야 한다."
/// The identity of a controller and of its machine: the UUID of the
/// controller, the identity and the name of its machine, its operating system
/// and its processor architecture, in the JSON form the dashboard reads.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ControllerInfo {
    /// The processor architecture of the machine.
    pub arch: Arch,
    /// The UUID of the controller, the key of the controller in the relay.
    pub id: String,
    /// The identity of the machine that the resources of the machine name.
    pub machine: String,
    /// The name of the machine.
    pub name: String,
    /// The operating system of the machine.
    pub platform: Platform,
    // 교시: "엔티티가 사라지지 않고 새로고침마다 같게"
    /// The subsystems the controller answered at `GET /v1/info` beside its
    /// identity, so a workspace record keeps the functions of a machine that
    /// answers late or not at all (DataPond-ARM 630: its six node functions
    /// left the topology whenever its own identity missed the read).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subsystems: Vec<String>,
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        serde::{BytesDeserialize, BytesSerialize},
    };

    use crate::{arch::Arch, platform::Platform};

    use super::ControllerInfo;

    #[test]
    fn identities_of_controllers() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let form = concat!(
                r#"{"arch":"x86_64","#,
                r#""id":"4c6b3a2e-8d1f-4b5a-9c0e-7f2d1e3a4b5c","#,
                r#""machine":"9f8e7d6c-5b4a-4321-8fed-cba987654321","#,
                r#""name":"DataPond-VM","platform":"windows"}"#,
            );
            let info: ControllerInfo =
                form.as_bytes().parse_json_bytes().await.unwrap();
            let kinds = (info.arch, info.platform);
            assert_eq!(kinds, (Arch::X86_64, Platform::WINDOWS));
            assert_eq!(&info.id[..8], "4c6b3a2e");
            let machine = (&info.machine[..8], info.name.as_str());
            assert_eq!(machine, ("9f8e7d6c", "DataPond-VM"));
            let bytes = info.to_json_bytes().await.unwrap();
            assert_eq!(bytes, form.as_bytes());
            let form = concat!(
                r#"{"arch":"aarch64","id":"","machine":"","name":"","#,
                r#""platform":"linux","version":"1"}"#,
            );
            let info: ControllerInfo =
                form.as_bytes().parse_json_bytes().await.unwrap();
            let kinds = (info.arch, info.platform);
            assert_eq!(kinds, (Arch::AARCH64, Platform::LINUX));
            assert!(info.subsystems.is_empty());
            let form = concat!(
                r#"{"arch":"aarch64","id":"a","machine":"b","name":"c","#,
                r#""platform":"windows","subsystems":["routing","vpn"]}"#,
            );
            let info: ControllerInfo =
                form.as_bytes().parse_json_bytes().await.unwrap();
            assert_eq!(info.subsystems, ["routing", "vpn"]);
            let bytes = info.to_json_bytes().await.unwrap();
            assert_eq!(bytes, form.as_bytes());
            for form in [
                r#"{"arch":"x86_64","id":"a","machine":"b","name":"c"}"#,
                concat!(
                    r#"{"arch":"x86_64","id":"a","machine":"b","name":"c","#,
                    r#""platform":"freebsd"}"#,
                ),
                concat!(
                    r#"{"arch":"riscv64","id":"a","machine":"b","name":"c","#,
                    r#""platform":"linux"}"#,
                ),
                concat!(
                    r#"{"arch":"x86_64","id":1,"machine":"b","name":"c","#,
                    r#""platform":"linux"}"#,
                ),
            ] {
                let info = form.as_bytes().parse_json_bytes::<ControllerInfo>();
                assert!(info.await.is_err());
            }
        });
    }
}
