//! One mount a controller reports in its resource snapshot.

use alloc::string::String;

use serde::{Deserialize, Serialize};

use crate::mount_state::MountState;

// 교시: "Windows 에서는 D: 와 같이 드라이브로, Linux 에서는 gvfs 를 우선
// 사용하되 없으면 /run (root) 혹은 /run/user/<uid> (user) 등에서 적절한 하위
// 디렉토리 구성을 하여 마운트하라." "이 UUID 는 마운트 시의 디렉토리명 등
// 충돌이 발생하지 않아야 하는 모든 곳에 사용하되"
/// One mount a controller reports in its resource snapshot: the UUID of the
/// mount, the resource and the directory inside it, the target it stands at
/// on the machine of the controller and its state, in the JSON form the
/// dashboard reads.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Mount {
    /// The UUID of the mount.
    pub id: String,
    /// The directory inside the resource, empty for the root of the resource.
    pub path: String,
    /// The key of the machine in the network of the account that serves the
    /// resource, absent for a resource of the machine of the controller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    /// The UUID of the mounted resource.
    pub resource: String,
    /// The state of the mount.
    pub state: MountState,
    /// The target of the mount on the machine, such as `D:` or a directory
    /// under `/run/user/<uid>`.
    pub target: String,
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        serde::{BytesDeserialize, BytesSerialize},
    };

    use crate::mount_state::MountState;

    use super::Mount;

    #[test]
    fn mounts_of_resources() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let form = concat!(
                r#"{"id":"0f1e2d3c-4b5a-4968-8776-655443322110","path":"","#,
                r#""resource":"9f8e7d6c-5b4a-4321-8fed-cba987654321","#,
                r#""state":"mounted","target":"D:"}"#,
            );
            let mount: Mount =
                form.as_bytes().parse_json_bytes().await.unwrap();
            assert_eq!((&mount.id[..8], mount.path.as_str()), ("0f1e2d3c", ""));
            assert_eq!(&mount.resource[..8], "9f8e7d6c");
            let target = (mount.state, mount.target.as_str());
            assert_eq!(target, (MountState::MOUNTED, "D:"));
            let bytes = mount.to_json_bytes().await.unwrap();
            assert_eq!(bytes, form.as_bytes());
            assert_eq!(mount.peer, None);
            let form = concat!(
                r#"{"id":"a","path":"/","peer":"5d6d430f","resource":"b","#,
                r#""state":"mounted","target":"/run/user/1000/b"}"#,
            );
            let mount: Mount =
                form.as_bytes().parse_json_bytes().await.unwrap();
            assert_eq!(mount.peer.as_deref(), Some("5d6d430f"));
            let bytes = mount.to_json_bytes().await.unwrap();
            assert_eq!(bytes, form.as_bytes());
            let form = concat!(
                r#"{"id":"a","path":"Documents/한글","readOnly":true,"#,
                r#""resource":"b","state":"unmounted","#,
                r#""target":"/run/user/1000/wasm-direct/a"}"#,
            );
            let mount: Mount =
                form.as_bytes().parse_json_bytes().await.unwrap();
            let path = (mount.path.as_str(), mount.state);
            assert_eq!(path, ("Documents/한글", MountState::UNMOUNTED));
            assert_eq!(mount.target, "/run/user/1000/wasm-direct/a");
            for form in [
                r#"{"id":"a","path":"","resource":"b","target":"D:"}"#,
                concat!(
                    r#"{"id":"a","path":"","resource":"b","#,
                    r#""state":"mounting","target":"D:"}"#,
                ),
                concat!(
                    r#"{"id":"a","path":null,"resource":"b","#,
                    r#""state":"mounted","target":"D:"}"#,
                ),
                concat!(
                    r#"{"id":"a","path":"","resource":1,"#,
                    r#""state":"mounted","target":"D:"}"#,
                ),
                "[]",
            ] {
                let mount = form.as_bytes().parse_json_bytes::<Mount>().await;
                assert!(mount.is_err());
            }
        });
    }
}
