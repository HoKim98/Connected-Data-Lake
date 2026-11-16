//! The name of one published resource snapshot of a controller.

use serde::{Deserialize, Serialize};

// 교시: "인지가능한 모든 리소스를 등록해야 하므로, 클러스터 등록이나
// 파일시스템 등록, 설정 가져오기, 새로고침 따위를 사용자가 직접 하는 경우가
// 없어야 한다."
/// The name of one published resource snapshot of a controller: the revision
/// the controller gave it and the instant the console took it, in the JSON
/// form the dashboard reads.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotRef {
    /// The revision of the snapshot, rising with each snapshot of the
    /// controller.
    pub revision: u64,
    /// The instant the console took the snapshot, in milliseconds since the
    /// Unix epoch.
    pub captured_at: i64,
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        serde::{BytesDeserialize, BytesSerialize},
    };

    use super::SnapshotRef;

    #[test]
    fn names_of_snapshots() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let form = br#"{"revision":18446744073709551615,"capturedAt":-1}"#;
            let name: SnapshotRef = form.parse_json_bytes().await.unwrap();
            let fields = (name.revision, name.captured_at);
            assert_eq!(fields, (u64::MAX, -1));
            assert_eq!(name.to_json_bytes().await.unwrap(), form);
            let name = br#"{"capturedAt":2,"revision":1,"size":3}"#;
            let name: SnapshotRef = name.parse_json_bytes().await.unwrap();
            assert_eq!((name.revision, name.captured_at), (1, 2));
            for form in [
                &br#"{"revision":1,"captured_at":2}"#[..],
                br#"{"revision":-1,"capturedAt":2}"#,
                br#"{"revision":1,"capturedAt":1.5}"#,
                br#"{"capturedAt":2}"#,
                b"[1,2,3]",
            ] {
                let name = form.parse_json_bytes::<SnapshotRef>().await;
                assert!(name.is_err());
            }
        });
    }
}
