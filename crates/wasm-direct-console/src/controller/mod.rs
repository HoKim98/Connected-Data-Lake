//! The record of one controller of an account.

use serde::{Deserialize, Serialize};

use crate::{
    controller_info::ControllerInfo, sample::Sample, snapshot_ref::SnapshotRef,
};

// 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다." "트레이
// 메뉴는 "Open" (콘솔 열기), "About", "Stop" 을 순서대로 두어야 한다."
/// The record of one controller of an account: its identity, the instant it
/// last reported, whether it stopped, the name of its newest resource snapshot
/// and its newest telemetry sample, in the JSON form the dashboard reads.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Controller {
    /// The identity of the controller and of its machine.
    pub info: ControllerInfo,
    /// The instant the controller last reported, in seconds since the Unix
    /// epoch.
    pub last_seen: i64,
    /// The name of the newest resource snapshot of the controller.
    pub snapshot: SnapshotRef,
    /// Whether the controller ended through the Stop item of its tray menu.
    pub stopped: bool,
    /// The newest telemetry sample of the machine, absent before the first
    /// sample.
    pub telemetry: Option<Sample>,
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        serde::{BytesDeserialize, BytesSerialize},
    };

    use super::Controller;

    #[test]
    fn records_of_controllers() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let form = concat!(
                r#"{"info":{"arch":"x86_64","id":"a","machine":"b","#,
                r#""name":"DataPond-VM","platform":"windows"},"#,
                r#""lastSeen":1763302800,"snapshot":{"revision":7,"#,
                r#""capturedAt":1763302790},"stopped":false,"telemetry":{"#,
                r#""cpuCount":8,"desktopSessions":1,"disks":[],"#,
                r#""sampledAt":1763302799,"totalMemoryBytes":17179869184}}"#,
            );
            let record: Controller =
                form.as_bytes().parse_json_bytes().await.unwrap();
            let seen = (record.last_seen, record.stopped);
            assert_eq!(seen, (1_763_302_800, false));
            assert_eq!(record.snapshot.revision, 7);
            let sample = record.telemetry.as_ref().unwrap();
            assert_eq!((sample.cpu_count, sample.desktop_sessions), (8, 1));
            let bytes = record.to_json_bytes().await.unwrap();
            assert_eq!(bytes, form.as_bytes());
            for form in [
                concat!(
                    r#"{"info":{"arch":"aarch64","id":"","machine":"","#,
                    r#""name":"","platform":"linux"},"lastSeen":0,"#,
                    r#""snapshot":{"revision":0,"capturedAt":0},"#,
                    r#""stopped":true,"telemetry":null}"#,
                ),
                concat!(
                    r#"{"history":[],"info":{"arch":"aarch64","id":"","#,
                    r#""machine":"","name":"","platform":"linux"},"#,
                    r#""label":"x","lastSeen":0,"revoked":true,"#,
                    r#""snapshot":{"revision":0,"capturedAt":0},"#,
                    r#""stopped":true}"#,
                ),
            ] {
                let record: Controller =
                    form.as_bytes().parse_json_bytes().await.unwrap();
                assert!(record.stopped && record.telemetry.is_none());
            }
            for form in [
                concat!(
                    r#"{"lastSeen":0,"snapshot":{"revision":0,"#,
                    r#""capturedAt":0},"stopped":false}"#,
                ),
                concat!(
                    r#"{"info":{"arch":"aarch64","id":"","machine":"","#,
                    r#""name":"","platform":"linux"},"last_seen":0,"#,
                    r#""snapshot":{"revision":0,"capturedAt":0},"#,
                    r#""stopped":false}"#,
                ),
                concat!(
                    r#"{"info":{"arch":"aarch64","id":"","machine":"","#,
                    r#""name":"","platform":"linux"},"lastSeen":0,"#,
                    r#""stopped":false}"#,
                ),
                concat!(
                    r#"{"info":{"arch":"aarch64","id":"","machine":"","#,
                    r#""name":"","platform":"linux"},"lastSeen":0,"#,
                    r#""snapshot":{"revision":0,"capturedAt":0},"#,
                    r#""stopped":1}"#,
                ),
                concat!(
                    r#"{"info":{"arch":"aarch64","id":"","machine":"","#,
                    r#""name":"","platform":"linux"},"lastSeen":0,"#,
                    r#""snapshot":{"revision":0,"capturedAt":0},"#,
                    r#""stopped":false,"telemetry":{}}"#,
                ),
            ] {
                let record = form.as_bytes().parse_json_bytes::<Controller>();
                assert!(record.await.is_err());
            }
        });
    }
}
