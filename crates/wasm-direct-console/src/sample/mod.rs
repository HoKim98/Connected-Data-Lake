//! The telemetry sample a controller reports of its machine.

use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::{disk::Disk, traffic::Traffic};

// 교시: "하단 바 (VPN 연결 수, 원격 데스크톱 세션 숫자, 파일시스템 마운트 수
// 등 수량을 아주 간단히 보여주고"
/// The telemetry sample a controller reports of its machine: its cores, its
/// memory, its disks and its remote desktop sessions at one instant, in the
/// JSON form the dashboard reads.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Sample {
    /// The bytes of the memory the machine holds available, where its
    /// platform reads them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_memory_bytes: Option<u64>,
    /// The logical cores of the machine.
    pub cpu_count: u32,
    /// The percent of the cores busy over the interval of the sample, where
    /// its platform reads it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f64>,
    /// The remote desktop sessions the machine serves.
    pub desktop_sessions: u32,
    /// The disks of the machine.
    pub disks: Vec<Disk>,
    /// The traffic of each network interface over the interval of the
    /// sample, where its platform reads it.
    #[serde(default)]
    pub networks: Vec<Traffic>,
    /// The instant of the sample, in milliseconds since the Unix epoch.
    pub sampled_at: i64,
    /// The bytes of the memory of the machine.
    pub total_memory_bytes: u64,
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        serde::{BytesDeserialize, BytesSerialize},
    };

    use super::Sample;

    #[test]
    fn samples_of_machines() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let form = concat!(
                r#"{"cpuCount":4294967295,"desktopSessions":0,"disks":["#,
                r#"{"availableBytes":1,"id":"a","mountPoint":"/","name":"a","#,
                r#""totalBytes":2},{"availableBytes":3,"id":"b","#,
                r#""mountPoint":"D:\\","#,
                r#""name":"b","totalBytes":4}],"sampledAt":-1,"#,
                r#""totalMemoryBytes":18446744073709551615}"#,
            );
            let sample: Sample =
                form.as_bytes().parse_json_bytes().await.unwrap();
            let counts = (sample.cpu_count, sample.desktop_sessions);
            assert_eq!(counts, (u32::MAX, 0));
            let instant = (sample.sampled_at, sample.total_memory_bytes);
            assert_eq!(instant, (-1, u64::MAX));
            let names = sample.disks.iter().map(|disk| disk.name.as_str());
            assert!(names.eq(["a", "b"]));
            let bytes = sample.to_json_bytes().await.unwrap();
            assert_eq!(bytes, form.as_bytes());
            let form = concat!(
                r#"{"cpuCount":1,"desktopSessions":2,"disks":[],"#,
                r#""sampledAt":3,"totalMemoryBytes":4,"vpn":5}"#,
            );
            let sample: Sample =
                form.as_bytes().parse_json_bytes().await.unwrap();
            assert!(sample.disks.is_empty());
            for form in [
                concat!(
                    r#"{"cpuCount":1,"desktopSessions":2,"#,
                    r#""sampledAt":3,"totalMemoryBytes":4}"#,
                ),
                concat!(
                    r#"{"cpuCount":4294967296,"desktopSessions":2,"#,
                    r#""disks":[],"sampledAt":3,"totalMemoryBytes":4}"#,
                ),
                concat!(
                    r#"{"cpuCount":1,"desktopSessions":2,"disks":[{}],"#,
                    r#""sampledAt":3,"totalMemoryBytes":4}"#,
                ),
                concat!(
                    r#"{"cpuCount":1,"desktopSessions":-2,"disks":[],"#,
                    r#""sampledAt":3,"totalMemoryBytes":4}"#,
                ),
                "null",
            ] {
                let sample = form.as_bytes().parse_json_bytes::<Sample>().await;
                assert!(sample.is_err());
            }
        });
    }
}
