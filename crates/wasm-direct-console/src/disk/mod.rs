//! One disk a controller reports in its telemetry sample.

use alloc::string::String;

use serde::{Deserialize, Serialize};

// 교시: "내 Windows PC 에서 브라우저로 console 에 접속하면 로컬/원격의 모든
// 등록된 디스크를 드라이브 문자 형태로 마운트할 수 있어야 한다."
/// One disk a controller reports in its telemetry sample: its identity, its
/// name, the directory it stands at and its capacity, in the JSON form the
/// dashboard reads.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Disk {
    /// The free bytes of the disk.
    pub available_bytes: u64,
    /// The identity of the volume of the disk in the UUID form, the
    /// resource a drive of it names.
    pub id: String,
    /// The directory the disk stands at, such as `/` or `C:\`.
    pub mount_point: String,
    /// The name of the disk.
    pub name: String,
    /// The bytes of the disk.
    pub total_bytes: u64,
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        serde::{BytesDeserialize, BytesSerialize},
    };

    use super::Disk;

    #[test]
    fn disks_of_samples() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let form = concat!(
                r#"{"availableBytes":0,"#,
                r#""id":"01234567-89ab-cdef-0123-456789abcdef","#,
                r#""mountPoint":"C:\\","name":"디스크","#,
                r#""totalBytes":18446744073709551615}"#,
            );
            let disk: Disk = form.as_bytes().parse_json_bytes().await.unwrap();
            let text = (disk.mount_point.as_str(), disk.name.as_str());
            assert_eq!(text, ("C:\\", "디스크"));
            assert_eq!(disk.id, "01234567-89ab-cdef-0123-456789abcdef");
            let bytes = (disk.available_bytes, disk.total_bytes);
            assert_eq!(bytes, (0, u64::MAX));
            assert_eq!(disk.to_json_bytes().await.unwrap(), form.as_bytes());
            let form = concat!(
                r#"{"availableBytes":2,"id":"","mountPoint":"","name":"","#,
                r#""totalBytes":1,"kind":"nvme"}"#,
            );
            let disk: Disk = form.as_bytes().parse_json_bytes().await.unwrap();
            assert_eq!((disk.available_bytes, disk.total_bytes), (2, 1));
            for form in [
                r#"{"availableBytes":0,"mountPoint":"/","name":"a"}"#,
                concat!(
                    r#"{"availableBytes":0,"mountPoint":"/","name":"a","#,
                    r#""totalBytes":1}"#,
                ),
                concat!(
                    r#"{"availableBytes":-1,"mountPoint":"/","name":"a","#,
                    r#""totalBytes":1}"#,
                ),
                concat!(
                    r#"{"available_bytes":0,"mount_point":"/","name":"a","#,
                    r#""total_bytes":1}"#,
                ),
                concat!(
                    r#"{"availableBytes":0,"mountPoint":7,"name":"a","#,
                    r#""totalBytes":1}"#,
                ),
            ] {
                let disk = form.as_bytes().parse_json_bytes::<Disk>().await;
                assert!(disk.is_err());
            }
        });
    }
}
