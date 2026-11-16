//! The document of one account: its controllers.

use alloc::{collections::BTreeMap, string::String};

use serde::{Deserialize, Serialize};

use crate::controller::Controller;

// 교시: "모든 타입과 아키텍처의 운영체계가 모두 하나의 계정에 연결되어
// 네트워크, 가상사설망, 파일시스템, 원격데스크톱 등이 동작해야 한다. 즉, 하나의
// 계정이 그 자체로 하나의 클러스터가 되는 것이다."
/// The document of one account: the record of each controller of the account
/// under the UUID of that controller, in the JSON form the dashboard reads.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Document {
    /// The record of each controller under the UUID of the controller, in
    /// byte order of the UUIDs.
    pub controllers: BTreeMap<String, Controller>,
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        serde::{BytesDeserialize, BytesSerialize},
    };

    use super::Document;

    #[test]
    fn documents_of_accounts() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let form = concat!(
                r#"{"controllers":{"9f":{"info":{"arch":"aarch64","id":"9f","#,
                r#""machine":"m","name":"Spark","platform":"linux"},"#,
                r#""lastSeen":2,"snapshot":{"revision":1,"capturedAt":2},"#,
                r#""stopped":true,"telemetry":null}}}"#,
            );
            let document: Document =
                form.as_bytes().parse_json_bytes().await.unwrap();
            let record = &document.controllers["9f"];
            let seen = (record.info.name.as_str(), record.last_seen);
            assert_eq!(seen, ("Spark", 2));
            let bytes = document.to_json_bytes().await.unwrap();
            assert_eq!(bytes, form.as_bytes());
            let form = concat!(
                r#"{"controllers":{"b":{"info":{"arch":"x86_64","id":"b","#,
                r#""machine":"","name":"","platform":"macos"},"lastSeen":0,"#,
                r#""snapshot":{"revision":0,"capturedAt":0},"#,
                r#""stopped":false},"a":{"info":{"arch":"x86_64","id":"a","#,
                r#""machine":"","name":"","platform":"windows"},"#,
                r#""lastSeen":0,"snapshot":{"revision":0,"capturedAt":0},"#,
                r#""stopped":false}},"owner":"s","profile":{}}"#,
            );
            let document: Document =
                form.as_bytes().parse_json_bytes().await.unwrap();
            assert!(document.controllers.keys().eq(["a", "b"]));
            let form = br#"{"controllers":{}}"#;
            let document: Document = form.parse_json_bytes().await.unwrap();
            assert!(document.controllers.is_empty());
            assert_eq!(document.to_json_bytes().await.unwrap(), form);
            for form in [
                &b"{}"[..],
                br#"{"controllers":[]}"#,
                br#"{"controllers":null}"#,
                br#"{"controllers":{"a":{}}}"#,
                br#"{"controllers":{"a":1}}"#,
            ] {
                let document = form.parse_json_bytes::<Document>().await;
                assert!(document.is_err());
            }
        });
    }
}
