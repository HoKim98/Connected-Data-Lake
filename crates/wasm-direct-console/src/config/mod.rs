//! The settings file of the console.

use alloc::{collections::BTreeMap, string::String};

use serde::{Deserialize, Serialize};

use crate::assets::Assets;

// 교시: "콘솔은 리소스 취합과 컨트롤러 중계, 그리고 관련된 필수 시설과 UI/UX
// 외엔 아무 기능도 없어야 한다." "버전은 get.mobilex.kr 에서 공표하며" "이때
// 버전값은 당연하겠지만 콘솔에 하드코딩해선 안 된다."
/// The settings file of the console and of its release deployment: the
/// origins of the anonymous links, of the console and of the relay, the base
/// of the local controller, the download of each platform, the release
/// manifest and the file names of the image volumes, in the camel case JSON
/// form of the settings file.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    /// The origin of the anonymous links, such as `https://go.mobilex.kr`,
    /// empty in the release deployment.
    #[serde(default)]
    pub anonymous_link_origin: String,
    /// The file names of the image volumes.
    pub assets: Assets,
    /// The origin of the console, such as `https://console.mobilex.kr`.
    pub console_origin: String,
    /// The base of the local controller, such as `http://127.0.0.1:17832`.
    pub controller_url: String,
    /// The download of each platform under the key of that platform, empty
    /// in the release deployment.
    #[serde(default)]
    pub downloads: BTreeMap<String, String>,
    /// The origin of the relay, such as `https://relay.mobilex.kr`, empty in
    /// the release deployment.
    #[serde(default)]
    pub relay_origin: String,
    /// The release manifest that get.mobilex.kr publishes.
    pub release_manifest: String,
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        serde::{BytesDeserialize, BytesSerialize},
    };

    use super::Config;

    #[test]
    fn settings_of_deployments() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let form = concat!(
                r#"{"anonymousLinkOrigin":"https://go.mobilex.kr","#,
                r#""assets":{"document":"/assets/index.html","#,
                r#""releases":"/r","root":"/p","#,
                r#""symbols":"/assets/icons.svg"},"#,
                r#""clientId":"kubernetes","#,
                r#""consoleOrigin":"https://console.mobilex.kr","#,
                r#""controllerUrl":"http://127.0.0.1:17832","#,
                r#""dataRoot":"/var/lib/wasm-direct-console","#,
                r#""downloads":{"windows-submission":"https://get.mobilex.kr/"#,
                r#"downloads/wasm-direct-installer-windows-11-x86_64.msix"},"#,
                r#""drivers":[],"relayOrigin":"https://relay.mobilex.kr","#,
                r#""releaseManifest":"https://get.mobilex.kr/downloads/"#,
                r#"manifest.json"}"#,
            );
            let config: Config =
                form.as_bytes().parse_json_bytes().await.unwrap();
            let links = config.anonymous_link_origin.as_str();
            let relay = config.relay_origin.as_str();
            let origins = ("https://go.mobilex.kr", "https://relay.mobilex.kr");
            assert_eq!((links, relay), origins);
            let console = config.console_origin.as_str();
            let controller = config.controller_url.as_str();
            let local = "http://127.0.0.1:17832";
            let bases = ("https://console.mobilex.kr", local);
            assert_eq!((console, controller), bases);
            assert!(config.downloads.keys().eq(["windows-submission"]));
            assert!(config.release_manifest.ends_with("/manifest.json"));
            assert_eq!(config.assets.document, "/assets/index.html");
            let form = concat!(
                r#"{"assets":{"installation":"/install/controller.sh","#,
                r#""releases":"/r","root":"/p","#,
                r#""winget":"downloads/winget.json"},"#,
                r#""clientId":"data-pond","#,
                r#""consoleOrigin":"https://console.mobilex.kr","#,
                r#""controllerUrl":"http://127.0.0.1:17832","#,
                r#""issuer":"https://auth.mobilex.kr/realms/mobilex","#,
                r#""releaseManifest":"https://get.mobilex.kr/downloads/"#,
                r#"manifest.json"}"#,
            );
            let config: Config =
                form.as_bytes().parse_json_bytes().await.unwrap();
            let empty = (config.anonymous_link_origin, config.relay_origin);
            assert_eq!((empty.0.len(), empty.1.len()), (0, 0));
            assert!(config.downloads.is_empty());
            assert_eq!(config.assets.winget, "downloads/winget.json");
            let form = concat!(
                r#"{"anonymousLinkOrigin":"a","assets":{"document":"","#,
                r#""installation":"","releases":"b","root":"c","symbols":"","#,
                r#""winget":""},"consoleOrigin":"d","controllerUrl":"e","#,
                r#""downloads":{"linux":"f","windows":"g"},"#,
                r#""relayOrigin":"h","releaseManifest":"i"}"#,
            );
            let config: Config =
                form.as_bytes().parse_json_bytes().await.unwrap();
            let bytes = config.to_json_bytes().await.unwrap();
            assert_eq!(bytes, form.as_bytes());
            for form in [
                concat!(
                    r#"{"consoleOrigin":"d","controllerUrl":"e","#,
                    r#""releaseManifest":"i"}"#,
                ),
                concat!(
                    r#"{"assets":{"releases":"b","root":"c"},"#,
                    r#""controllerUrl":"e","releaseManifest":"i"}"#,
                ),
                concat!(
                    r#"{"assets":{"releases":"b","root":"c"},"#,
                    r#""consoleOrigin":"d","controllerUrl":"e"}"#,
                ),
                concat!(
                    r#"{"assets":{"releases":"b","root":"c"},"#,
                    r#""consoleOrigin":"d","controllerUrl":"e","#,
                    r#""downloads":{"linux":1},"releaseManifest":"i"}"#,
                ),
                concat!(
                    r#"{"assets":{"releases":"b","root":"c"},"#,
                    r#""console_origin":"d","controllerUrl":"e","#,
                    r#""releaseManifest":"i"}"#,
                ),
            ] {
                let config = form.as_bytes().parse_json_bytes::<Config>().await;
                assert!(config.is_err());
            }
        });
    }
}
