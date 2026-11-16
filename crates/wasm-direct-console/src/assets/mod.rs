//! The file names the console serves from its image volumes.

use alloc::string::String;

use serde::{Deserialize, Serialize};

// 교시: "Web 배포 시 static 및 public 에 해당하는 리소스는 별도의 빈 SCRATCH
// 컨테이너 이미지에 단순 ADD/COPY 로 모두 담아 Pod 에서 image volume 형태로
// 마운트해 서빙해야 한다. 코드에선 이들 파일에 대한 하드코딩을 금지한다."
// "설치 파일 등 일체는 get.mobilex.kr 에서 제공해야 하며, 이 파일들은
// 당연하겠지만 별도의 컨테이너 이미지 volume mount 로 제공한다."
/// The file names the console serves from its image volumes: the directory
/// of the asset volume with the page, the icon symbols and the installation
/// script under it, and the directory of the release store with the winget
/// manifest row in it, in the JSON form of the settings file.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Assets {
    /// The page of the console under the asset directory, such as
    /// `/assets/index.html`, empty in the release deployment.
    #[serde(default)]
    pub document: String,
    /// The installation script that `/` answers under the asset directory,
    /// such as `/install/controller.sh`, empty in the console deployment.
    #[serde(default)]
    pub installation: String,
    /// The directory of the release store, such as
    /// `/opt/wasm-direct/public/releases`.
    pub releases: String,
    /// The directory of the asset volume, such as `/opt/wasm-direct/public`.
    pub root: String,
    /// The icon symbols under the asset directory, such as
    /// `/assets/icons.svg`, empty in the release deployment.
    #[serde(default)]
    pub symbols: String,
    /// The winget manifest row of the release store, such as
    /// `downloads/winget.json`, empty in the console deployment.
    #[serde(default)]
    pub winget: String,
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        serde::{BytesDeserialize, BytesSerialize},
    };

    use super::Assets;

    #[test]
    fn assets_of_deployments() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let form = concat!(
                r#"{"dashboardTemplates":"/assets/dashboard-templates.json","#,
                r#""document":"/assets/index.html","#,
                r#""releases":"/opt/wasm-direct/public/releases","#,
                r#""root":"/opt/wasm-direct/public","#,
                r#""symbols":"/assets/icons.svg"}"#,
            );
            let assets: Assets =
                form.as_bytes().parse_json_bytes().await.unwrap();
            let page = (assets.document.as_str(), assets.symbols.as_str());
            assert_eq!(page, ("/assets/index.html", "/assets/icons.svg"));
            let releases =
                (assets.installation.as_str(), assets.winget.as_str());
            assert_eq!(releases, ("", ""));
            let form = concat!(
                r#"{"installation":"/install/controller.sh","#,
                r#""releases":"/opt/wasm-direct/public/releases","#,
                r#""root":"/opt/wasm-direct/public","#,
                r#""winget":"downloads/winget.json"}"#,
            );
            let assets: Assets =
                form.as_bytes().parse_json_bytes().await.unwrap();
            assert_eq!(assets.installation, "/install/controller.sh");
            let store = (assets.releases.as_str(), assets.winget.as_str());
            let releases = "/opt/wasm-direct/public/releases";
            assert_eq!(store, (releases, "downloads/winget.json"));
            assert_eq!((assets.document.len(), assets.symbols.len()), (0, 0));
            let form = concat!(
                r#"{"document":"a","installation":"b","releases":"c","#,
                r#""root":"d","symbols":"e","winget":"f"}"#,
            );
            let assets: Assets =
                form.as_bytes().parse_json_bytes().await.unwrap();
            let bytes = assets.to_json_bytes().await.unwrap();
            assert_eq!(bytes, form.as_bytes());
            for form in [
                r#"{"releases":"c"}"#,
                r#"{"root":"d"}"#,
                r#"{"releases":"c","root":"d","winget":null}"#,
                r#"{"releases":1,"root":"d"}"#,
                "[]",
            ] {
                let assets = form.as_bytes().parse_json_bytes::<Assets>().await;
                assert!(assets.is_err());
            }
        });
    }
}
