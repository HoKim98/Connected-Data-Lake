//! One configuration record, passed to every component as parameters.
use alloc::{collections::BTreeMap, string::String, vec::Vec};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{error::bail, result::Result};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    pub console_origin: String,
    pub issuer: String,
    pub client_id: String,
    // 교시: "TTL 값 등도 helm values 로 수정할 수 있게 한다."
    pub anonymous_link_origin: String,
    // 교시: "그 자체로 콘솔과 아무 상관없는 다른 서비스 개발에도 기 배포되는
    // 서비스를 그대로 사용할 계획이다."
    pub relay_origin: String,
    pub data_root: String,
    pub assets: Assets,
    pub vpn: Vpn,
    pub controller_url: String,
    // 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
    pub controller_origins: Vec<String>,
    pub controller_installation: Option<ControllerInstallation>,
    pub auth_proxy_login: Option<String>,
    pub auth_proxy_logout: Option<String>,
    pub auth_proxy_auth_url: Option<String>,
    /// Confidential credentials remain in the mounted configuration.
    #[serde(skip_serializing)]
    pub client_secret: Option<String>,
    #[serde(skip_serializing)]
    pub client_secret_file: Option<String>,
    pub downloads: BTreeMap<String, String>,
    // 교시: "버전은 get.mobilex.kr 에서 공표하며, 컨트롤러는 30분 단위
    // 주기로 버전을 확인해 무중단 롤아웃을 한다. 이때 버전값은
    // 당연하겠지만 콘솔에 하드코딩해선 안 된다."
    pub release_manifest: String,
    pub drivers: Vec<Driver>,
    /// Previous download pins remain valid after a driver update.
    pub releases: Vec<Driver>,
    /// Public signing keys supplied by the operator; unknown keys refresh
    /// JWKS.
    pub jwks: Vec<crate::auth::Key>,
    /// Only an authenticated desktop session receives relay credentials.
    #[serde(skip_serializing)]
    pub desktop_ice_servers: Vec<crate::desktop::IceServer>,
    #[serde(skip_serializing)]
    pub desktop_ice_servers_file: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            console_origin: String::new(),
            issuer: String::new(),
            client_id: String::from("kubernetes"),
            anonymous_link_origin: String::from(
                crate::consts::ANONYMOUS_LINK_ORIGIN,
            ),
            relay_origin: String::from(crate::consts::RELAY_ORIGIN),
            data_root: String::from("/var/lib/wasm-direct-console"),
            assets: Assets::default(),
            vpn: Vpn::default(),
            controller_url: String::from("http://127.0.0.1:17832"),
            controller_origins: Vec::new(),
            controller_installation: None,
            auth_proxy_login: None,
            auth_proxy_logout: None,
            auth_proxy_auth_url: None,
            client_secret: None,
            client_secret_file: None,
            downloads: BTreeMap::new(),
            release_manifest: String::new(),
            drivers: Vec::new(),
            releases: Vec::new(),
            jwks: Vec::new(),
            desktop_ice_servers: Vec::new(),
            desktop_ice_servers_file: None,
        }
    }
}

// 교시: "Clap CLI 명령인자(환경변수도 지원) 로 명시적으로 특정
// 서브시스템만 활성화하는 방식"
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerInstallation {
    #[serde(default)]
    pub subsystems: Vec<String>,
    pub name: String,
    pub state: String,
    pub bin: String,
}

// 교시: "코드에선 이들 파일에 대한 하드코딩을 금지한다."
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Assets {
    pub root: String,
    pub document: String,
    // 교시: "https://get.mobilex.kr/ 설치 스크립트 담당자 뭐하지?"
    pub installation: String,
    pub symbols: String,
    pub dashboard_templates: String,
    pub releases: String,
    // 교시: "코드에선 이들 파일에 대한 하드코딩을 금지한다."
    pub winget: String,
}

// 교시: "VPN 명세를 준수하라."
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Vpn {
    pub stun_servers: Vec<String>,
    pub mtu: u32,
    pub keepalive: u16,
}

impl Default for Vpn {
    fn default() -> Self {
        Self {
            stun_servers: Vec::new(),
            mtu: 1420,
            keepalive: 25,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Driver {
    pub kind: String,
    pub platform: String,
    pub arch: String,
    pub version: String,
    pub url: String,
    pub sha256: String,
    /// Binary or MSI; arbitrary installer commands are excluded.
    #[serde(default = "binary")]
    pub format: String,
}

fn binary() -> String {
    String::from("binary")
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        if self.desktop_ice_servers.len() > 8 {
            bail!(InvalidInput, "too many desktop ICE servers");
        }
        for server in &self.desktop_ice_servers {
            server.validate()?;
        }
        if !https_origin(&self.console_origin)
            || !https_origin(&self.anonymous_link_origin)
            || !https_origin(&self.relay_origin)
            || ((!cfg!(feature = "oidc") || !self.issuer.is_empty())
                && (!self.issuer.starts_with("https://")
                    || self.issuer.ends_with('/')
                    || self.client_id.is_empty()))
            || self.data_root.is_empty()
            // 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
            || core::iter::once(&self.controller_url)
                .chain(&self.controller_origins)
                .any(|origin| {
                    !origin.strip_prefix("http://")
                        .and_then(|address| {
                            address.parse::<core::net::SocketAddr>().ok()
                        })
                        .is_some_and(|address| {
                            address.ip().is_loopback() && address.port() != 0
                        })
                })
            || self.issuer.bytes().any(|b| b <= 32 || b == 127)
        {
            bail!(
                InvalidInput,
                "consoleOrigin, HTTPS issuer, clientId and dataRoot are required"
            );
        }
        // 교시: "설치 파일 등 일체는 get.mobilex.kr 에서 제공해야 하며"
        if !self.release_manifest.starts_with("https://")
            || self.release_manifest.len() <= "https://".len()
            || self
                .release_manifest
                .bytes()
                .any(|byte| byte <= 32 || byte == 127)
        {
            bail!(InvalidInput, "releaseManifest requires an HTTPS URL");
        }
        for driver in self.drivers.iter().chain(&self.releases) {
            if !driver.url.starts_with("https://")
                || driver.sha256.len() != 64
                || !driver.sha256.bytes().all(|b| b.is_ascii_hexdigit())
                || !matches!(driver.format.as_str(), "binary" | "msi" | "dll")
                || !safe_component(&driver.version)
                || !safe_component(&driver.kind)
            {
                bail!(
                    InvalidInput,
                    "driver metadata requires HTTPS and SHA-256"
                );
            }
        }
        for url in [&self.auth_proxy_login, &self.auth_proxy_logout]
            .into_iter()
            .flatten()
        {
            if !url.starts_with("https://")
                || url.bytes().any(|byte| byte <= 32 || byte == 127)
            {
                bail!(InvalidInput, "authentication proxy URLs require HTTPS");
            }
        }
        Ok(())
    }
}

pub fn https_origin(value: &str) -> bool {
    value.strip_prefix("https://").is_some_and(|host| {
        !host.is_empty()
            && !host
                .bytes()
                .any(|b| b <= 32 || b == 127 || b"/@?#\\".contains(&b))
    })
}

pub fn safe_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        && value != "."
        && value != ".."
}
