// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub const TITLE: &str = "Data Pond";
pub const COMMAND: &str = "dataPond.openConsole";
pub const FOCUS: &str = "dataPond.showPanel";
pub const VIEW: &str = "dataPond.console";
// 교시: "영어 사용을 원칙으로 한다."
pub const LABEL: &str = "Open Console";
pub const TOOLTIP: &str = "Data Pond Console";
pub const INSTALL_QUESTION: &str = "Would you like to install the Data Pond controller on this PC to access files and remote desktops?";
pub const INSTALL_ACCEPT: &str = "Install";
pub const INSTALL_REJECT: &str = "No, thanks";
pub const INSTALL_PROGRESS: &str = "Installing Data Pond Controller";
pub const INSTALL_COMMAND: &str = "dataPond.installController";
pub const INSTALL_DECLINED: &str = "dataPond.installDeclined";
pub const INSTALL_NOTICE: &str = "You can install or reinstall the controller with \"Data Pond: Install or Reinstall Controller\" in the Command Palette.";

// 교시: "하단 바 (VPN 연결 수, 원격 데스크톱 세션 숫자, 파일시스템 마운트 수 등
// 수량을 아주 간단히 보여주고"
pub const CONSOLE_OPTIONS: &str = r#"{
  "second": 1000,
  "onlineSeconds": 90,
  "renewBefore": 30000,
  "pollInterval": 1000,
  "heartbeat": 1000,
  "columns": 12,
  "rows": 48,
  "sessionKey": "dataPond.session",
  "consoleOrigin": "https://console.mobilex.kr",
  "panelType": "dataPond.dashboard",
  "desktopType": "dataPond.desktop",
  "fileScheme": "data-pond",
  "loginPath": "/v1/login",
  "navigate": "dataPond.navigate",
  "signIn": "dataPond.signIn",
  "files": "dataPond.openFiles",
  "desktops": "dataPond.openDesktops",
  "mount": "dataPond.mount",
  "openFolder": "dataPond.openFolder",
  "operations": {"/v1/files": "files", "/v1/desktop": "desktop", "/v1/vpn": "vpn"},
  "sections": [
    {"label": "Dashboards", "icon": "dashboard", "view": "dashboard", "children": true},
    {"label": "Filesystems", "icon": "files", "view": "files", "children": true},
    {"label": "Remote Desktops", "icon": "remote", "view": "desktops"},
    {"label": "Resources", "icon": "layers", "view": "resources"},
    {"label": "Topology", "icon": "type-hierarchy", "view": "topology"},
    {"label": "Devices", "icon": "device-desktop", "view": "devices"},
    {"label": "Account", "icon": "account", "view": "account"}
  ]
}"#;
