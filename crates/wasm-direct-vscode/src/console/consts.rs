// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub const ONLINE_SECONDS: f64 = 90.0;
pub const MOUNTED: &str = "mounted";
pub const READY: &str = "Ready";
pub const NOT_READY: [&str; 2] = ["False", "Unknown"];
pub const DOWN: [&str; 4] =
    ["down", "lowerlayerdown", "notpresent", "disconnected"];
pub const MOUNT: &str = "dataPond.mounted";

// 교시: "좌측 패널 (콘솔의 메뉴/탭 기능을 대체, 즉 vscode 에 맞춘 콘솔
// 재구현)" The console menu order, labels and symbols.
pub const SECTIONS: [(&str, &str, &str); 8] = [
    ("overview", "Overview", "dashboard"),
    ("dashboards", "Dashboards", "layout"),
    ("resources", "Resources", "server"),
    ("topology", "Topology", "type-hierarchy"),
    ("devices", "Devices", "device-desktop"),
    ("files", "Filesystems", "files"),
    ("desktops", "Remote desktop", "remote"),
    ("account", "User settings", "account"),
];

// 교시: "영어 사용을 원칙으로 한다."
pub const KINDS: [(&str, &str, &str); 9] = [
    ("node", "Nodes", "server"),
    ("network", "Networks", "globe"),
    ("kubernetes", "Clusters", "type-hierarchy"),
    ("storage-class", "Storage classes", "database"),
    ("persistent-volume", "Storage volumes", "database"),
    ("persistent-volume-claim", "Storage claims", "folder"),
    ("block-device", "Disks", "database"),
    ("cephfs", "CephFS", "database"),
    ("wasm-direct-fs", "wasm-direct-fs", "database"),
];
pub const VERTICES: [(&str, &str); 6] = [
    ("machine", "server"),
    ("node", "server"),
    ("net_interface", "plug"),
    ("router", "globe"),
    ("block_device", "database"),
    ("volume", "database"),
];
pub const VERTEX: &str = "circle-small-filled";
pub const PLATFORMS: [(&str, &str); 3] = [
    ("windows", "Windows"),
    ("linux", "Linux"),
    ("macos", "macOS"),
];
pub const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
pub const UNIT: f64 = 1024.0;
