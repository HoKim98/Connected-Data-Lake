// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const REQUESTS: i32 = 32;
pub(super) const REPLIES: i32 = 1;
pub(super) const REPORT: core::time::Duration =
    core::time::Duration::from_secs(1);
// 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
// Each report pass that reaches no relay doubles the report pause up to this
// limit, and the first answer returns it to REPORT.
pub(super) const REPORT_LIMIT: core::time::Duration =
    core::time::Duration::from_secs(8);
pub(super) const COMMAND_INTERVAL: core::time::Duration =
    core::time::Duration::from_secs(3);
pub(super) const BRIDGE_PAUSE: core::time::Duration =
    core::time::Duration::from_secs(1);
// 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
// Each failing relay round doubles the bridge pause up to this limit, and the
// first answer returns it to BRIDGE_PAUSE.
pub(super) const BRIDGE_PAUSE_LIMIT: core::time::Duration =
    core::time::Duration::from_secs(8);
// 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
// Supervision counts 100 ms steps, and every owner runs on whole seconds.
// The Windows desktop gesture drains on its own window thread.
pub(super) const SUPERVISION_STEP_MS: u64 = 100;
pub(super) const SUPERVISION_STEPS: u64 = 10;
pub(super) const SUPERVISION_DELAY: core::time::Duration =
    core::time::Duration::from_millis(SUPERVISION_STEP_MS * SUPERVISION_STEPS);
// 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
// The export clean and the mount observation run every 50 steps, so
// supervision without a gesture watch wakes at those due steps alone.
pub(super) const SUPERVISION_OBSERVE: u64 = 50;

// 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
#[cfg(all(windows, feature = "lifecycle"))]
pub(super) mod dispatch {
    pub(crate) const GET: &str = "GET";
    pub(crate) const POST: &str = "POST";
    pub(crate) const INFO: &str = "/v1/info";
    pub(crate) const HEALTH: &str = "/healthz";
    pub(crate) const LOGIN: &str = "/v1/login";
    pub(crate) const WORKSPACE: &str = "/v1/workspace";
    #[cfg(feature = "filesystem")]
    pub(crate) const LOCAL: &str = "/v1/local";
    #[cfg(feature = "filesystem")]
    pub(crate) const RESOURCES: &str = "/v1/resources";
    #[cfg(feature = "filesystem")]
    pub(crate) const LEDGER_DOCUMENT: &[u8] = b"{\"document\":";
    pub(crate) const CATALOG: &str = "/v1/catalog/controllers/";
    pub(crate) const CONTROLLERS: &str = "/v1/catalog/controllers";
    pub(crate) const STATUS: &str = "status";
    pub(crate) const LOGOUT: &str = "/v1/logout";
    #[cfg(feature = "filesystem")]
    pub(crate) const FILES: &str = "/v1/files";
    #[cfg(feature = "filesystem")]
    pub(crate) const UNMOUNT: &str = "/v1/umount";
    #[cfg(feature = "desktop")]
    pub(crate) const FILE_DRAG: &str = "/v1/files/drag";
}
pub(super) const RUNTIME_DIRECTORY: &str = "runtime";
pub(super) const STOP_PUBLICATION: &str = "stop publication";
pub(super) const LOCAL_HTTP_STOP: &str = "local HTTP stop";
pub(super) const PEER_HTTP_STOP: &str = "peer HTTP stop";
// 교시: "오류 등 중요 진단 정보만 포함해야 한다."
pub(super) const REQUEST_ADMISSION: &str = "HTTP lifecycle admission";
pub(super) const REQUEST_OWNER: &str = "HTTP request owner";
pub(super) const SUPERVISION_TICK: &str = "supervision tick";
