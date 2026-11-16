//! Local workspace records and request bounds.

// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const DASHBOARDS_PATH: &str = "/v1/dashboards";
#[cfg(all(windows, feature = "lifecycle", feature = "filesystem"))]
pub(crate) const OPERATION: &str = "workspace";
pub(super) const DASHBOARD_TEMPLATES: &str = "workspace/dashboard-templates";
pub(super) const DASHBOARD_BODY_BYTES: usize = 1 << 20;
pub(super) const DASHBOARD_PAGES: usize = 32;
pub(super) const DASHBOARD_WIDGETS: usize = 32;
pub(super) const DASHBOARD_COLUMNS: u16 = 12;
pub(super) const DASHBOARD_ROWS: u16 = 48;
pub(super) const DASHBOARD_ID_BYTES: usize = 64;
pub(super) const DASHBOARD_TITLE_BYTES: usize = 256;
pub(super) const DASHBOARD_REVISION_MAX: u64 = 9_007_199_254_740_991;
pub(super) const NOTIFICATIONS_PATH: &str = "/v1/notifications";
pub(super) const NOTIFICATIONS_READ_PATH: &str = "/v1/notifications/read";
pub(super) const NOTIFICATIONS_PAGES_PATH: &str = "/v1/notifications/pages/";
pub(super) const NOTIFICATION_PAGE_SIZE: usize = 64;
pub(super) const NOTIFICATION_ID_BYTES: usize = 64;
pub(super) const NOTIFICATION_MESSAGE_BYTES: usize = 4096;
