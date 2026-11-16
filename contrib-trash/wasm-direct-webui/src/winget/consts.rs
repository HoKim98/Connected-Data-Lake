// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(crate) const PREFIX: &str = "/winget/";
pub(super) const INFORMATION: &str = "/winget/information";
pub(super) const SEARCH: &str = "/winget/manifestSearch";
pub(super) const MANIFEST: &str = "/winget/packageManifests/";
pub(super) const FUZZY_DISTANCE: usize = 2;
pub(super) const MARKET: &str = "Market";
pub(super) const OK: u16 = 200;
pub(super) const NOT_FOUND: u16 = 404;
pub(super) const BAD_REQUEST: u16 = 400;
pub(super) const ERROR: u16 = 1;
pub(super) const JSON: &str = "application/json";
pub(super) const METHODS: &str = "GET, HEAD, POST, OPTIONS";
pub(super) const HEADERS: &str =
    "Content-Type, Version, Windows-Package-Manager";
