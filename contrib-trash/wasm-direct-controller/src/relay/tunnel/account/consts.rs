// 교시: "서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const LEASE_BYTES: usize = 32;
pub(super) const POST: &str = "POST";
pub(super) const DELETE: &str = "DELETE";
pub(super) const OK: u16 = 200;
pub(super) const HTTP_PREFIX: &str = "http://";
pub(super) const ORIGIN_HEADER: &str = "Origin";
pub(super) const CONTENT_TYPE_HEADER: &str = "Content-Type";
pub(super) const JSON_CONTENT_TYPE: &str = "application/json";
