// 교시: "익명링크: https://go.mobilex.kr/<짧은 TTL key> 형식으로
// 익명링크 공유 기능을 구현한다."
pub(crate) const ANONYMOUS_LINK_ORIGIN: &str = "https://go.mobilex.kr";
// 교시: "릴레이 서버는 https://relay.mobilex.kr/local/<key> WS endpoint 를 가진다."
pub(crate) const RELAY_ORIGIN: &str = "https://relay.mobilex.kr";
// 교시: "릴레이 서버는 오직 사용자 본인만을 위한 링크여야 한다."
pub const RELAY_HEADER: &str = "X-Data-Pond-Relay";
