// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
pub(super) const NETWORKS: &str = "/sys/class/net";
pub(super) const VLANS: &str = "/proc/net/vlan";
pub(super) const BLOCKS: &str = "/sys/class/block";
