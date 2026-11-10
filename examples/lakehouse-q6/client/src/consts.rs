//! Every constant this crate defines.

/// The decimal scale of the canonical Q6 revenue scalar.
pub(crate) const CANONICAL_SCALE: i8 = 4;

/// The ranged reads in flight of the oracle's Result Return call.
pub(crate) const ORACLE_RESULT_RETURN_DEPTH: u32 = 8;

/// The TPC-H Q6 statement.
pub(crate) const Q6: &str = "
SELECT SUM(l_extendedprice * l_discount) AS revenue
FROM lineitem
WHERE l_shipdate >= DATE '1994-01-01'
  AND l_shipdate < DATE '1995-01-01'
  AND l_discount BETWEEN 0.05 AND 0.07
  AND l_quantity < 24
";

#[cfg(not(target_os = "macos"))]
pub(crate) const AF_PACKET: i32 = 17;
#[cfg(not(target_os = "macos"))]
pub(crate) const BPF_K: u32 = 0;
#[cfg(not(target_os = "macos"))]
pub(crate) const BPF_RET: u32 = 6;
pub(crate) const CLOCK_REALTIME: cfg_select! {
    target_os = "macos" => u32,
    _ => i32,
} = 0;
pub(crate) const EAGAIN: i32 = cfg_select! {
    target_os = "macos" => 35,
    _ => 11,
};
pub(crate) const EINTR: i32 = 4;
#[cfg(not(target_os = "macos"))]
pub(crate) const ETH_P_ALL: i32 = 3;
#[cfg(not(target_os = "macos"))]
pub(crate) const ETH_P_IP: i32 = 2048;
pub(crate) const EWOULDBLOCK: i32 = cfg_select! {
    target_os = "macos" => 35,
    _ => 11,
};
pub(crate) const F_DUPFD_CLOEXEC: i32 = cfg_select! {
    target_os = "macos" => 67,
    _ => 1030,
};
pub(crate) const MSG_CTRUNC: i32 = cfg_select! {
    target_os = "macos" => 32,
    _ => 8,
};
pub(crate) const MSG_DONTWAIT: i32 = cfg_select! {
    target_os = "macos" => 128,
    _ => 64,
};
pub(crate) const MSG_TRUNC: i32 = cfg_select! {
    target_os = "macos" => 16,
    _ => 32,
};
#[cfg(not(target_os = "macos"))]
pub(crate) const PACKET_STATISTICS: i32 = 6;
pub(crate) const SCHED_FIFO: i32 = cfg_select! {
    target_os = "macos" => 4,
    _ => 1,
};
#[cfg(not(target_os = "macos"))]
pub(crate) const SO_ATTACH_FILTER: i32 = 26;
pub(crate) const SO_RCVBUF: i32 = cfg_select! {
    target_os = "macos" => 4098,
    _ => 8,
};
pub(crate) const SO_RCVTIMEO: i32 = cfg_select! {
    target_os = "macos" => 4102,
    _ => 20,
};
#[cfg(not(target_os = "macos"))]
pub(crate) const SO_TIMESTAMPNS_NEW: i32 = 64;
#[cfg(not(target_os = "macos"))]
pub(crate) const SOCK_CLOEXEC: i32 = 0x8_0000;
pub(crate) const SOCK_RAW: i32 = 3;
#[cfg(not(target_os = "macos"))]
pub(crate) const SOL_PACKET: i32 = 263;
pub(crate) const SOL_SOCKET: i32 = cfg_select! {
    target_os = "macos" => 0xffff,
    _ => 1,
};

const _: () = const {
    assert!(CLOCK_REALTIME == ::libc::CLOCK_REALTIME);
    assert!(EAGAIN == ::libc::EAGAIN);
    assert!(EINTR == ::libc::EINTR);
    assert!(EWOULDBLOCK == ::libc::EWOULDBLOCK);
    assert!(F_DUPFD_CLOEXEC == ::libc::F_DUPFD_CLOEXEC);
    assert!(MSG_CTRUNC == ::libc::MSG_CTRUNC);
    assert!(MSG_DONTWAIT == ::libc::MSG_DONTWAIT);
    assert!(MSG_TRUNC == ::libc::MSG_TRUNC);
    assert!(SCHED_FIFO == ::libc::SCHED_FIFO);
    assert!(SO_RCVBUF == ::libc::SO_RCVBUF);
    assert!(SO_RCVTIMEO == ::libc::SO_RCVTIMEO);
    assert!(SOCK_RAW == ::libc::SOCK_RAW);
    assert!(SOL_SOCKET == ::libc::SOL_SOCKET);
};

#[cfg(not(target_os = "macos"))]
const _: () = const {
    assert!(AF_PACKET == ::libc::AF_PACKET);
    assert!(BPF_K == ::libc::BPF_K);
    assert!(BPF_RET == ::libc::BPF_RET);
    assert!(ETH_P_ALL == ::libc::ETH_P_ALL);
    assert!(ETH_P_IP == ::libc::ETH_P_IP);
    assert!(PACKET_STATISTICS == ::libc::PACKET_STATISTICS);
    assert!(SO_ATTACH_FILTER == ::libc::SO_ATTACH_FILTER);
    assert!(SO_TIMESTAMPNS_NEW == ::libc::SO_TIMESTAMPNS_NEW);
    assert!(SOCK_CLOEXEC == ::libc::SOCK_CLOEXEC);
    assert!(SOL_PACKET == ::libc::SOL_PACKET);
};
