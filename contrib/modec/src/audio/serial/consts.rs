//! The C library values the serial port passes.

#[cfg(target_os = "macos")]
pub(super) const B9600: ::libc::speed_t = 9600;
#[cfg(target_os = "linux")]
pub(super) const BOTHER: ::libc::speed_t = 0o010000;
#[cfg(target_os = "linux")]
pub(super) const CBAUD: ::libc::tcflag_t = 0o0010017;
#[cfg(target_os = "linux")]
pub(super) const CIBAUD: ::libc::tcflag_t = 0o02003600000;
pub(super) const CLOCAL: ::libc::tcflag_t = cfg_select! {
    target_os = "macos" => 0x00008000,
    _ => 0x00000800,
};
pub(super) const CREAD: ::libc::tcflag_t = cfg_select! {
    target_os = "macos" => 0x00000800,
    _ => 0x00000080,
};
#[cfg(target_os = "linux")]
pub(super) const CRTSCTS: ::libc::tcflag_t = 0x80000000;
pub(super) const CS8: ::libc::tcflag_t = cfg_select! {
    target_os = "macos" => 0x00000300,
    _ => 0x00000030,
};
#[cfg(target_os = "linux")]
pub(super) const CSIZE: ::libc::tcflag_t = 0x00000030;
#[cfg(target_os = "linux")]
pub(super) const CSTOPB: ::libc::tcflag_t = 0x00000040;
#[cfg(target_os = "macos")]
pub(super) const HUPCL: ::libc::tcflag_t = 0x00004000;
pub(super) const IGNPAR: ::libc::tcflag_t = 0x00000004;
pub(super) const LOCK_EX: ::libc::c_int = 2;
pub(super) const LOCK_NB: ::libc::c_int = 4;
pub(super) const O_CLOEXEC: ::libc::c_int = cfg_select! {
    target_os = "macos" => 0x01000000,
    _ => 0x80000,
};
pub(super) const O_NOCTTY: ::libc::c_int = cfg_select! {
    target_os = "macos" => 0x00020000,
    _ => 256,
};
pub(super) const O_NONBLOCK: ::libc::c_int = cfg_select! {
    target_os = "macos" => 0x4,
    _ => 2048,
};
pub(super) const O_RDWR: ::libc::c_int = 2;
#[cfg(target_os = "linux")]
pub(super) const PARENB: ::libc::tcflag_t = 0x00000100;
#[cfg(target_os = "linux")]
pub(super) const PARODD: ::libc::tcflag_t = 0x00000200;
#[cfg(target_os = "linux")]
pub(super) const TCGETS2: ::libc::Ioctl = 0x802c542a;
pub(super) const TCIFLUSH: ::libc::c_int = cfg_select! {
    target_os = "macos" => 1,
    _ => 0,
};
#[cfg(target_os = "macos")]
pub(super) const TCSANOW: ::libc::c_int = 0;
#[cfg(target_os = "linux")]
pub(super) const TCSETS2: ::libc::Ioctl = 0x402c542b;
pub(super) const TIOCEXCL: cfg_select! {
    target_os = "macos" => ::libc::c_int,
    _ => ::libc::Ioctl,
} = cfg_select! {
    target_os = "macos" => 0x2000740d,
    _ => 0x540C,
};
pub(super) const TIOCNXCL: cfg_select! {
    target_os = "macos" => ::libc::c_int,
    _ => ::libc::Ioctl,
} = cfg_select! {
    target_os = "macos" => 0x2000740e,
    _ => 0x540D,
};
pub(super) const VMIN: usize = cfg_select! {
    target_os = "macos" => 16,
    _ => 6,
};
pub(super) const VTIME: usize = cfg_select! {
    target_os = "macos" => 17,
    _ => 5,
};

const _: () = const {
    assert!(CLOCAL == ::libc::CLOCAL);
    assert!(CREAD == ::libc::CREAD);
    assert!(CS8 == ::libc::CS8);
    assert!(IGNPAR == ::libc::IGNPAR);
    assert!(LOCK_EX == ::libc::LOCK_EX);
    assert!(LOCK_NB == ::libc::LOCK_NB);
    assert!(O_CLOEXEC == ::libc::O_CLOEXEC);
    assert!(O_NOCTTY == ::libc::O_NOCTTY);
    assert!(O_NONBLOCK == ::libc::O_NONBLOCK);
    assert!(O_RDWR == ::libc::O_RDWR);
    assert!(TCIFLUSH == ::libc::TCIFLUSH);
    assert!(TIOCEXCL == ::libc::TIOCEXCL);
    assert!(TIOCNXCL == ::libc::TIOCNXCL);
    assert!(VMIN == ::libc::VMIN);
    assert!(VTIME == ::libc::VTIME);
};

#[cfg(target_os = "linux")]
const _: () = const {
    assert!(BOTHER == ::libc::BOTHER);
    assert!(CBAUD == ::libc::CBAUD);
    assert!(CIBAUD == ::libc::CIBAUD);
    assert!(CRTSCTS == ::libc::CRTSCTS);
    assert!(CSIZE == ::libc::CSIZE);
    assert!(CSTOPB == ::libc::CSTOPB);
    assert!(PARENB == ::libc::PARENB);
    assert!(PARODD == ::libc::PARODD);
    assert!(TCGETS2 == ::libc::TCGETS2);
    assert!(TCSETS2 == ::libc::TCSETS2);
};

#[cfg(target_os = "macos")]
const _: () = const {
    assert!(B9600 == ::libc::B9600);
    assert!(HUPCL == ::libc::HUPCL);
    assert!(TCSANOW == ::libc::TCSANOW);
};
