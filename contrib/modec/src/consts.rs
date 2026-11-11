//! Every constant this crate defines.

pub(crate) mod audio {
    // EC25 USB voice is fixed at mono, signed 16-bit, little endian, 8kHz.
    pub(crate) const SAMPLES_PER_MS: usize = 8;

    /// The C library values the serial port passes.
    #[cfg(any(
        all(
            not(any(target_arch = "powerpc", target_arch = "powerpc64")),
            target_os = "linux"
        ),
        target_os = "macos"
    ))]
    pub(crate) mod serial {
        #[cfg(target_os = "macos")]
        pub(crate) const B9600: ::libc::speed_t = 9600;
        #[cfg(target_os = "linux")]
        pub(crate) const BOTHER: ::libc::speed_t = 0o010000;
        #[cfg(target_os = "linux")]
        pub(crate) const CBAUD: ::libc::tcflag_t = 0o0010017;
        #[cfg(target_os = "linux")]
        pub(crate) const CIBAUD: ::libc::tcflag_t = 0o02003600000;
        pub(crate) const CLOCAL: ::libc::tcflag_t = cfg_select! {
            target_os = "macos" => 0x00008000,
            _ => 0x00000800,
        };
        pub(crate) const CREAD: ::libc::tcflag_t = cfg_select! {
            target_os = "macos" => 0x00000800,
            _ => 0x00000080,
        };
        #[cfg(target_os = "linux")]
        pub(crate) const CRTSCTS: ::libc::tcflag_t = 0x80000000;
        pub(crate) const CS8: ::libc::tcflag_t = cfg_select! {
            target_os = "macos" => 0x00000300,
            _ => 0x00000030,
        };
        #[cfg(target_os = "linux")]
        pub(crate) const CSIZE: ::libc::tcflag_t = 0x00000030;
        #[cfg(target_os = "linux")]
        pub(crate) const CSTOPB: ::libc::tcflag_t = 0x00000040;
        #[cfg(target_os = "macos")]
        pub(crate) const HUPCL: ::libc::tcflag_t = 0x00004000;
        pub(crate) const IGNPAR: ::libc::tcflag_t = 0x00000004;
        // IOKit/serial/ioss.h: _IOW('T', 2, speed_t). The payload has the
        // native speed_t width, including the 64-bit IOSerial interface on
        // Apple silicon.
        #[cfg(target_os = "macos")]
        pub(crate) const IOSSIOSPEED: ::libc::c_ulong = 0x8000_0000
            | ((core::mem::size_of::<::libc::speed_t>() as ::libc::c_ulong)
                << 16)
            | ((b'T' as ::libc::c_ulong) << 8)
            | 2;
        pub(crate) const LOCK_EX: ::libc::c_int = 2;
        pub(crate) const LOCK_NB: ::libc::c_int = 4;
        pub(crate) const O_CLOEXEC: ::libc::c_int = cfg_select! {
            target_os = "macos" => 0x01000000,
            _ => 0x80000,
        };
        pub(crate) const O_NOCTTY: ::libc::c_int = cfg_select! {
            target_os = "macos" => 0x00020000,
            _ => 256,
        };
        pub(crate) const O_NONBLOCK: ::libc::c_int = cfg_select! {
            target_os = "macos" => 0x4,
            _ => 2048,
        };
        pub(crate) const O_RDWR: ::libc::c_int = 2;
        #[cfg(target_os = "linux")]
        pub(crate) const PARENB: ::libc::tcflag_t = 0x00000100;
        #[cfg(target_os = "linux")]
        pub(crate) const PARODD: ::libc::tcflag_t = 0x00000200;
        #[cfg(target_os = "linux")]
        pub(crate) const TCGETS2: ::libc::Ioctl = 0x802c542a;
        pub(crate) const TCIFLUSH: ::libc::c_int = cfg_select! {
            target_os = "macos" => 1,
            _ => 0,
        };
        #[cfg(target_os = "macos")]
        pub(crate) const TCSANOW: ::libc::c_int = 0;
        #[cfg(target_os = "linux")]
        pub(crate) const TCSETS2: ::libc::Ioctl = 0x402c542b;
        pub(crate) const TIOCEXCL: cfg_select! {
            target_os = "macos" => ::libc::c_int,
            _ => ::libc::Ioctl,
        } = cfg_select! {
            target_os = "macos" => 0x2000740d,
            _ => 0x540C,
        };
        pub(crate) const TIOCNXCL: cfg_select! {
            target_os = "macos" => ::libc::c_int,
            _ => ::libc::Ioctl,
        } = cfg_select! {
            target_os = "macos" => 0x2000740e,
            _ => 0x540D,
        };
        pub(crate) const VMIN: usize = cfg_select! {
            target_os = "macos" => 16,
            _ => 6,
        };
        pub(crate) const VTIME: usize = cfg_select! {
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
    }
}

pub(crate) mod config {
    /// The permission that grants every tool.
    pub const ALL: &str = "*";
    /// The role of the account owner.
    pub const OWNER: &str = "owner";
}

pub(crate) mod discord {
    pub(crate) const FILE_LIMIT: usize = 10 << 20;
    pub(crate) const RESPONSE_LIMIT: usize = 16 << 20;
}

pub(crate) mod email {
    pub(crate) mod authentication {
        /// The version of the RFC 8601 header fields and methods this reader
        /// takes.
        pub(crate) const VERSION: &str = "1";
    }

    pub(crate) mod wire {
        pub(crate) const CORE: &str = "urn:ietf:params:jmap:core";
        /// The method name of a response that reports a method error.
        pub(crate) const ERROR: &str = "error";
        pub(crate) const MAIL: &str = "urn:ietf:params:jmap:mail";
        pub(crate) const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
    }
}

pub(crate) mod journal {
    pub(crate) const PAGE_SIZE: usize = 128;
    pub(crate) const ATTEMPTS: usize = 64;
}

pub(crate) mod model {
    pub(crate) const BODY_MAX: usize = 16 << 20;

    pub(crate) mod wire {
        use super::BODY_MAX;

        pub(crate) const HEAD_MAX: usize = 64 << 10;
        pub(crate) const WIRE_MAX: usize = BODY_MAX * 2 + HEAD_MAX;
        pub(crate) const MAX_HEADERS: usize = 128;
    }
}

pub(crate) mod policy {
    /// The root directory, which no sandbox mount or directory grant names.
    #[cfg(not(windows))]
    pub(crate) const ROOT: &str = "/";
}

pub(crate) mod process {
    pub(crate) const RUNNING: i32 = -1;
    pub(crate) const FRAME_LIMIT: u64 = 16 * 1024 * 1024;

    pub(crate) mod stream {
        pub(crate) const CHUNK: u64 = 65_536;
    }
}

pub(crate) mod router {
    /// The type of an execution event that closes an item.
    pub(crate) const COMPLETED: &str = "item.completed";
}

pub(crate) mod safe_tools {
    pub(crate) const FRAME_LIMIT: usize = 16 * 1024 * 1024;
}
