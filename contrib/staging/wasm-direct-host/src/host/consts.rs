//! The identity and the name of the host.

/// The radix of the hexadecimal digits of the machine identity.
pub(super) const RADIX: u32 = 16;

cfg_select! {
    target_os = "linux" => {
        /// The host name of the kernel (proc_sys_kernel(5)).
        pub(super) const HOSTNAME: &str = "/proc/sys/kernel/hostname";

        /// The bytes of the host name with its line end (`HOST_NAME_MAX` of
        /// limits.h, 64).
        pub(super) const LIMIT: u64 = 65;

        /// The identity of the machine, 32 hexadecimal digits and a line end
        /// that the installation sets (machine-id(5)).
        pub(super) const MACHINE_ID: &str = "/etc/machine-id";
    }
    target_os = "macos" => {
        /// The bytes of the host name with its NUL (`MAXHOSTNAMELEN` of
        /// sys/param.h).
        pub(super) const LIMIT: usize = 256;

        /// The `struct timespec` of zero seconds and zero nanoseconds, with
        /// which gethostuuid(2) answers once the identity stands.
        pub(super) const WAIT: [i64; 2] = [0, 0];
    }
    windows => {
        use core::ffi::CStr;

        /// The key of the identity of the machine, the GUID that the
        /// installation of Windows sets.
        pub(super) const CRYPTOGRAPHY: &CStr =
            c"SOFTWARE\\Microsoft\\Cryptography";

        /// The dash of the GUID form, which leaves before the parse.
        pub(super) const DASH: char = '-';

        /// The value of the identity of the machine.
        pub(super) const GUID: &CStr = c"MachineGuid";

        /// The value of the DNS host name of the machine.
        pub(super) const HOSTNAME: &CStr = c"Hostname";

        /// The bytes of a value with its NUL: a GUID takes 37, a DNS host
        /// name at most 64.
        pub(super) const LIMIT: u32 = 256;

        /// `HKEY_LOCAL_MACHINE` of winreg.h, `(LONG)0x80000002` widened.
        pub(super) const MACHINE: isize = -2_147_483_646;

        /// `RRF_RT_REG_SZ` of winreg.h: the value is a string.
        pub(super) const STRING: u32 = 2;

        /// The key of the DNS host name of the machine.
        pub(super) const TCPIP: &CStr =
            c"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters";
    }
}
