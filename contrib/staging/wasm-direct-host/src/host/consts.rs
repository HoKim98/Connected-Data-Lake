//! The identity and the name of the host.

/// The radix of the hexadecimal digits of the machine identity.
pub(super) const RADIX: u32 = 16;

cfg_select! {
    target_os = "linux" => {
        /// The hardware address of a network interface (sysfs-class-net).
        pub(super) const ADDRESS: &str = "address";

        /// How the kernel assigned the address of a network interface
        /// (sysfs-class-net).
        pub(super) const ASSIGNED: &str = "addr_assign_type";

        /// The bits of one character of the serial number of a drive.
        pub(super) const CODE: u32 = 6;

        /// The separator of the bytes of a hardware address.
        pub(super) const COLON: char = ':';

        /// The link of a network interface to the device that carries it,
        /// present for a device of the machine alone (sysfs-class-net).
        pub(super) const DEVICE: &str = "device";

        /// The hexadecimal digits of an EUI-48, the six bytes of the
        /// hardware address of an Ethernet or a Wi-Fi device.
        pub(super) const EUI48: usize = 12;

        /// The host name of the kernel (proc_sys_kernel(5)).
        pub(super) const HOSTNAME: &str = "/proc/sys/kernel/hostname";

        /// The bytes of a kernel file the host reads: the host name with its
        /// line end (`HOST_NAME_MAX` of limits.h, 64), beyond the 18 bytes of
        /// a hardware address with its line end.
        pub(super) const LIMIT: u64 = 65;

        /// The identity of the machine, 32 hexadecimal digits and a line end
        /// that the installation sets (machine-id(5)).
        pub(super) const MACHINE_ID: &str = "/etc/machine-id";

        /// The process mount table (proc_pid_mountinfo(5)).
        pub(super) const MOUNTINFO: &str = "/proc/self/mountinfo";

        /// The network interfaces relative to the sysfs root (sysfs-class-net).
        pub(super) const NETWORK: &str = "class/net";

        /// The NVMe controllers relative to the sysfs root (sysfs-class-nvme).
        pub(super) const NVME: &str = "class/nvme";

        /// The `addr_assign_type` of a permanent address (`NET_ADDR_PERM` of
        /// netdevice.h).
        pub(super) const PERMANENT: &str = "0";

        /// The identities of `/etc/machine-id` that name no machine: the null
        /// identity and the all-ones one (`SD_ID128_NULL` and
        /// `SD_ID128_ALLF` of sd-id128.h).
        pub(super) const PLACEHOLDERS: [u128; 2] = [u128::MIN, u128::MAX];

        /// The first character of the six-bit code of a serial number, the
        /// space, ahead of the digits and the capitals of ASCII.
        pub(super) const PRINTABLE: u8 = b' ';

        /// The serial number of an NVMe controller, 20 ASCII characters
        /// padded with spaces (sysfs-class-nvme).
        pub(super) const SERIAL: &str = "serial";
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
