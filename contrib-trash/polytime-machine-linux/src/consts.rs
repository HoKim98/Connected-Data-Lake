//! Every constant this crate defines.

/// What the kernel-loaded eBPF machine says of itself: the eBPF preset with
/// the plugins the eBPF machine stands on, the profile a loaded program is
/// emitted for.
pub const CAPABILITIES: ::polytime_core::capability::Capabilities =
    ::polytime_core::capability::Capabilities {
        requires: ::polytime_machine_ebpf::consts::REQUIRES,
        ..::polytime_core::capability::Capabilities::BPF
    };

/// Constants of the ELF64 `EM_BPF` data-object profile.
pub(crate) mod object {
    /// How many bytes an ELF64 file header takes.
    pub(crate) const ELF_HEADER: usize = 64;

    /// The section-name string table, in section order.
    pub(crate) const NAMES: &[u8] =
        b"\0.text\0.data\0.rel.text\0.symtab\0.strtab\0.shstrtab\0";

    /// How many bytes one ELF64 section header takes.
    pub(crate) const SECTION_BYTES: usize = 64;

    /// How many section headers the object holds, the null one included.
    pub(crate) const SECTION_COUNT: usize = 7;
}

/// Constants of the operating-system boundaries.
#[cfg(all(feature = "std", target_os = "linux"))]
pub(crate) mod sys {
    /// Constants of Linux's `bpf` system call.
    pub(crate) mod linux {
        /// How many bytes of `bpf_attr` every command is handed.
        pub(crate) const ATTRIBUTE_BYTES: usize = 160;

        /// The `BPF_XDP` attach type of `BPF_LINK_CREATE`.
        pub(crate) const BPF_ATTACH_TYPE_XDP: u32 = 37;

        /// The `BPF_LINK_CREATE` command.
        pub(crate) const BPF_LINK_CREATE: usize = 28;

        /// The `BPF_PROG_LOAD` command.
        pub(crate) const BPF_PROG_LOAD: usize = 5;

        /// The `BPF_PROG_TEST_RUN` command.
        pub(crate) const BPF_PROG_TEST_RUN: usize = 10;

        /// The license every loaded program declares.
        pub(crate) const LICENSE: &[u8] = b"GPL\0";

        /// How many bytes of kernel checker log one load collects.
        pub(crate) const LOG_BYTES: usize = 64 * 1024;

        /// Constants of the array map that holds a program's linked data.
        pub(crate) mod data {
            /// The `BPF_MAP_CREATE` command.
            pub(crate) const BPF_MAP_CREATE: usize = 0;

            /// The `BPF_MAP_LOOKUP_ELEM` command.
            pub(crate) const BPF_MAP_LOOKUP_ELEM: usize = 1;

            /// The `BPF_MAP_TYPE_ARRAY` map type.
            pub(crate) const BPF_MAP_TYPE_ARRAY: u32 = 2;

            /// The `BPF_MAP_UPDATE_ELEM` command.
            pub(crate) const BPF_MAP_UPDATE_ELEM: usize = 2;
        }

        /// Constants of the architecture spellings of `bpf`.
        pub(crate) mod syscall {
            /// The number of Linux's `bpf` system call on this architecture.
            pub(crate) const BPF: usize = cfg_select! {
                target_arch = "x86_64" => 321,
                any(
                    target_arch = "aarch64",
                    target_arch = "riscv64"
                ) => 280,
            };
        }
    }
}
