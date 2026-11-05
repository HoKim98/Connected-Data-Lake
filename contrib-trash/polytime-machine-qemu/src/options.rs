use ::core::{ffi::CStr, time::Duration};
use ::polytime_core::capability::{Arch, Capabilities};

/// The instruction set of a QEMU guest, independent of the launcher host.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Architecture {
    Aarch64,
    Riscv64,
    X86_64,
}

impl Architecture {
    /// The distribution's Linux user emulator, as an absolute executable.
    #[inline]
    pub const fn user_executable(self) -> &'static CStr {
        match self {
            Self::Aarch64 => c"/usr/bin/qemu-aarch64",
            Self::Riscv64 => c"/usr/bin/qemu-riscv64",
            Self::X86_64 => c"/usr/bin/qemu-x86_64",
        }
    }

    /// The distribution's system emulator, as an absolute executable.
    #[inline]
    pub const fn system_executable(self) -> &'static CStr {
        match self {
            Self::Aarch64 => c"/usr/bin/qemu-system-aarch64",
            Self::Riscv64 => c"/usr/bin/qemu-system-riscv64",
            Self::X86_64 => c"/usr/bin/qemu-system-x86_64",
        }
    }

    /// A board that boots the architecture's ordinary kernel images.
    #[inline]
    pub const fn board(self) -> &'static CStr {
        match self {
            Self::Aarch64 | Self::Riscv64 => c"virt",
            Self::X86_64 => c"q35",
        }
    }

    /// What a hosted 64-bit Linux process of this instruction set says of
    /// itself, the target an executable of it runs as.
    #[inline]
    pub const fn capabilities(self) -> Capabilities {
        Capabilities {
            arch: match self {
                Self::Aarch64 => Arch::Aarch64,
                Self::Riscv64 => Arch::Riscv64,
                Self::X86_64 => Arch::X86_64,
            },
            ..Capabilities::NATIVE
        }
    }

    /// A 64-bit CPU for each board, including Arm virt's explicit A64 model.
    #[inline]
    pub const fn system_cpu(self) -> &'static CStr {
        match self {
            Self::Aarch64 => c"cortex-a57",
            Self::Riscv64 => c"rv64",
            Self::X86_64 => c"qemu64",
        }
    }
}

/// Limits imposed by the launcher, regardless of the guest architecture.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Maximum elapsed time, including emulator startup and shutdown.
    pub timeout: Duration,
    /// Maximum captured bytes per output stream. Exceeding it stops the
    /// process group and returns [`crate::Status::OutputLimit`].
    pub output_bytes: usize,
}

impl Default for Limits {
    #[inline]
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            output_bytes: 1024 * 1024,
        }
    }
}
