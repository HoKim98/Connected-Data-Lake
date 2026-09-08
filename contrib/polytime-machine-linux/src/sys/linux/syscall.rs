//! Architecture spellings of Linux's `bpf` system call.

pub(super) struct Bpf {
    pub(super) command: usize,
    pub(super) attribute: *mut u8,
    pub(super) size: usize,
}

#[cfg(target_arch = "x86_64")]
const BPF: usize = 321;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
const BPF: usize = 280;

/// Calls Linux `bpf(command, attribute, size)` and returns the raw kernel
/// result, including a negative errno.
///
/// # Safety
/// `attribute` must point to a command-specific `bpf_attr` prefix of `size`
/// bytes, and every pointer it contains must remain valid for the call.
#[cfg(target_arch = "x86_64")]
#[inline]
pub(super) unsafe fn bpf(request: Bpf) -> isize {
    let Bpf {
        command,
        attribute,
        size,
    } = request;
    let mut result = BPF;
    // SAFETY: the caller establishes the `bpf_attr` and pointee lifetimes;
    // this is the documented x86-64 Linux syscall register convention.
    unsafe {
        ::core::arch::asm!(
            "syscall",
            inlateout("rax") result,
            in("rdi") command,
            in("rsi") attribute,
            in("rdx") size,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        )
    };
    isize::from_ne_bytes(result.to_ne_bytes())
}

/// Calls Linux `bpf(command, attribute, size)` and returns the raw kernel
/// result, including a negative errno.
///
/// # Safety
/// `attribute` must point to a command-specific `bpf_attr` prefix of `size`
/// bytes, and every pointer it contains must remain valid for the call.
#[cfg(target_arch = "aarch64")]
#[inline]
pub(super) unsafe fn bpf(request: Bpf) -> isize {
    let Bpf {
        command,
        attribute,
        size,
    } = request;
    let mut result = command;
    // SAFETY: the caller establishes the `bpf_attr` and pointee lifetimes;
    // this is the documented AArch64 Linux syscall register convention.
    unsafe {
        ::core::arch::asm!(
            "svc 0",
            inlateout("x0") result,
            in("x1") attribute,
            in("x2") size,
            in("x8") BPF,
            options(nostack),
        )
    };
    isize::from_ne_bytes(result.to_ne_bytes())
}

/// Calls Linux `bpf(command, attribute, size)` and returns the raw kernel
/// result, including a negative errno.
///
/// # Safety
/// `attribute` must point to a command-specific `bpf_attr` prefix of `size`
/// bytes, and every pointer it contains must remain valid for the call.
#[cfg(target_arch = "riscv64")]
#[inline]
pub(super) unsafe fn bpf(request: Bpf) -> isize {
    let Bpf {
        command,
        attribute,
        size,
    } = request;
    let mut result = command;
    // SAFETY: the caller establishes the `bpf_attr` and pointee lifetimes;
    // this is the documented RV64 Linux syscall register convention.
    unsafe {
        ::core::arch::asm!(
            "ecall",
            inlateout("a0") result,
            in("a1") attribute,
            in("a2") size,
            in("a7") BPF,
            options(nostack),
        )
    };
    isize::from_ne_bytes(result.to_ne_bytes())
}

#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
)))]
compile_error!(
    "polytime-machine-linux has no bpf syscall spelling for this architecture"
);
