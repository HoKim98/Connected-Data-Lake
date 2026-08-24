//! Linux benchmark-thread affinity without an external runtime dependency.

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
const AFFINITY_BYTES: usize = 128;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
type AffinityMask = [u8; AFFINITY_BYTES];

/// Restores the benchmark thread's original Linux affinity when dropped.
#[must_use = "the affinity guard must live for the complete benchmark"]
pub struct AffinityGuard {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )
    ))]
    original: AffinityMask,
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
impl Drop for AffinityGuard {
    fn drop(&mut self) {
        set_current_affinity(&self.original);
    }
}

/// Pins the current benchmark thread to its first allowed CPU.
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
pub fn pin_to_one_cpu() -> (AffinityGuard, usize) {
    let original = current_affinity();
    let cpu = first_cpu(&original)
        .unwrap_or_else(|| panic!("the benchmark thread has no allowed CPU"));
    let mut pinned = [0_u8; AFFINITY_BYTES];
    pinned[cpu / 8] = 1 << (cpu % 8);
    set_current_affinity(&pinned);
    assert_pinned(cpu);
    (AffinityGuard { original }, cpu)
}

/// Refuses to benchmark without the supported Linux affinity ABI.
#[cfg(not(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
)))]
pub fn pin_to_one_cpu() -> (AffinityGuard, usize) {
    panic!("a PolyASM benchmark requires Linux x86_64, AArch64, or RISC-V")
}

/// Proves that the benchmark thread remains pinned to the selected CPU.
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
pub fn assert_pinned(cpu: usize) {
    let current = current_affinity();
    assert_eq!(current.iter().map(|byte| byte.count_ones()).sum::<u32>(), 1,);
    assert!(mask_contains(&current, cpu));
}

/// This path is unreachable because unsupported hosts fail while pinning.
#[cfg(not(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
)))]
pub fn assert_pinned(_: usize) {
    unreachable!("unsupported benchmark affinity host")
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
fn current_affinity() -> AffinityMask {
    let mut mask = [0_u8; AFFINITY_BYTES];
    // SAFETY: `mask` is writable for the complete byte length passed to the
    // Linux syscall, and PID zero selects the calling thread.
    let result = unsafe {
        syscall3(
            sched_getaffinity_number(),
            0,
            mask.len(),
            mask.as_mut_ptr().addr(),
        )
    };
    assert_success(result, "sched_getaffinity");
    assert!(first_cpu(&mask).is_some(), "the affinity mask is empty");
    mask
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
fn first_cpu(mask: &AffinityMask) -> Option<usize> {
    mask.iter().enumerate().find_map(|(index, byte)| {
        (*byte != 0).then_some(index * 8 + byte.trailing_zeros() as usize)
    })
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
fn mask_contains(mask: &AffinityMask, cpu: usize) -> bool {
    cpu < AFFINITY_BYTES * 8 && mask[cpu / 8] & (1 << (cpu % 8)) != 0
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
fn set_current_affinity(mask: &AffinityMask) {
    // SAFETY: `mask` is readable for the complete byte length passed to the
    // Linux syscall, and PID zero selects the calling thread.
    let result = unsafe {
        syscall3(
            sched_setaffinity_number(),
            0,
            mask.len(),
            mask.as_ptr().addr(),
        )
    };
    assert_eq!(result, 0, "sched_setaffinity failed with errno {}", -result);
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
fn assert_success(result: isize, operation: &str) {
    assert!(
        !(-4095..0).contains(&result),
        "{operation} failed with errno {}",
        -result,
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const fn sched_getaffinity_number() -> usize {
    204
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "riscv64")
))]
const fn sched_getaffinity_number() -> usize {
    123
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const fn sched_setaffinity_number() -> usize {
    203
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "riscv64")
))]
const fn sched_setaffinity_number() -> usize {
    122
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
unsafe fn syscall3(
    number: usize,
    arg0: usize,
    arg1: usize,
    arg2: usize,
) -> isize {
    let result: isize;
    // SAFETY: register assignment follows the Linux x86_64 syscall ABI.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") number as isize => result,
            in("rdi") arg0,
            in("rsi") arg1,
            in("rdx") arg2,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        )
    };
    result
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
unsafe fn syscall3(
    number: usize,
    arg0: usize,
    arg1: usize,
    arg2: usize,
) -> isize {
    let result: isize;
    // SAFETY: register assignment follows the Linux AArch64 syscall ABI.
    unsafe {
        core::arch::asm!(
            "svc 0",
            in("x8") number,
            inlateout("x0") arg0 as isize => result,
            in("x1") arg1,
            in("x2") arg2,
            options(nostack),
        )
    };
    result
}

#[cfg(all(target_os = "linux", target_arch = "riscv64"))]
unsafe fn syscall3(
    number: usize,
    arg0: usize,
    arg1: usize,
    arg2: usize,
) -> isize {
    let result: isize;
    // SAFETY: register assignment follows the Linux RISC-V syscall ABI.
    unsafe {
        core::arch::asm!(
            "ecall",
            in("a7") number,
            inlateout("a0") arg0 as isize => result,
            in("a1") arg1,
            in("a2") arg2,
            options(nostack),
        )
    };
    result
}
