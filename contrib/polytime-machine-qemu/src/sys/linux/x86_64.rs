use ::wasm_direct_core::primitive::UnsignedPrimitive;

use super::Invocation;

#[derive(Copy, Clone)]
pub(super) enum Number {
    Clock,
    Clone,
    Close,
    Dup,
    Exec,
    Exit,
    Fcntl,
    Kill,
    Lseek,
    MemfdCreate,
    Pread,
    SetGroup,
    Sleep,
    Wait,
    WaitId,
    Write,
}

impl Number {
    #[inline]
    fn value(self) -> usize {
        match self {
            Self::Clock => 228,
            Self::Clone => 56,
            Self::Close => 3,
            Self::Dup => 292,
            Self::Exec => 59,
            Self::Exit => 231,
            Self::Fcntl => 72,
            Self::Kill => 62,
            Self::Lseek => 8,
            Self::MemfdCreate => 319,
            Self::Pread => 17,
            Self::SetGroup => 109,
            Self::Sleep => 35,
            Self::Wait => 61,
            Self::WaitId => 247,
            Self::Write => 1,
        }
    }
}

/// Invokes the host architecture's Linux syscall ABI.
///
/// # Safety
/// The caller must uphold the selected syscall's pointer and resource contract.
#[inline]
pub(super) unsafe fn call(invocation: Invocation) -> isize {
    let Invocation {
        number,
        arguments: [first, second, third, fourth, fifth, sixth],
    } = invocation;
    let result: isize;
    // SAFETY: Registers and clobbers are the Linux syscall ABI for this host.
    unsafe {
        ::core::arch::asm!(
            "syscall",
            inlateout("rax") number.value().to_signed() => result,
            in("rdi") first,
            in("rsi") second,
            in("rdx") third,
            in("r10") fourth,
            in("r8") fifth,
            in("r9") sixth,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    result
}
