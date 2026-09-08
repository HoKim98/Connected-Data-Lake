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
            Self::Clock => 113,
            Self::Clone => 220,
            Self::Close => 57,
            Self::Dup => 24,
            Self::Exec => 221,
            Self::Exit => 94,
            Self::Fcntl => 25,
            Self::Kill => 129,
            Self::Lseek => 62,
            Self::MemfdCreate => 279,
            Self::Pread => 67,
            Self::SetGroup => 154,
            Self::Sleep => 101,
            Self::Wait => 260,
            Self::WaitId => 95,
            Self::Write => 64,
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
            "ecall",
            in("a7") number.value(),
            inlateout("a0") first.to_signed() => result,
            in("a1") second,
            in("a2") third,
            in("a3") fourth,
            in("a4") fifth,
            in("a5") sixth,
            options(nostack),
        );
    }
    result
}
