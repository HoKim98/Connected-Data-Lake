use crate::bootloader::info::{BootInfo, SerialPort};

/// Start booting without other helper linkers.
pub extern "C" fn init<S>(boot_info: BootInfo<S>) -> !
where
    S: SerialPort,
{
    // TODO: 인식가능한 기본(early) 장치들 모두 uRing 으로 초기화하기 (macros?)
    // TODO: - macros: WASI, gRPC, Rust trait 등등 호환가능하게... 제네릭은..?
    // TODO: Ring/0 초기화하기
    // TODO: Ring/0: 페이징 (페이지 테이블 등록), 보호 모드 및 x86_64 활성화하기
    // TODO: Ring/0: Generic 자원 테이블 등록: CPU, 메모리 페이지 (buddy), H/W
    // 자원, 보호 모드 등..

    boot_info
        .serials
        .com1
        .send("[INFO] Kernel Started: UEFI is Dead.\n");
    boot_info
        .serials
        .com1
        .send("[INFO] Hello from Bare Metal TTY!\n");

    // TODO: 예제
    {
        #[allow(unconditional_recursion)]
        #[cold]
        #[inline(never)]
        fn stack_overflow() {
            stack_overflow(); // 재귀 호출할 때마다 스택에 반환 주소를 push 합니다
            unsafe { core::ptr::read_volatile::<u8>(core::ptr::null()) }; // "tail call elimination" 방지하기
        }

        // 스택 오버플로우 일으키기
        stack_overflow();
    }

    // In `x86_64` target, use HLT to sleep CPU
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("hlt")
    };

    loop {
        core::hint::spin_loop();
    }
}
