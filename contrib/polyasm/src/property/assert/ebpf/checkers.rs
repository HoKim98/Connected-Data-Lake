//! The limits and the instruction set the two eBPF checkers share.
//!
//! Each block below names one check, the checker that states it, and the
//! bodies on either side of the check: the holding sense for the bodies the
//! checker admits and the contrary sense for the bodies it ends with an
//! error.
//!
//! The limits stand as the two checkers state them: uBPF takes fewer than
//! 65536 instructions, 8 frames, 512 bytes for the main frame and 256 bytes
//! for each local function frame; the kernel takes 1000000 processed
//! instructions, 16 frames and 512 bytes for the frames of one call chain.
//! Both pass 5 arguments in registers R1 to R5. Each limit carries two bodies
//! one step apart, so the check answers at the limit itself.

use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering::Relaxed};

use super::*;

/// The instruction classes both checkers admit: 32-bit and 64-bit
/// arithmetic, the arithmetic shift, negation, the three byte swaps, the
/// 64-bit immediate load, signed and unsigned jumps and the local call.
///
/// uBPF `validate` admits each opcode below without a field error, and the
/// kernel `check_alu_op`, `check_cond_jmp_op` and `check_ld_imm` admit the
/// same set.
const _: () = {
    #[inline(never)]
    fn alu32(lhs: u32, rhs: u32) -> u32 {
        lhs.wrapping_add(rhs).wrapping_sub(3).wrapping_mul(5)
            ^ (lhs & rhs)
            ^ (lhs | 9)
            ^ (lhs << 2)
            ^ (rhs >> 3)
    }

    #[inline(never)]
    fn alu64(lhs: u64, rhs: i64) -> u64 {
        lhs.wrapping_add(rhs as u64) ^ ((rhs >> 7) as u64)
    }

    #[inline(never)]
    fn negate(value: i64) -> i64 {
        value.wrapping_neg()
    }

    #[inline(never)]
    fn swap(half: u16, word: u32, double: u64) -> u64 {
        u64::from(half.swap_bytes())
            ^ u64::from(word.swap_bytes())
            ^ double.swap_bytes()
    }

    #[inline(never)]
    fn wide() -> u64 {
        0x0123_4567_89AB_CDEF
    }

    #[inline(never)]
    fn signed(lhs: i32, rhs: i32) -> i32 {
        if lhs < rhs { lhs } else { rhs }
    }

    #[inline(never)]
    fn unsigned(value: u32) -> u32 {
        if value > 7 {
            1
        } else if value & 4 != 0 {
            2
        } else {
            3
        }
    }

    #[inline(never)]
    fn local(value: u32) -> u32 {
        alu32(value, 1)
    }

    holds!(alu32, alu64, negate, swap, wide, signed, unsigned, local => [
        EBPF, LinuxSafe, XDP,
    ]);
};

/// The opcodes outside the instruction set. A floating-point operation names
/// an opcode both checkers decode as unknown (uBPF `unknown opcode`, kernel
/// `unknown opcode`), and a 128-bit byte swap names an endian immediate
/// outside 16, 32 and 64 (uBPF `invalid endian immediate`).
const _: () = {
    #[inline(never)]
    fn float(value: f32) -> f32 {
        value * 2.0
    }

    #[inline(never)]
    fn swap128(value: u128) -> u128 {
        value.swap_bytes()
    }

    breaks!(float, swap128 => [EBPF, LinuxSafe, XDP]);
};

/// A backward jump onto itself and a backward edge with zero fixed bound end
/// the load (uBPF `infinite loop at PC`, kernel `infinite loop detected`),
/// and a loop whose counter climbs to a constant bound loads (the kernel
/// bounded-loop walk, uBPF `validate` over a jump other than `-1`).
const _: () = {
    #[inline(never)]
    fn spin() -> ! {
        loop {}
    }

    #[inline(never)]
    fn unbounded(limit: u32) -> u32 {
        let mut index = 0;
        while index < limit {
            index = index.wrapping_add(1);
        }
        index
    }

    #[inline(never)]
    fn bounded() -> u32 {
        let mut sum = 0_u32;
        let mut index = 0_u32;
        while index < 16 {
            sum = sum.wrapping_add(index);
            index = index.wrapping_add(1);
        }
        sum
    }

    breaks!(spin, unbounded => [EBPF, LinuxSafe, XDP]);
    holds!(bounded => [EBPF, LinuxSafe, XDP]);
};

/// A call reaches a local function or a helper the checker knows. A
/// recursion (kernel `recursive call`), a call through a function pointer
/// (kernel `unknown opcode` for `BPF_CALLX`, uBPF `call contains invalid type
/// value`) and a call of a foreign function (uBPF `call to nonexistent
/// function`, kernel `invalid func`) end the load.
const _: () = {
    #[inline(never)]
    fn descend(depth: u32) -> u32 {
        if depth == 0 {
            0
        } else {
            descend(depth.wrapping_sub(1))
        }
    }

    #[inline(never)]
    fn twice(value: u32) -> u32 {
        value.wrapping_mul(2)
    }

    #[inline(never)]
    fn indirect(value: u32) -> u32 {
        let function: fn(u32) -> u32 = twice;
        function(value)
    }

    unsafe extern "C" {
        safe fn polyasm_assert_ebpf_foreign(value: u32) -> u32;
    }

    #[inline(never)]
    fn foreign(value: u32) -> u32 {
        polyasm_assert_ebpf_foreign(value)
    }

    breaks!(descend, indirect, foreign => [EBPF, LinuxSafe, XDP]);
};

/// The frames of one call chain. uBPF runs 8 frames (`UBPF_MAX_CALL_DEPTH`)
/// and the kernel 16 (`MAX_CALL_FRAMES`, `the call stack of %d frames is too
/// deep`).
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro chain($($name:ident => $next:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(value: u32) -> u32 {
                $next(value ^ 1)
            }
        )+
    }

    #[inline(never)]
    fn frame0(value: u32) -> u32 {
        value
    }

    chain!(
        frame1 => frame0, frame2 => frame1, frame3 => frame2,
        frame4 => frame3, frame5 => frame4, frame6 => frame5,
        frame7 => frame6, frame8 => frame7, frame9 => frame8,
        frame10 => frame9, frame11 => frame10, frame12 => frame11,
        frame13 => frame12, frame14 => frame13, frame15 => frame14,
        frame16 => frame15,
    );

    // `frame7` runs 8 frames, `frame8` 9, `frame15` 16 and `frame16` 17.
    holds!(frame7 => [EBPF, LinuxSafe, XDP]);
    breaks!(frame8 => [EBPF]);
    holds!(frame8, frame15 => [LinuxSafe, XDP]);
    breaks!(frame16 => [EBPF, LinuxSafe, XDP]);
};

/// Both checkers pass arguments in R1 to R5, so a function takes 5
/// arguments at most (kernel `Function %s has %d > %d args`).
const _: () = {
    #[inline(never)]
    fn five(a: u32, b: u32, c: u32, d: u32, e: u32) -> u32 {
        a ^ b ^ c ^ d ^ e
    }

    #[inline(never)]
    fn six(a: u32, b: u32, c: u32, d: u32, e: u32, f: u32) -> u32 {
        a ^ b ^ c ^ d ^ e ^ f
    }

    holds!(five => [EBPF, LinuxSafe, XDP]);
    breaks!(six => [EBPF, LinuxSafe, XDP]);
};

/// The stack. uBPF gives the main frame 512 bytes and each local function
/// frame 256 bytes (`UBPF_EBPF_LOCAL_FUNCTION_STACK_SIZE`); the kernel gives
/// the frames of one call chain 512 bytes together (`MAX_BPF_STACK`,
/// `combined stack size of %d calls is %d. Too large`).
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro reader($($name:ident: $bytes:literal),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(bytes: &[u8; $bytes]) -> u8 {
                bytes[0] ^ bytes[$bytes - 1]
            }
        )+
    }

    reader!(read64: 64, read200: 200, read300: 300, read400: 400, read600: 600);

    #[inline(never)]
    fn frame64(value: u8) -> u8 {
        let bytes = [value; 64];
        read64(&bytes)
    }

    #[inline(never)]
    fn frame600(value: u8) -> u8 {
        let bytes = [value; 600];
        read600(&bytes)
    }

    #[inline(never)]
    fn callee200(value: u8) -> u8 {
        let bytes = [value; 200];
        read200(&bytes)
    }

    #[inline(never)]
    fn callee300(value: u8) -> u8 {
        let bytes = [value; 300];
        read300(&bytes)
    }

    #[inline(never)]
    fn frames400and200(value: u8) -> u8 {
        let bytes = [value; 400];
        read400(&bytes) ^ callee200(value)
    }

    #[inline(never)]
    fn frames300and300(value: u8) -> u8 {
        let bytes = [value; 300];
        read300(&bytes) ^ callee300(value)
    }

    #[inline(never)]
    fn frames64and300(value: u8) -> u8 {
        frame64(value) ^ callee300(value)
    }

    holds!(frame64 => [EBPF, LinuxSafe, XDP]);
    breaks!(frame600, frames300and300 => [EBPF, LinuxSafe, XDP]);
    holds!(frames400and200 => [EBPF]);
    breaks!(frames400and200 => [LinuxSafe, XDP]);
    breaks!(frames64and300 => [EBPF]);
    holds!(frames64and300 => [LinuxSafe, XDP]);
};

/// Division. Both checkers admit an unsigned division and remainder, and an
/// eBPF division by zero answers zero; the kernel ends a division by the
/// constant zero (`div by zero`). A divisor the body leaves unchecked carries
/// the Rust zero check, whose panic path has zero eBPF instructions.
const _: () = {
    #[inline(never)]
    fn constant(value: u32) -> u32 {
        (value / 7).wrapping_add(value % 5)
    }

    #[inline(never)]
    fn checked(lhs: u64, rhs: u64) -> u64 {
        lhs.checked_div(rhs).unwrap_or(0)
    }

    #[inline(never)]
    fn unchecked(lhs: u32, rhs: u32) -> u32 {
        lhs / rhs
    }

    holds!(constant, checked => [EBPF, LinuxSafe, XDP]);
    breaks!(unchecked => [EBPF, LinuxSafe, XDP]);
};

/// Atomics. Both checkers admit add, and, or, xor, exchange and
/// compare-exchange on 4 and 8 bytes; the kernel ends any other operand size
/// (`invalid atomic operand size`) and any other operation (`BPF_ATOMIC uses
/// invalid atomic opcode`), and uBPF does the same (`invalid atomic
/// operation`).
const _: () = {
    #[inline(never)]
    fn word() -> u32 {
        let cell = AtomicU32::new(1);
        cell.fetch_add(2, Relaxed);
        cell.fetch_and(7, Relaxed);
        cell.fetch_or(8, Relaxed);
        cell.fetch_xor(1, Relaxed);
        cell.swap(3, Relaxed);
        let _ = cell.compare_exchange(3, 5, Relaxed, Relaxed);
        cell.into_inner()
    }

    #[inline(never)]
    fn double() -> u64 {
        let cell = AtomicU64::new(1);
        cell.fetch_add(2, Relaxed);
        cell.into_inner()
    }

    #[inline(never)]
    fn byte() -> u8 {
        let cell = AtomicU8::new(1);
        cell.fetch_add(2, Relaxed);
        cell.into_inner()
    }

    #[inline(never)]
    fn maximum() -> u32 {
        let cell = AtomicU32::new(1);
        cell.fetch_max(9, Relaxed);
        cell.into_inner()
    }

    holds!(word, double => [EBPF, LinuxSafe, XDP]);
    breaks!(byte, maximum => [EBPF, LinuxSafe, XDP]);
};

/// Memory. A read through a bounds check the body states loads (kernel
/// `check_packet_access` over the checked range); a read the body leaves
/// unchecked carries the Rust bounds check, whose panic path has zero eBPF
/// instructions (kernel `invalid access to packet`).
const _: () = {
    #[inline(never)]
    fn checked(packet: &[u8]) -> u16 {
        match packet.get(..14) {
            Some(header) => u16::from_be_bytes([header[12], header[13]]),
            None => 0,
        }
    }

    #[inline(never)]
    fn unchecked(packet: &[u8]) -> u8 {
        packet[12]
    }

    holds!(checked => [EBPF, LinuxSafe, XDP]);
    breaks!(unchecked => [EBPF, LinuxSafe, XDP]);
};

/// Pointers. The kernel ends a program that turns a pointer into an integer
/// it hands out (`R%d leaks addr`) and a function that returns a pointer
/// into its own frame (`cannot return stack pointer to the caller`); uBPF
/// carries both as plain values.
const _: () = {
    #[inline(never)]
    fn leak(value: &u32) -> usize {
        (value as *const u32).expose_provenance()
    }

    #[allow(dangling_pointers_from_locals)]
    #[inline(never)]
    fn escape() -> *const u32 {
        let local = 7_u32;
        &raw const local
    }

    holds!(leak, escape => [EBPF]);
    breaks!(leak, escape => [LinuxSafe, XDP]);
};

/// Program size. uBPF takes fewer than 65536 instructions (`too many
/// instructions`), and the kernel walks 1000000 instructions at most (`BPF
/// program is too large`), each iteration of a bounded loop counted once
/// more.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro twice($($body:tt)*) {
        $($body)* $($body)*
    }

    #[inline(never)]
    fn large(value: u32) -> u32 {
        let mut state = value;
        twice! { twice! { twice! { twice! {
        twice! { twice! { twice! { twice! {
        twice! { twice! { twice! { twice! {
        twice! { twice! { twice! { twice! {
            state ^= 0x5A;
        } } } }
        } } } }
        } } } }
        } } } }
        state ^= 0xA5;
        state
    }

    #[inline(never)]
    fn walked() -> u32 {
        let mut sum = 0_u32;
        let mut index = 0_u32;
        while index < 2_000_000 {
            sum = sum.wrapping_add(index);
            index = index.wrapping_add(1);
        }
        sum
    }

    breaks!(large => [EBPF]);
    holds!(large => [LinuxSafe, XDP]);
    holds!(walked => [EBPF]);
    breaks!(walked => [LinuxSafe, XDP]);
};
