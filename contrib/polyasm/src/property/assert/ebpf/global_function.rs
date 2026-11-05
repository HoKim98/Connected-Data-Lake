use core::{mem::MaybeUninit, polyasm::ebpf::execute, ptr};

use super::*;

#[inline(always)]
fn memory_word(memory: *const [u64; 24], off: isize) -> i32 {
    low32(load32(memory.cast::<u8>(), off)).cast_signed()
}

/// `progs/verifier_global_subprogs.c:48` and `:73`,
/// `chained_global_func_calls_success` and `chained_global_func_calls_bad`:
/// the global `global_calls_good_only` returns `global_good`, which returns
/// `arr[0]` of the global `int arr[1]`, and the main program adds
/// `global_dead` (`arr[0] * 2`) where the frozen `call_dead_subprog` stands
/// true; the global `global_calls_bad` adds `global_good` and `global_bad`,
/// which returns `arr[unkn_idx]` for the global `int unkn_idx`.
/// `SEC("?raw_tp") __success __log_level(6)
/// __msg("('global_calls_good_only') is global and assumed valid.")
/// __msg("Validating global_good() func") __msg("('global_good') is safe for
/// any args that match its prototype")` with the instruction counts per
/// function, and `__failure __log_level(2) __msg("('global_calls_bad') is
/// global and assumed valid.") __msg("Validating global_bad() func")
/// __msg("math between map_value pointer and register")`: the kernel loads
/// the first program and ends the second.
const _: () = {
    static mut ARR: [i32; 1] = [0; 1];
    static mut UNKN_IDX: i32 = 0;
    const CALL_DEAD_SUBPROG: bool = false;

    #[inline(never)]
    fn global_bad() -> i64 {
        global();
        let arr = &raw const ARR;
        let unkn_idx = &raw const UNKN_IDX;
        // SAFETY: `arr` and `unkn_idx` name the globals `arr` and `unkn_idx`
        // of the program, which it reads alone.
        unsafe {
            i64::from((*arr)[offset(i64::from(*unkn_idx).cast_unsigned())])
        }
    }

    #[inline(never)]
    fn global_good() -> i64 {
        global();
        let arr = &raw const ARR;
        // SAFETY: `arr` names the global `arr` of the program, which it
        // reads alone.
        unsafe { i64::from((*arr)[0]) }
    }

    #[inline(never)]
    fn global_calls_bad() -> i64 {
        global();
        global_good().wrapping_add(global_bad())
    }

    #[inline(never)]
    fn global_calls_good_only() -> i64 {
        global();
        global_good()
    }

    #[inline(never)]
    fn global_dead() -> i64 {
        global();
        let arr = &raw const ARR;
        // SAFETY: `arr` names the global `arr` of the program, which it
        // reads alone.
        unsafe { i64::from((*arr)[0]).wrapping_mul(2) }
    }

    #[inline(never)]
    fn chained_global_func_calls_success() -> u64 {
        let mut sum: i64 = 0;
        if CALL_DEAD_SUBPROG {
            sum = sum.wrapping_add(global_dead());
        }
        u64::from(low32(
            global_calls_good_only().wrapping_add(sum).cast_unsigned(),
        ))
    }

    #[inline(never)]
    fn chained_global_func_calls_bad() -> u64 {
        u64::from(low32(global_calls_bad().cast_unsigned()))
    }

    holds!(chained_global_func_calls_success      => [LinuxSafe, XDP]);
    breaks!(chained_global_func_calls_bad      => [LinuxSafe, XDP]);
};

/// `progs/verifier_global_subprogs.c:97` and `:106`,
/// `guarded_unsupp_global_called` and `unguarded_unsupp_global_called`: the
/// global `global_unsupp(const int *mem)` returns 0 for null and `mem[100]`
/// otherwise; the first program calls it with null where the frozen
/// `skip_unsupp_global` (true) stands false, and the second calls it with
/// the 4-byte frame local `x = 0`. `SEC("?raw_tp") __success` and
/// `__failure __log_level(2) __msg("Func#1 ('global_unsupp') is global and
/// assumed valid.") __msg("Validating global_unsupp() func#1...")
/// __msg("value is outside of the allowed memory range")`: the kernel loads
/// the first program, which leaves the function unchecked, and ends the
/// second.
const _: () = {
    const SKIP_UNSUPP_GLOBAL: bool = true;

    #[inline(never)]
    fn global_unsupp(mem: *const i32) -> i32 {
        global();
        if mem.is_null() {
            return 0;
        }
        // SAFETY: `mem` names memory of 4 bytes, the argument the kernel
        // checks against the prototype.
        unsafe { mem.wrapping_add(100).read() }
    }

    #[inline(never)]
    fn guarded_unsupp_global_called() -> u64 {
        if !SKIP_UNSUPP_GLOBAL {
            return u64::from(global_unsupp(ptr::null()).cast_unsigned());
        }
        0
    }

    #[inline(never)]
    fn unguarded_unsupp_global_called() -> u64 {
        let x: i32 = 0;
        u64::from(global_unsupp(&x).cast_unsigned())
    }

    holds!(guarded_unsupp_global_called      => [LinuxSafe, XDP]);
    breaks!(unguarded_unsupp_global_called      => [LinuxSafe, XDP]);
};

/// `progs/verifier_global_subprogs.c:125`, `arg_tag_nullable_ptr_fail`: the
/// global `subprog_nullable_ptr_bad(int *p)` returns `(*p) * 2`, the load ahead
/// of any null check, called with the frame local `x = 42`. `SEC("?raw_tp")
/// __failure __log_level(2) __msg("invalid mem access 'mem_or_null'")`: the
/// kernel ends the load, the prototype admitting null.
const _: () = {
    #[inline(never)]
    fn subprog_nullable_ptr_bad(p: *const i32) -> i32 {
        global();
        // SAFETY: `p` names null or memory of 4 bytes, the argument the
        // kernel checks against the prototype.
        unsafe { p.read() }.wrapping_mul(2)
    }

    #[inline(never)]
    fn arg_tag_nullable_ptr_fail() -> u64 {
        let x: i32 = 42;
        u64::from(subprog_nullable_ptr_bad(&x).cast_unsigned())
    }

    breaks!(arg_tag_nullable_ptr_fail      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_global_subprogs.c:144`.
const _: () = {
    #[repr(C)]
    struct UserStructT {
        x: i32,
    }

    #[inline(never)]
    fn subprog_user_anon_mem(t: *const UserStructT) -> i32 {
        global();
        if t.is_null() {
            return 0;
        }
        // SAFETY: `t` names memory of 4 bytes, the argument the kernel
        // checks against the prototype.
        unsafe { (*t).x }
    }

    #[inline(never)]
    fn anon_user_mem_valid() -> u64 {
        let t = UserStructT { x: 42 };
        u64::from(subprog_user_anon_mem(&t).cast_unsigned())
    }

    #[inline(never)]
    fn anon_user_mem_huge_size_invalid() -> u64 {
        let tiny: i32 = 42;
        let _p = ptr::from_ref(&tiny);
        ended()
    }

    holds!(anon_user_mem_valid      => [LinuxSafe, XDP]);
    breaks!(
        anon_user_mem_huge_size_invalid     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_global_subprogs.c:187` and `:196`,
/// `arg_tag_nonnull_ptr_good` and `arg_tag_nonnull_ptr_null_bad`: the global
/// `subprog_nonnull_ptr_good(int *p1 __arg_nonnull, int *p2
/// __arg_nonnull)` returns `(*p1) * (*p2)`, called with the global `x = 47`
/// and the frame local `y = 74`, or with null and `y`. `SEC("?raw_tp")
/// __success __log_level(2)` and `__failure __log_level(2) __msg("R1 is
/// expected to be non-NULL")`: the kernel loads the first program and ends
/// the second.
/// The global pointer prototype carries write authority for both arguments.
/// Mutable references preserve that authority in the positive; the readonly
/// companion supplies shared references to the same multiplication.
const _: () = {
    #[inline(never)]
    fn subprog_nonnull_ptr_good(p1: &mut i32, p2: &mut i32) -> i32 {
        global();
        (*p1).wrapping_mul(*p2)
    }

    #[inline(never)]
    fn arg_tag_nonnull_ptr_good(x: &mut i32) -> u64 {
        let mut y: i32 = 74;
        u64::from(subprog_nonnull_ptr_good(x, &mut y).cast_unsigned())
    }

    #[inline(never)]
    fn subprog_nonnull_ptr_good_readonly(p1: &i32, p2: &i32) -> i32 {
        global();
        (*p1).wrapping_mul(*p2)
    }

    #[inline(never)]
    fn arg_tag_nonnull_ptr_good_readonly(x: &i32) -> u64 {
        let y: i32 = 74;
        u64::from(subprog_nonnull_ptr_good_readonly(x, &y).cast_unsigned())
    }

    #[inline(never)]
    fn arg_tag_nonnull_ptr_null_bad() -> u64 {
        let mut y: i32 = 74;
        u64::from(
            subprog_nonnull_ptr_good(
                unsafe { &mut *ptr::null_mut::<i32>() },
                &mut y,
            )
            .cast_unsigned(),
        )
    }

    holds!(arg_tag_nonnull_ptr_good      => [LinuxSafe, XDP]);
    breaks!(
        arg_tag_nonnull_ptr_good_readonly,
        arg_tag_nonnull_ptr_null_bad => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_global_subprogs.c:525`, `return_from_void_global`:
/// the caller reads register R0 after a global callee returns void.
/// The instruction-level requirement demands a prior write to the returned
/// register.
const _: () = {
    #[inline(never)]
    fn foo() {
        global();
    }

    #[inline(never)]
    fn return_from_void_global() -> u64 {
        foo();
        execute(&[
            0x0000_0000_0000_01bf,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ])
    }
    breaks!(return_from_void_global      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_global_ptr_args.c:366`.
const _: () = {
    #[repr(C)]
    #[allow(dead_code)]
    struct PktArg {
        x: u64,
        pad: [u8; 56],
    }

    #[inline(never)]
    fn subprog_pkt_ptr_no_change(p: *const PktArg) -> i32 {
        global();
        if p.is_null() {
            return 0;
        }
        low32(load64(p.cast(), 0)).cast_signed()
    }

    #[inline(never)]
    fn pkt_ptr_to_global_mem_arg_no_change(packet: &[u8]) -> u64 {
        let range = packet.as_ptr_range();
        let data = range.start;
        let data_end = range.end;
        let p = data.cast::<PktArg>();
        if p.wrapping_add(1).cast::<u8>() > data_end {
            return 0;
        }
        u64::from(subprog_pkt_ptr_no_change(p).cast_unsigned())
    }

    holds!(pkt_ptr_to_global_mem_arg_no_change      => [LinuxSafe, XDP]);
};

/// Global calls with three 260-byte frames from progs/test_global_func1.c.
/// Each frame stores zero to every byte through volatile writes, then reads
/// byte 259 through a volatile load. Mutable input references carry the
/// nonnull memory into the original nested calls.
const _: () = {
    const MAX_STACK: usize = 260;

    #[inline(never)]
    fn f0(_var: i32, memory: *const [u64; 24]) -> i32 {
        memory_word(memory, 0)
    }

    #[inline(never)]
    fn f1(memory: &mut [u64; 24]) -> i32 {
        global();
        let mut buf = [0_u8; MAX_STACK];
        let mut index = 0;
        while index < MAX_STACK {
            // SAFETY: index stays within this frame array.
            unsafe {
                ptr::write_volatile(buf.as_mut_ptr().wrapping_add(index), 0);
            }
            index += 1;
        }
        // SAFETY: MAX_STACK - 1 names the last initialized byte.
        let _sink = unsafe {
            ptr::read_volatile(buf.as_ptr().wrapping_add(MAX_STACK - 1))
        };
        f0(0, memory).wrapping_add(memory_word(memory, 0))
    }

    #[inline(never)]
    fn f3(val: i32, memory: &mut [u64; 24], var: i32) -> i32 {
        global();
        let mut buf = [0_u8; MAX_STACK];
        let mut index = 0;
        while index < MAX_STACK {
            // SAFETY: index stays within this frame array.
            unsafe {
                ptr::write_volatile(buf.as_mut_ptr().wrapping_add(index), 0);
            }
            index += 1;
        }
        // SAFETY: MAX_STACK - 1 names the last initialized byte.
        let _sink = unsafe {
            ptr::read_volatile(buf.as_ptr().wrapping_add(MAX_STACK - 1))
        };
        memory_word(memory, 40).wrapping_mul(val).wrapping_mul(var)
    }

    #[inline(never)]
    fn f2(val: i32, memory: &mut [u64; 24]) -> i32 {
        global();
        let mut buf = [0_u8; MAX_STACK];
        let mut index = 0;
        while index < MAX_STACK {
            // SAFETY: index stays within this frame array.
            unsafe {
                ptr::write_volatile(buf.as_mut_ptr().wrapping_add(index), 0);
            }
            index += 1;
        }
        // SAFETY: MAX_STACK - 1 names the last initialized byte.
        let _sink = unsafe {
            ptr::read_volatile(buf.as_ptr().wrapping_add(MAX_STACK - 1))
        };
        f1(memory).wrapping_add(f3(val, memory, 1))
    }

    #[inline(never)]
    fn global_func1(memory: &mut [u64; 24]) -> u64 {
        let sum = f0(1, memory)
            .wrapping_add(f1(memory))
            .wrapping_add(f2(2, memory))
            .wrapping_add(f3(3, memory, 4));
        u64::from(sum.cast_unsigned())
    }

    breaks!(global_func1      => [LinuxSafe, XDP]);
};

/// `progs/test_global_func2.c:39`, `global_func2`: the program of
/// `global_func1` whose `f1` and `f3` hold the frame array at `MAX_STACK` of
/// `512 - 3 * 32` bytes and whose `f2` holds none. `__success`: the kernel
/// loads the program. The positive uses mutable input references and volatile
/// stores to every array byte, followed by a volatile read at byte 415.
/// The readonly companion keeps the original raw-pointer callee family.
const _: () = {
    const MAX_STACK: usize = 512 - 3 * 32;

    #[inline(never)]
    fn f0(_var: i32, memory: *const [u64; 24]) -> i32 {
        memory_word(memory, 0)
    }

    #[inline(never)]
    fn f1(memory: &mut [u64; 24]) -> i32 {
        global();
        let mut buf = [0_u8; MAX_STACK];
        let mut index = 0;
        while index < MAX_STACK {
            // SAFETY: index stays within this frame array.
            unsafe {
                ptr::write_volatile(buf.as_mut_ptr().wrapping_add(index), 0);
            }
            index += 1;
        }
        // SAFETY: MAX_STACK - 1 names the last initialized byte.
        let _sink = unsafe {
            ptr::read_volatile(buf.as_ptr().wrapping_add(MAX_STACK - 1))
        };
        f0(0, memory).wrapping_add(memory_word(memory, 0))
    }

    #[inline(never)]
    fn f3(val: i32, memory: &mut [u64; 24], var: i32) -> i32 {
        global();
        let mut buf = [0_u8; MAX_STACK];
        let mut index = 0;
        while index < MAX_STACK {
            // SAFETY: index stays within this frame array.
            unsafe {
                ptr::write_volatile(buf.as_mut_ptr().wrapping_add(index), 0);
            }
            index += 1;
        }
        // SAFETY: MAX_STACK - 1 names the last initialized byte.
        let _sink = unsafe {
            ptr::read_volatile(buf.as_ptr().wrapping_add(MAX_STACK - 1))
        };
        memory_word(memory, 40).wrapping_mul(val).wrapping_mul(var)
    }

    #[inline(never)]
    fn f2(val: i32, memory: &mut [u64; 24]) -> i32 {
        global();
        f1(memory).wrapping_add(f3(val, memory, 1))
    }

    #[inline(never)]
    fn global_func2(memory: &mut [u64; 24]) -> u64 {
        let sum = f0(1, memory)
            .wrapping_add(f1(memory))
            .wrapping_add(f2(2, memory))
            .wrapping_add(f3(3, memory, 4));
        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn f1_readonly(memory: *const [u64; 24]) -> i32 {
        global();
        let buf = [0_u8; MAX_STACK];
        let _sink = buf[MAX_STACK - 1];
        f0(0, memory).wrapping_add(memory_word(memory, 0))
    }

    #[inline(never)]
    fn f3_readonly(val: i32, memory: *const [u64; 24], var: i32) -> i32 {
        global();
        let buf = [0_u8; MAX_STACK];
        let _sink = buf[MAX_STACK - 1];
        memory_word(memory, 40).wrapping_mul(val).wrapping_mul(var)
    }

    #[inline(never)]
    fn f2_readonly(val: i32, memory: *const [u64; 24]) -> i32 {
        global();
        f1_readonly(memory).wrapping_add(f3_readonly(val, memory, 1))
    }

    #[inline(never)]
    fn global_func2_readonly(memory: &[u64; 24]) -> u64 {
        let memory = ptr::from_ref(memory);
        let sum = f0(1, memory)
            .wrapping_add(f1_readonly(memory))
            .wrapping_add(f2_readonly(2, memory))
            .wrapping_add(f3_readonly(3, memory, 4));
        u64::from(sum.cast_unsigned())
    }

    holds!(global_func2      => [LinuxSafe, XDP]);
    breaks!(global_func2_readonly => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/test_global_func3.c:83`.
const _: () = {
    #[inline(never)]
    fn f1(memory: &[u64; 24]) -> i32 {
        memory_word(ptr::from_ref(memory), 0)
    }

    #[inline(never)]
    fn f2(val: i32, memory: &[u64; 24]) -> i32 {
        f1(memory).wrapping_add(val)
    }

    #[inline(never)]
    fn f3(val: i32, memory: &[u64; 24], var: i32) -> i32 {
        f2(var, memory).wrapping_add(val)
    }

    #[inline(never)]
    fn f4(memory: &[u64; 24]) -> i32 {
        f3(1, memory, 2)
    }

    #[inline(never)]
    fn f5(memory: &[u64; 24]) -> i32 {
        f4(memory)
    }

    #[inline(never)]
    fn f6(memory: &[u64; 24]) -> i32 {
        f5(memory)
    }

    #[inline(never)]
    fn f7(memory: &[u64; 24]) -> i32 {
        f6(memory)
    }

    #[inline(never)]
    fn f8(memory: &[u64; 24]) -> i32 {
        f7(memory)
    }

    #[inline(never)]
    fn f9(memory: &[u64; 24]) -> i32 {
        f8(memory)
    }

    #[inline(never)]
    fn f10(memory: &[u64; 24]) -> i32 {
        f9(memory)
    }

    #[inline(never)]
    fn f11(memory: &[u64; 24]) -> i32 {
        f10(memory)
    }

    #[inline(never)]
    fn f12(memory: &[u64; 24]) -> i32 {
        f11(memory)
    }

    #[inline(never)]
    fn f13(memory: &[u64; 24]) -> i32 {
        f12(memory)
    }

    #[inline(never)]
    fn f14(memory: &[u64; 24]) -> i32 {
        f13(memory)
    }

    #[inline(never)]
    fn f15(memory: &[u64; 24]) -> i32 {
        f14(memory)
    }

    #[inline(never)]
    fn f16(memory: &[u64; 24]) -> i32 {
        f15(memory)
    }

    #[inline(never)]
    fn global_func3(memory: &[u64; 24]) -> u64 {
        u64::from(f16(memory).cast_unsigned())
    }

    breaks!(global_func3      => [LinuxSafe, XDP]);
};

/// `progs/test_global_func4.c:53`, `global_func4`: a `tc` program calls
/// `f7`, the same chain of seven functions as `global_func3` with each
/// function global. `__success`: the kernel loads the program, each global
/// function starting a call chain of its own. The positive carries mutable
/// references through all seven calls; the readonly companion retains the
/// original raw-pointer chain and shared root input.
const _: () = {
    #[inline(never)]
    fn f1(memory: &mut [u64; 24]) -> i32 {
        global();
        memory_word(memory, 0)
    }

    #[inline(never)]
    fn f2(val: i32, memory: &mut [u64; 24]) -> i32 {
        global();
        f1(memory).wrapping_add(val)
    }

    #[inline(never)]
    fn f3(val: i32, memory: &mut [u64; 24], var: i32) -> i32 {
        global();
        f2(var, memory).wrapping_add(val)
    }

    #[inline(never)]
    fn f4(memory: &mut [u64; 24]) -> i32 {
        global();
        f3(1, memory, 2)
    }

    #[inline(never)]
    fn f5(memory: &mut [u64; 24]) -> i32 {
        global();
        f4(memory)
    }

    #[inline(never)]
    fn f6(memory: &mut [u64; 24]) -> i32 {
        global();
        f5(memory)
    }

    #[inline(never)]
    fn f7(memory: &mut [u64; 24]) -> i32 {
        global();
        f6(memory)
    }

    #[inline(never)]
    fn global_func4(memory: &mut [u64; 24]) -> u64 {
        u64::from(f7(memory).cast_unsigned())
    }

    #[inline(never)]
    fn f1_readonly(memory: *const [u64; 24]) -> i32 {
        global();
        memory_word(memory, 0)
    }

    #[inline(never)]
    fn f2_readonly(val: i32, memory: *const [u64; 24]) -> i32 {
        global();
        f1_readonly(memory).wrapping_add(val)
    }

    #[inline(never)]
    fn f3_readonly(val: i32, memory: *const [u64; 24], var: i32) -> i32 {
        global();
        f2_readonly(var, memory).wrapping_add(val)
    }

    #[inline(never)]
    fn f4_readonly(memory: *const [u64; 24]) -> i32 {
        global();
        f3_readonly(1, memory, 2)
    }

    #[inline(never)]
    fn f5_readonly(memory: *const [u64; 24]) -> i32 {
        global();
        f4_readonly(memory)
    }

    #[inline(never)]
    fn f6_readonly(memory: *const [u64; 24]) -> i32 {
        global();
        f5_readonly(memory)
    }

    #[inline(never)]
    fn f7_readonly(memory: *const [u64; 24]) -> i32 {
        global();
        f6_readonly(memory)
    }

    #[inline(never)]
    fn global_func4_readonly(memory: &[u64; 24]) -> u64 {
        u64::from(f7_readonly(ptr::from_ref(memory)).cast_unsigned())
    }

    holds!(global_func4      => [LinuxSafe, XDP]);
    breaks!(global_func4_readonly => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/test_global_func5.c:28`,
/// `progs/test_global_func6.c:28`.
const _: () = {
    #[inline(never)]
    fn f1(memory: *const [u64; 24]) -> i32 {
        global();
        memory_word(memory, 0)
    }

    #[inline(never)]
    fn f3(val: i32, memory: *const [u64; 24]) -> i32 {
        global();
        low32(load32(memory.cast::<u8>(), 40))
            .cast_signed()
            .wrapping_mul(val)
    }

    #[inline(never)]
    fn f2_frame(val: i32, memory: *const [u64; 24]) -> i32 {
        global();
        let context = ptr::from_ref(&val).cast();
        f1(memory).wrapping_add(f3(val, context))
    }

    #[inline(never)]
    fn global_func5(memory: &[u64; 24]) -> u64 {
        let memory = ptr::from_ref(memory);
        let sum = f1(memory)
            .wrapping_add(f2_frame(2, memory))
            .wrapping_add(f3(3, memory));
        u64::from(sum.cast_unsigned())
    }

    #[inline(never)]
    fn f2_moved(val: i32, memory: *const [u64; 24]) -> i32 {
        global();
        let context = memory.wrapping_add(1);
        f1(memory).wrapping_add(f3(val, context))
    }

    #[inline(never)]
    fn global_func6(memory: &[u64; 24]) -> u64 {
        let memory = ptr::from_ref(memory);
        let sum = f1(memory)
            .wrapping_add(f2_moved(2, memory))
            .wrapping_add(f3(3, memory));
        u64::from(sum.cast_unsigned())
    }

    breaks!(global_func5, global_func6      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from progs/test_global_func7.c and
/// progs/test_global_func8.c. The current master accepts the unit-returning
/// global store at byte 44. Its positive carries a mutable reference; the
/// raw companion keeps the original nullable helper prototype.
const _: () = {
    #[inline(never)]
    fn foo_tc_index(memory: &mut [u64; 24]) {
        global();
        store32(ptr::from_mut(memory).cast::<u8>(), 44, 0);
    }

    #[inline(never)]
    fn global_func7(memory: &mut [u64; 24]) -> u64 {
        foo_tc_index(memory);
        0
    }

    #[inline(never)]
    fn foo_tc_index_raw(memory: *mut [u64; 24]) {
        global();
        store32(memory.cast::<u8>(), 44, 0);
    }

    #[inline(never)]
    fn global_func7_raw(memory: &mut [u64; 24]) -> u64 {
        foo_tc_index_raw(ptr::from_mut(memory));
        0
    }

    #[inline(never)]
    fn foo_random(scalars: &mut &[u64]) -> i32 {
        global();
        low32(next_scalar(scalars)).cast_signed()
    }

    #[inline(never)]
    fn global_func8(scalars: &mut &[u64]) -> u64 {
        if foo_random(scalars) == 0 {
            return bounded(0, 0, 1);
        }
        bounded(1, 0, 1)
    }

    holds!(global_func7, global_func8      => [LinuxSafe, XDP]);
    breaks!(global_func7_raw => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/test_global_func9.c:79`.
/// The positive supplies a writable, four-byte-aligned S input and an
/// initialized eight-byte cell. The readonly companion keeps the original
/// input; both negative companions retain an uninitialized eight-byte cell.
const _: () = {
    #[repr(C)]
    struct S {
        x: i32,
    }

    #[repr(C)]
    struct C {
        x: i32,
        y: i32,
    }

    #[inline(never)]
    fn foo(s: *const S, scalars: &mut &[u64]) -> i32 {
        global();
        if !s.is_null() {
            // SAFETY: `s` names memory of 4 bytes, the argument the kernel
            // checks against the prototype.
            let x = unsafe { (*s).x };
            return i32::from(low32(next_scalar(scalars)) < x.cast_unsigned());
        }
        0
    }

    #[inline(never)]
    fn bar(x: *mut i32, scalars: &mut &[u64]) -> i32 {
        global();
        if !x.is_null() {
            // SAFETY: `x` names memory of 4 bytes, the argument the kernel
            // checks against the prototype.
            unsafe { *x &= low32(next_scalar(scalars)).cast_signed() };
        }
        0
    }

    #[inline(never)]
    fn baz(x: *mut i32, scalars: &mut &[u64]) -> i32 {
        global();
        if !x.is_null() {
            // SAFETY: `x` names memory of 4 bytes, the argument the kernel
            // checks against the prototype.
            unsafe {
                let value = x.read_volatile();
                x.write_volatile(
                    value & low32(next_scalar(scalars)).cast_signed(),
                );
            }
        }
        0
    }

    #[inline(never)]
    fn qux(e: *const u32) -> i32 {
        global();
        if !e.is_null() {
            // SAFETY: `e` names memory of 4 bytes, the argument the kernel
            // checks against the prototype.
            return unsafe { *e }.cast_signed();
        }
        0
    }

    #[inline(never)]
    fn quux(arr: *const [i32; 10]) -> i32 {
        global();
        if !arr.is_null() {
            // SAFETY: `arr` names memory of 40 bytes, the argument the
            // kernel checks against the prototype.
            return unsafe { (*arr)[9] };
        }
        0
    }

    #[inline(never)]
    fn quuz(p: *mut u64) -> i32 {
        global();
        if !p.is_null() {
            // SAFETY: `p` names an eight-byte cell, the argument the kernel
            // checks against the prototype.
            unsafe { p.write(0_u64) };
        }
        0
    }

    #[inline(never)]
    fn global_func9(
        memory: &[u64; 24],
        value: Option<&mut S>,
        global_data_x: &mut i32,
        global_data_y: &mut i32,
        scalars: &mut &[u64],
    ) -> u64 {
        let mut result: i32 = 0;
        {
            let s = S {
                x: memory_word(ptr::from_ref(memory), 0),
            };
            result |= foo(&s, scalars);
        }
        {
            let _key: u32 = 1;
            let s = value
                .map_or(ptr::null(), |value| ptr::from_mut(value).cast_const());
            result |= foo(s, scalars);
        }
        {
            let c = C {
                x: memory_word(ptr::from_ref(memory), 0),
                y: memory_word(ptr::from_ref(memory), 140),
            };
            result |= foo(ptr::from_ref(&c).cast(), scalars);
        }
        {
            result |= foo(ptr::null(), scalars);
        }
        {
            bar(&mut result, scalars);
            bar(global_data_x, scalars);
        }
        {
            result |= baz(global_data_y, scalars);
        }
        {
            let e: u32 = 0;
            result |= qux(&e);
        }
        {
            let array = [0_i32; 10];
            result |= quux(&array);
        }
        {
            let mut p = 0_u64;
            result |= quuz(ptr::from_mut(&mut p));
        }
        bounded(if result != 0 { 1 } else { 0 }, 0, 1)
    }

    #[inline(never)]
    fn global_func9_readonly(
        memory: &[u64; 24],
        value: Option<&[u8; 4]>,
        global_data_x: &mut i32,
        global_data_y: &mut i32,
        scalars: &mut &[u64],
    ) -> u64 {
        let mut result: i32 = 0;
        {
            let s = S {
                x: memory_word(ptr::from_ref(memory), 0),
            };
            result |= foo(&s, scalars);
        }
        {
            let _key: u32 = 1;
            let s = value.map_or(ptr::null(), |value| value.as_ptr().cast());
            result |= foo(s, scalars);
        }
        {
            let c = C {
                x: memory_word(ptr::from_ref(memory), 0),
                y: memory_word(ptr::from_ref(memory), 140),
            };
            result |= foo(ptr::from_ref(&c).cast(), scalars);
        }
        {
            result |= foo(ptr::null(), scalars);
        }
        {
            bar(&mut result, scalars);
            bar(global_data_x, scalars);
        }
        {
            result |= baz(global_data_y, scalars);
        }
        {
            let e: u32 = 0;
            result |= qux(&e);
        }
        {
            let array = [0_i32; 10];
            result |= quux(&array);
        }
        {
            let mut p = MaybeUninit::<u64>::uninit();
            result |= quuz(p.as_mut_ptr());
        }
        bounded(if result != 0 { 1 } else { 0 }, 0, 1)
    }

    #[inline(never)]
    fn global_func9_uninitialized(
        memory: &[u64; 24],
        value: Option<&mut S>,
        global_data_x: &mut i32,
        global_data_y: &mut i32,
        scalars: &mut &[u64],
    ) -> u64 {
        let mut result: i32 = 0;
        {
            let s = S {
                x: memory_word(ptr::from_ref(memory), 0),
            };
            result |= foo(&s, scalars);
        }
        {
            let _key: u32 = 1;
            let s = value
                .map_or(ptr::null(), |value| ptr::from_mut(value).cast_const());
            result |= foo(s, scalars);
        }
        {
            let c = C {
                x: memory_word(ptr::from_ref(memory), 0),
                y: memory_word(ptr::from_ref(memory), 140),
            };
            result |= foo(ptr::from_ref(&c).cast(), scalars);
        }
        {
            result |= foo(ptr::null(), scalars);
        }
        {
            bar(&mut result, scalars);
            bar(global_data_x, scalars);
        }
        {
            result |= baz(global_data_y, scalars);
        }
        {
            let e: u32 = 0;
            result |= qux(&e);
        }
        {
            let array = [0_i32; 10];
            result |= quux(&array);
        }
        {
            let mut p = MaybeUninit::<u64>::uninit();
            result |= quuz(p.as_mut_ptr());
        }
        bounded(if result != 0 { 1 } else { 0 }, 0, 1)
    }

    holds!(global_func9      => [LinuxSafe, XDP]);
    breaks!(global_func9_readonly, global_func9_uninitialized => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/test_global_func10.c:24`,
/// `progs/test_global_func14.c:17`.
const _: () = {
    #[repr(C)]
    struct Small {
        x: i64,
    }

    #[repr(C)]
    struct Big {
        x: i64,
        y: i64,
    }

    #[repr(C)]
    struct S {
        x: i32,
    }

    #[inline(never)]
    fn foo_big(big: *const Big, scalars: &mut &[u64]) -> i32 {
        global();
        if big.is_null() {
            return 0;
        }
        // SAFETY: `big` names memory of 16 bytes, the argument the kernel
        // checks against the prototype.
        let y = unsafe { (*big).y };
        i32::from(i64::from(low32(next_scalar(scalars))) < y)
    }

    #[inline(never)]
    fn global_func10(memory: &[u64; 24], scalars: &mut &[u64]) -> u64 {
        let small = Small {
            x: i64::from(memory_word(ptr::from_ref(memory), 0)),
        };
        let answer = foo_big(ptr::from_ref(&small).cast(), scalars);
        bounded(if answer != 0 { 1 } else { 0 }, 0, 1)
    }

    #[inline(never)]
    fn foo_checked(s: *const S, scalars: &mut &[u64]) -> i32 {
        global();
        if s.is_null() {
            return 0;
        }
        // SAFETY: `s` names memory of 4 bytes, the argument the kernel
        // checks against the prototype.
        let x = unsafe { (*s).x };
        i32::from(low32(next_scalar(scalars)) < x.cast_unsigned())
    }

    #[inline(never)]
    fn global_func11(memory: &[u64; 24], scalars: &mut &[u64]) -> u64 {
        let answer =
            foo_checked(ptr::from_ref(memory).cast::<u8>().cast(), scalars);
        bounded(u64::from(answer.cast_unsigned()), 0, 1)
    }

    #[inline(never)]
    fn foo_unchecked(s: *const S, scalars: &mut &[u64]) -> i32 {
        global();
        // SAFETY: `s` names null or memory of 4 bytes, the argument the
        // kernel checks against the prototype.
        let x = unsafe { (*s).x };
        i32::from(low32(next_scalar(scalars)) < x.cast_unsigned())
    }

    #[inline(never)]
    fn global_func12(memory: &[u64; 24], scalars: &mut &[u64]) -> u64 {
        let s = S {
            x: memory_word(ptr::from_ref(memory), 0),
        };
        foo_unchecked(&s, scalars);
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn global_func13(scalars: &mut &[u64]) -> u64 {
        let s = ptr::with_exposed_provenance::<S>(0xbedabeda);
        let answer = foo_checked(s, scalars);
        bounded(u64::from(answer.cast_unsigned()), 0, 1)
    }

    #[inline(never)]
    fn global_func14() -> u64 {
        ended()
    }

    breaks!(
        global_func10,
        global_func11,
        global_func12,
        global_func13,
        global_func14     => [LinuxSafe, XDP]
    );
};

/// `progs/test_global_func15.c:17` and `:28`, `global_func15` and
/// `global_func15_tricky_pruning`: a `cgroup_skb/ingress` program returns
/// the local `v = 1` past the global `foo(unsigned int *v)`, which stores
/// `bpf_get_prandom_u32()` through `v` past its null check; and a program
/// takes `r0 = bpf_get_prandom_u32()`, sets `r0 = 1` where `r0 s> 1000`
/// fails, and exits past `goto +0`. `__failure __msg("At program exit the
/// register R0 has ")` and `__log_level(2) __flag(BPF_F_TEST_STATE_FREQ)
/// __failure __msg("mark_precise: frame0: regs=r0 stack= before 2: (b7) r0 =
/// 1") __msg("mark_precise: frame0: regs=r0 stack= before 0: (85) call
/// bpf_get_prandom_u32#7") __msg("At program exit the register R0 has ")`:
/// the kernel ends both loads, the program returning 0 or 1.
const _: () = {
    #[inline(never)]
    fn foo(v: *mut u32, scalars: &mut &[u64]) -> i32 {
        global();
        if !v.is_null() {
            // SAFETY: `v` names memory of 4 bytes, the argument the kernel
            // checks against the prototype.
            unsafe { v.write(low32(next_scalar(scalars))) };
        }
        0
    }

    #[inline(never)]
    fn global_func15(scalars: &mut &[u64]) -> u64 {
        let mut v: u32 = 1;
        foo(&mut v, scalars);
        bounded(u64::from(v), 0, 1)
    }

    #[inline(never)]
    fn global_func15_tricky_pruning(random: u64) -> u64 {
        let mut r0 = random;
        'l1: {
            if r0.cast_signed() > 1000 {
                break 'l1;
            }
            r0 = 1;
        }
        'goto0: {
            break 'goto0;
        }
        bounded(r0, 0, 1)
    }

    breaks!(global_func15, global_func15_tricky_pruning      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from progs/test_global_func16.c and
/// progs/test_global_func17.c. The array positive initializes all 40 bytes;
/// the uninitialized companion keeps the original storage and element-nine
/// read. The global callee retains its actual null branch in both cases.
const _: () = {
    #[inline(never)]
    fn foo_array(arr: *const [i32; 10]) -> i32 {
        global();
        if !arr.is_null() {
            // SAFETY: `arr` names memory of 40 bytes, the argument the
            // kernel checks against the prototype.
            return unsafe { arr.cast::<i32>().wrapping_add(9).read() };
        }
        0
    }

    #[inline(never)]
    fn global_func16() -> u64 {
        let mut array = [0_i32; 10];
        let rv = foo_array(ptr::from_mut(&mut array));
        bounded(if rv != 0 { 1 } else { 0 }, 0, 1)
    }

    #[inline(never)]
    fn global_func16_uninitialized() -> u64 {
        let array = MaybeUninit::<[i32; 10]>::uninit();
        let rv = foo_array(array.as_ptr());
        bounded(if rv != 0 { 1 } else { 0 }, 0, 1)
    }

    #[inline(never)]
    fn foo_store(p: *mut i32) -> i32 {
        global();
        if p.is_null() {
            return 0;
        }
        // SAFETY: `p` names memory of 4 bytes, the argument the kernel
        // checks against the prototype.
        unsafe { p.write(42) };
        42
    }

    #[inline(never)]
    fn global_func17(i: &i32) -> u64 {
        u64::from(foo_store(ptr::from_ref(i).cast_mut()).cast_unsigned())
    }

    holds!(global_func16      => [LinuxSafe, XDP]);
    breaks!(global_func16_uninitialized, global_func17 => [LinuxSafe, XDP]);
};

/// Global call frames from progs/test_global_func_deep_stack.c.
/// Every f0..f32 owns an eight-byte volatile slot. The rounded callee totals
/// are 32 * 16 = 512 bytes for f31 and 33 * 16 = 528 bytes for f32.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro chain($($name:ident => $prev:ident;)+) {
        $(
            #[inline(never)]
            fn $name(a: u64) -> i32 {
                global();
                let mut slot = MaybeUninit::<i64>::uninit();
                let b = slot.as_mut_ptr();
                unsafe {
                    b.write_volatile(i64::from($prev(a.wrapping_sub(1))));
                }
                if unsafe { b.read_volatile() } == 0 {
                    return 0;
                }
                low32(unsafe { b.read_volatile() }.wrapping_add(1).cast_unsigned()).cast_signed()
            }
        )+
    }

    #[inline(never)]
    fn f0(a: u64) -> i32 {
        global();
        let mut slot = MaybeUninit::<i64>::uninit();
        let b = slot.as_mut_ptr();
        unsafe { b.write_volatile(a.wrapping_add(16).cast_signed()) };
        if a == 0 {
            return 0;
        }
        low32(unsafe { b.read_volatile() }.cast_unsigned()).cast_signed()
    }

    chain! {
        f1 => f0;
        f2 => f1;
        f3 => f2;
        f4 => f3;
        f5 => f4;
        f6 => f5;
        f7 => f6;
        f8 => f7;
        f9 => f8;
        f10 => f9;
        f11 => f10;
        f12 => f11;
        f13 => f12;
        f14 => f13;
        f15 => f14;
        f16 => f15;
        f17 => f16;
        f18 => f17;
        f19 => f18;
        f20 => f19;
        f21 => f20;
        f22 => f21;
        f23 => f22;
        f24 => f23;
        f25 => f24;
        f26 => f25;
        f27 => f26;
        f28 => f27;
        f29 => f28;
        f30 => f29;
        f31 => f30;
        f32 => f31;
    }

    #[inline(never)]
    fn global_func_deep_stack_success() -> u64 {
        u64::from(f31(55).cast_unsigned())
    }

    #[inline(never)]
    fn global_func_deep_stack_fail() -> u64 {
        u64::from(f32(123).cast_unsigned())
    }

    holds!(global_func_deep_stack_success      => [LinuxSafe, XDP]);
    breaks!(global_func_deep_stack_fail      => [LinuxSafe, XDP]);
};
