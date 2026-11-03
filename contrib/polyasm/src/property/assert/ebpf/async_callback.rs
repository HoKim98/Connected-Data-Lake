//! Asynchronous callbacks: the functions a program arms through a timer
//! (`bpf_timer_set_callback`), a workqueue (`bpf_wq_set_callback`) or a task
//! work (`bpf_task_work_schedule_resume`), which the kernel checks as roots
//! of their own call chain: a timer callback as a non-sleepable function
//! returning 0, a workqueue or task work callback as a sleepable one, each
//! within the 512 bytes of one call chain, and each arming kfunc against
//! the map value and the map that hold its object.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_async_cb_context.c`: `timer_non_sleepable_prog`,
//!   `timer_sleepable_prog`, `timer_sys_bpf_prog`, `timer_sys_close_prog`,
//!   `timer_btf_find_prog`, `syscall_sys_bpf_prog`, `syscall_sys_close_prog`,
//!   `syscall_btf_find_prog`, `wq_non_sleepable_prog`, `wq_sleepable_prog`,
//!   `wq_global_rcu_prog`, `wq_global_rcu_lock_prog`, `wq_global_no_rcu_prog`,
//!   `task_work_non_sleepable_prog`, `task_work_sleepable_prog`.
//! - `progs/async_stack_depth.c`: `pseudo_call_check`, `async_call_root_check`.
//! - `progs/timer_failure.c`: `test_bad_ret`.
//! - `progs/wq_failures.c`: `test_wq_init_nomap`, `test_wq_init_wrong_map`,
//!   `test_wrong_wq_pointer`, `test_wrong_wq_pointer_offset`,
//!   `test_bad_wq_off`.
//! - `progs/task_work_fail.c`: `mismatch_map`, `no_map_task_work`,
//!   `task_work_null`, `map_null`.
//! - `progs/timer.c`, with the verdict `prog_tests/timer.c` states on
//!   `timer__open_and_load`: `test1`, `test_async_cancel_succeed`, `test2`,
//!   `test3`, `test4`, `test5`, `race`, `nmi_race`, `nmi_update`, `nmi_cancel`.
//! - `progs/timer_interrupt.c`, with the verdict `prog_tests/timer.c` states on
//!   `timer_interrupt__open_and_load`: `test_timer_interrupt`.
//! - `progs/timer_crash.c` (`prog_tests/timer_crash.c`): `sys_enter`.
//! - `progs/timer_lockup.c` (`prog_tests/timer_lockup.c`): `timer1_prog`,
//!   `timer2_prog`.
//! - `progs/timer_mim.c` (`prog_tests/timer_mim.c`): `test1`.
//! - `progs/timer_mim_reject.c`, each program loaded alone by
//!   `prog_tests/timer_mim.c`: `test1`, `callback_map_uid_mismatch`,
//!   `callback_map_uid_match`.
//! - `progs/timer_start_deadlock.c` (`prog_tests/timer_start_deadlock.c`):
//!   `tp_hrtimer_start`, `start_timer`.
//! - `progs/timer_start_delete_race.c`
//!   (`prog_tests/timer_start_delete_race.c`): `start_timer`, `delete_elem`.
//! - `progs/free_timer.c` (`prog_tests/free_timer.c`): `start_timer`,
//!   `overwrite_timer`.
//! - `progs/rhash_timer.c` (`prog_tests/rhash_timer.c`): `arm_deleted_timer`,
//!   `cancel_recycled_timer`.
//! - `progs/wq.c`, with the verdicts of `RUN_TESTS(wq)` and of
//!   `prog_tests/wq.c`: `test_call_array_sleepable`,
//!   `test_syscall_array_sleepable`, `test_call_hash_sleepable`,
//!   `test_call_hash_malloc_sleepable`, `test_call_lru_sleepable`,
//!   `test_map_no_btf`, and `wq_custom_test_failure_map_no_btf`, the
//!   instructions of `test_map_no_btf` loaded against an array map without BTF.
//! - `progs/task_work.c`, each program loaded alone by
//!   `prog_tests/test_task_work.c`: `oncpu_hash_map`, `oncpu_array_map`,
//!   `oncpu_lru_map`.
//! - `progs/task_work_stress.c` (`prog_tests/task_work_stress.c`):
//!   `schedule_task_work`, `delete_task_work`.
//! - `progs/ksock_wq.c` (`prog_tests/ksock_wq.c`): `ksock_wq_start`.
//!
//! A `.bss` global that a callback reaches reads as a `static mut` of the
//! block for the callback and for every program of the block that reaches
//! it too, the one global both read; a map a callback reaches with no
//! parameter reads as a `static` of the block, the programs of the block
//! handing the same `static` to the helpers. A `struct bpf_timer` field
//! reads as the 16 bytes at its offset in the value the doc names, and the
//! macros of the source (`CLOCK_MONOTONIC` 1, `CLOCK_BOOTTIME` 7,
//! `BPF_F_TIMER_ABS` 1, `BPF_F_TIMER_CPU_PIN` 2, `EINVAL` 22, `EDEADLK`
//! 35, `EBUSY` 16) stand at their values, named in the doc.
//!
//! A map value holding a timer, a workqueue or a task work reads as the raw
//! pointer [`bpf_map_lookup_elem`] answers, the map as a raw pointer
//! argument, and a callback as an `extern "C" fn` of the block. A sleepable
//! helper in a timer callback (`sleepable helper ... in non-sleepable
//! prog`) and an arming call whose object or map the kernel ends from its
//! type (`pointer in R2 isn't map pointer`, `doesn't match map pointer`,
//! `doesn't point to a map value`, `doesn't point to 'struct bpf_wq'`, `has
//! to be at the constant offset`) read as [`ended`]. The exit of a timer
//! callback reads as [`bounded`] on `r0` with `[0, 0]`. A global function a
//! sleepable callback reaches is checked in that context, so its block
//! spells it as the kernel checks it there.

use core::{mem::MaybeUninit, ptr};

use super::*;

/// `progs/verifier_async_cb_context.c:21` to `:138`, timers of the 16-byte
/// value of `timer_map` armed with callbacks that call sleepable helpers:
/// `bpf_copy_from_user(&data, sizeof(data), NULL)` from an
/// `fentry/bpf_fentry_test1` and from an `lsm.s/file_open` program, and
/// `bpf_sys_bpf(BPF_MAP_FREEZE, &attr, 8)`, `bpf_sys_close(0)` and
/// `bpf_btf_find_by_name_kind("task_struct", 12, BTF_KIND_STRUCT, 0)` from
/// `syscall` programs. `__failure __msg("sleepable helper
/// bpf_copy_from_user#{{[0-9]+}} in non-sleepable prog")` twice and the
/// matching messages of `bpf_sys_bpf`, `bpf_sys_close` and
/// `bpf_btf_find_by_name_kind`: the kernel ends the five callbacks.
const _: () = {
    /// `struct timer_elem` (`progs/verifier_async_cb_context.c`, 16 bytes): `t`
    /// 0.
    #[repr(C)]
    struct TimerElem {
        t: BpfTimer,
    }

    static TIMER_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<TimerElem>();

    #[inline(never)]
    extern "C" fn timer_cb(
        _map: *const BpfMap,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        let _data = MaybeUninit::<u32>::uninit();
        ended();
        0
    }

    #[inline(never)]
    extern "C" fn timer_sys_bpf_cb(
        _map: *const BpfMap,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        let _attr: u64 = 0;
        ended();
        0
    }

    #[inline(never)]
    extern "C" fn timer_sys_close_cb(
        _map: *const BpfMap,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        ended();
        0
    }

    #[inline(never)]
    extern "C" fn timer_btf_find_cb(
        _map: *const BpfMap,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        let _name = *b"task_struct\0";
        ended();
        0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro arm($(
        $name:ident: $context:ty $([$loader:ident])? => $cb:ident;
    )+) {
        $(
            #[inline(never)]
            fn $name(_context: &$context) -> u64 {
                $($loader();)?
                let timer_map = &raw const TIMER_MAP;
                let key: i32 = 0;
                let val = bpf_map_lookup_elem(timer_map, (&raw const key).cast());
                if val.is_null() {
                    return 0;
                }
                bpf_timer_init(val, timer_map, 0);
                bpf_timer_set_callback(val, $cb);
                0
            }
        )+

        breaks!($($name,)+ => [LinuxSafe, XDP]);
    }

    arm!(
        timer_non_sleepable_prog: BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY> => timer_cb;
        timer_sleepable_prog: BpfRawTracepointArgs<2, BPF_PROG_TYPE_LSM, BPF_LSM_MAC, lsm::FileOpen> [sleepable] => timer_cb;
        timer_sys_bpf_prog: Syscall<BPF_PROG_TYPE_SYSCALL> [sleepable] => timer_sys_bpf_cb;
        timer_sys_close_prog: Syscall<BPF_PROG_TYPE_SYSCALL> [sleepable] => timer_sys_close_cb;
        timer_btf_find_prog: Syscall<BPF_PROG_TYPE_SYSCALL> [sleepable] => timer_btf_find_cb;
    );
};

/// `progs/verifier_async_cb_context.c:140` to `:166`: the sleepable helpers
/// `bpf_sys_bpf`, `bpf_sys_close` and `bpf_btf_find_by_name_kind` called
/// from `syscall` programs themselves. `__success`: the kernel loads the
/// three programs.
const _: () = {
    #[inline(never)]
    fn syscall_sys_bpf_prog(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let mut attr: u64 = 0;
        bpf_sys_bpf(22, (&raw mut attr).cast(), 8);
        0
    }

    #[inline(never)]
    fn syscall_sys_close_prog(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        bpf_sys_close(0);
        0
    }

    #[inline(never)]
    fn syscall_btf_find_prog(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let name = *b"task_struct\0";
        bpf_btf_find_by_name_kind(name.as_ptr(), 12, 4, 0);
        0
    }

    holds!(syscall_sys_bpf_prog, syscall_sys_close_prog => [LinuxSafe, XDP]);
    holds!(syscall_btf_find_prog => [LinuxSafe, XDP]);
};

/// `wq_cb` of `progs/verifier_async_cb_context.c`: a sleepable workqueue
/// callback copying 4 bytes from the user address `NULL`.
#[inline(never)]
extern "C" fn wq_cb(
    _map: *const BpfMap,
    _key: *mut i32,
    _value: *mut u8,
) -> i32 {
    let mut data = MaybeUninit::<u32>::uninit();
    bpf_copy_from_user(data.as_mut_ptr().cast(), 4, ptr::null());
    0
}

/// `progs/verifier_async_cb_context.c:170` to `:222`: the workqueue of the
/// value of `wq_map` (`struct bpf_wq` 0 and the task kptr 16, 24 bytes)
/// initialized and armed with `wq_cb`, which calls `bpf_copy_from_user`,
/// from an `fentry/bpf_fentry_test1` and from an `lsm.s/file_open`
/// program. `__success`: the kernel loads both programs, a workqueue
/// callback being sleepable.
const _: () = {
    /// `struct wq_elem` (`progs/verifier_async_cb_context.c`, 24 bytes): `w` 0,
    /// `task` 16.
    #[repr(C)]
    struct WqElem {
        w: BpfWq,
        task: Kptr<kernel::TaskStruct>,
    }

    static WQ_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 24, 1, 0).value::<WqElem>();

    #[rustc_macro_transparency = "semiopaque"]
    macro arm($($name:ident: $context:ty $([$loader:ident])?),+) {
        $(
            #[inline(never)]
            fn $name(_context: &$context) -> u64 {
                $($loader();)?
                let wq_map = &raw const WQ_MAP;
                let key: i32 = 0;
                let val = bpf_map_lookup_elem(wq_map, (&raw const key).cast());
                if val.is_null() {
                    return 0;
                }
                if low32(bpf_wq_init(val, wq_map, 0)).cast_signed() != 0 {
                    return 0;
                }
                if low32(bpf_wq_set_callback(val, wq_cb, 0)).cast_signed() != 0 {
                    return 0;
                }
                0
            }
        )+

        pending!($($name,)+ => [LinuxSafe, XDP]);
    }

    arm!(
        wq_non_sleepable_prog: BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        wq_sleepable_prog: BpfRawTracepointArgs<2, BPF_PROG_TYPE_LSM, BPF_LSM_MAC, lsm::FileOpen> [sleepable]
    );
};

/// `progs/verifier_async_cb_context.c:224` to `:264`: the global function
/// `wq_global_acquire`, which loads the task kptr of the value of `wq_map`
/// and acquires it past its null check, called from a workqueue callback
/// outside any RCU region. `SEC("fentry/bpf_fentry_test1") __failure
/// __msg("R1 must be a rcu pointer")`: the kernel ends the acquire in the
/// sleepable context of the callback.
const _: () = {
    /// `struct wq_elem` (`progs/verifier_async_cb_context.c`, 24 bytes): `w` 0,
    /// `task` 16.
    #[repr(C)]
    struct WqElem {
        w: BpfWq,
        task: Kptr<kernel::TaskStruct>,
    }

    static WQ_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 24, 1, 0).value::<WqElem>();

    #[inline(never)]
    fn wq_global_acquire() -> i32 {
        global();
        let key: i32 = 0;
        let val =
            bpf_map_lookup_elem(&raw const WQ_MAP, (&raw const key).cast());
        if val.is_null() {
            return 0;
        }
        let task = load_kptr(val, 16);
        if task.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    extern "C" fn wq_global_rcu_cb(
        _map: *const BpfMap,
        _key: *mut i32,
        _value: *mut u8,
    ) -> i32 {
        wq_global_acquire();
        0
    }

    #[inline(never)]
    fn wq_global_rcu_prog(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let wq_map = &raw const WQ_MAP;
        let key: i32 = 0;
        let val = bpf_map_lookup_elem(wq_map, (&raw const key).cast());
        if val.is_null() {
            return 0;
        }
        bpf_wq_init(val, wq_map, 0);
        bpf_wq_set_callback(val, wq_global_rcu_cb, 0);
        0
    }

    breaks!(wq_global_rcu_prog => [LinuxSafe, XDP]);
};

/// `progs/verifier_async_cb_context.c:266` to `:320`: `wq_global_acquire`
/// called from the program and from a workqueue callback inside
/// `bpf_rcu_read_lock`; and the global `wq_global_no_rcu`, which returns 0,
/// called from the program and from a workqueue callback.
/// `SEC("fentry/bpf_fentry_test1")` with `__success` and `__success
/// __log_level(4) __msg("subprog {{[0-9]+}} (wq_global_no_rcu) global
/// insns_self 4 insns_total 4 stack 0")`: the kernel loads both programs.
const _: () = {
    /// `struct wq_elem` (`progs/verifier_async_cb_context.c`, 24 bytes): `w` 0,
    /// `task` 16.
    #[repr(C)]
    struct WqElem {
        w: BpfWq,
        task: Kptr<kernel::TaskStruct>,
    }

    static WQ_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 24, 1, 0).value::<WqElem>();

    #[inline(never)]
    fn wq_global_acquire() -> i32 {
        global();
        let key: i32 = 0;
        let val =
            bpf_map_lookup_elem(&raw const WQ_MAP, (&raw const key).cast());
        if val.is_null() {
            return 0;
        }
        let task = load_kptr(val, 16);
        if task.is_null() {
            return 0;
        }
        // SAFETY: `task` names the task kptr of the value, past its null
        // check, an RCU task in the regions this function runs in.
        let acquired =
            bpf_task_acquire(unsafe { &*task.cast::<kernel::TaskStruct>() });
        if let Some(acquired) = acquired {
            bpf_task_release(acquired);
        }
        0
    }

    #[inline(never)]
    extern "C" fn wq_global_rcu_lock_cb(
        _map: *const BpfMap,
        _key: *mut i32,
        _value: *mut u8,
    ) -> i32 {
        bpf_rcu_read_lock();
        wq_global_acquire();
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn wq_global_rcu_lock_prog(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let wq_map = &raw const WQ_MAP;
        let key: i32 = 0;
        wq_global_acquire();
        let val = bpf_map_lookup_elem(wq_map, (&raw const key).cast());
        if val.is_null() {
            return 0;
        }
        bpf_wq_init(val, wq_map, 0);
        bpf_wq_set_callback(val, wq_global_rcu_lock_cb, 0);
        0
    }

    #[inline(never)]
    fn wq_global_no_rcu() -> i32 {
        global();
        0
    }

    #[inline(never)]
    extern "C" fn wq_global_no_rcu_cb(
        _map: *const BpfMap,
        _key: *mut i32,
        _value: *mut u8,
    ) -> i32 {
        wq_global_no_rcu();
        0
    }

    #[inline(never)]
    fn wq_global_no_rcu_prog(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let wq_map = &raw const WQ_MAP;
        let key: i32 = 0;
        wq_global_no_rcu();
        let val = bpf_map_lookup_elem(wq_map, (&raw const key).cast());
        if val.is_null() {
            return 0;
        }
        bpf_wq_init(val, wq_map, 0);
        bpf_wq_set_callback(val, wq_global_no_rcu_cb, 0);
        0
    }

    pending!(
        wq_global_rcu_lock_prog,
        wq_global_no_rcu_prog,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_async_cb_context.c:322` to `:385`: the task work of the
/// value of `task_work_map` scheduled on the current task with
/// `task_work_cb`, which calls `bpf_copy_from_user`, from an
/// `fentry/bpf_fentry_test1` and from an `lsm.s/file_open` program.
/// `__success`: the kernel loads both programs, a task work callback being
/// sleepable.
const _: () = {
    /// `struct task_work_elem` (`progs/verifier_async_cb_context.c`, 8 bytes):
    /// `tw` 0.
    #[repr(C)]
    struct TaskWorkElem {
        tw: BpfTaskWork,
    }

    static TASK_WORK_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0).value::<TaskWorkElem>();

    #[inline(never)]
    extern "C" fn task_work_cb(
        _map: *const BpfMap,
        _key: *mut u8,
        _value: *mut u8,
    ) -> i32 {
        let mut data = MaybeUninit::<u32>::uninit();
        bpf_copy_from_user(data.as_mut_ptr().cast(), 4, ptr::null());
        0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro schedule($($name:ident: $context:ty $([$loader:ident])?),+) {
        $(
            #[inline(never)]
            fn $name(_context: &$context) -> u64 {
                $($loader();)?
                let task_work_map = &raw const TASK_WORK_MAP;
                let key: i32 = 0;
                let val = bpf_map_lookup_elem(task_work_map, (&raw const key).cast());
                if val.is_null() {
                    return 0;
                }
                let task = bpf_get_current_task_btf();
                bpf_task_work_schedule_resume(task, val, task_work_map, task_work_cb);
                0
            }
        )+

        pending!($($name,)+ => [LinuxSafe, XDP]);
    }

    schedule!(
        task_work_non_sleepable_prog: BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        task_work_sleepable_prog: BpfRawTracepointArgs<2, BPF_PROG_TYPE_LSM, BPF_LSM_MAC, lsm::FileOpen> [sleepable]
    );
};

/// `progs/async_stack_depth.c:9` to `:59`: the 256-byte frame of
/// `pseudo_call_check` calling `timer_cb`, whose frame holds 256 more
/// bytes, before arming it on the timer of the value of `hmap`; and
/// `bad_timer_cb`, 300 bytes calling `timer_cb`, armed as an asynchronous
/// root. `SEC("tc") __failure __msg("combined stack size of 2 calls is")`
/// twice: the kernel ends both loads, each call chain holding more than 512
/// bytes.
const _: () = {
    /// `struct hmap_elem` (`progs/async_stack_depth.c`, 16 bytes): `timer` 0.
    #[repr(C)]
    struct HmapElem {
        timer: BpfTimer,
    }

    static HMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 16, 64, 0).value::<HmapElem>();

    #[inline(never)]
    extern "C" fn timer_cb(
        _map: *const BpfMap,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        let buf = [0_u8; 256];
        i32::from(buf[69].cast_signed())
    }

    #[inline(never)]
    extern "C" fn bad_timer_cb(
        _map: *const BpfMap,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        let buf = [0_u8; 300];
        i32::from(buf[255].cast_signed()).wrapping_add(timer_cb(
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
        ))
    }

    #[inline(never)]
    fn pseudo_call_check(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let hmap = &raw const HMAP;
        let buf = [0_u8; 256];
        let key: i32 = 0;
        let elem = bpf_map_lookup_elem(hmap, (&raw const key).cast());
        if elem.is_null() {
            return 0;
        }
        timer_cb(ptr::null(), ptr::null_mut(), ptr::null_mut());
        bpf_timer_set_callback(elem, timer_cb)
            .cast_signed()
            .wrapping_add(i64::from(buf[0].cast_signed()))
            .cast_unsigned()
    }

    #[inline(never)]
    fn async_call_root_check(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let hmap = &raw const HMAP;
        let buf = [0_u8; 256];
        let key: i32 = 0;
        let elem = bpf_map_lookup_elem(hmap, (&raw const key).cast());
        if elem.is_null() {
            return 0;
        }
        bpf_timer_set_callback(elem, bad_timer_cb)
            .cast_signed()
            .wrapping_add(i64::from(buf[0].cast_signed()))
            .cast_unsigned()
    }

    breaks!(pseudo_call_check, async_call_root_check, => [LinuxSafe, XDP]);
};

/// `progs/timer_failure.c:15` to `:68`: the callback `timer_cb_ret_bad`
/// keeps the number `bpf_get_prandom_u32()` answers where it reads above
/// 1000 as a signed number and returns 0 otherwise, armed on the timer of
/// the value of `timer_map` with `CLOCK_BOOTTIME` (7) and started at 1000.
/// `SEC("fentry/bpf_fentry_test1") __log_level(2)
/// __flag(BPF_F_TEST_STATE_FREQ) __failure` with the `mark_precise` lines
/// and `__msg("should have been in [0, 0]")`: the kernel ends the exit of
/// the callback on the path that keeps the number.
const _: () = {
    /// `struct elem` (`progs/timer_failure.c`, 16 bytes): `t` 0.
    #[repr(C)]
    struct Elem {
        t: BpfTimer,
    }

    static TIMER_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<Elem>();

    #[inline(never)]
    extern "C" fn timer_cb_ret_bad(
        _map: *const BpfMap,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        let mut r0 = bpf_get_prandom_u32();
        if r0.cast_signed() <= 1000 {
            r0 = 0;
        }
        low32(bounded(r0, 0, 0)).cast_signed()
    }

    #[inline(never)]
    fn test_bad_ret(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let timer_map = &raw const TIMER_MAP;
        let key: i32 = 0;
        let timer = bpf_map_lookup_elem(timer_map, (&raw const key).cast());
        if !timer.is_null() {
            bpf_timer_init(timer, timer_map, 7);
            bpf_timer_set_callback(timer, timer_cb_ret_bad);
            bpf_timer_start(timer, 1000, 0);
        }
        0
    }

    breaks!(test_bad_ret => [LinuxSafe, XDP]);
};

/// `progs/wq_failures.c:14` to `:167`, workqueues of the value of `array`
/// (16 bytes, the `struct bpf_wq` at 0): `bpf_wq_init` with the frame
/// address `&key` as its map; with the LRU map `lru`, which holds another
/// value; `bpf_wq_set_callback` on the frame address of the local `wq`; on
/// `wq + 1`; and `bpf_wq_init` on `&val->w + unknown` for `unknown` the
/// number `bpf_get_prandom_u32()` answers. `SEC("tc")` and `SEC("?tc")`
/// with `__failure` and `__msg("pointer in R2 isn't map pointer")`,
/// `__msg("workqueue pointer in R1 map_uid=0 doesn't match map pointer in
/// R2 map_uid=0")`, `__msg("R1 doesn't point to a map value")`,
/// `__msg("off 1 doesn't point to 'struct bpf_wq' that is at 0")` and
/// `__msg("R1 doesn't have constant offset. bpf_wq has to be at the
/// constant offset")`: the kernel ends the five calls.
const _: () = {
    /// `struct elem` (`progs/wq_failures.c`, 16 bytes): `w` 0.
    #[repr(C)]
    struct Elem {
        w: BpfWq,
    }

    static LRU: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_LRU_HASH, 4, 16, 4, 0).value::<Elem>();

    static ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 2, 0).value::<Elem>();

    #[inline(never)]
    extern "C" fn wq_callback(
        _map: *const BpfMap,
        _key: *mut i32,
        _value: *mut u8,
    ) -> i32 {
        bpf_kfunc_common_test();
        0
    }

    #[inline(never)]
    extern "C" fn wq_cb_sleepable(
        _map: *const BpfMap,
        _key: *mut i32,
        _value: *mut u8,
    ) -> i32 {
        bpf_kfunc_call_test_sleepable();
        0
    }

    #[inline(never)]
    fn test_wq_init_nomap(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let array = &raw const ARRAY;
        let key: i32 = 0;
        let val = bpf_map_lookup_elem(array, (&raw const key).cast());
        if val.is_null() {
            return (-1_i64).cast_unsigned();
        }
        let _wq = val;
        ended();
        0
    }

    #[inline(never)]
    fn test_wq_init_wrong_map(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let _lru = &raw const LRU;
        let array = &raw const ARRAY;
        let key: i32 = 0;
        let val = bpf_map_lookup_elem(array, (&raw const key).cast());
        if val.is_null() {
            return (-1_i64).cast_unsigned();
        }
        let _wq = val;
        ended();
        0
    }

    #[inline(never)]
    fn test_wrong_wq_pointer(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let array = &raw const ARRAY;
        let key: i32 = 0;
        let wq = bpf_map_lookup_elem(array, (&raw const key).cast());
        if wq.is_null() {
            return 1;
        }
        if low32(bpf_wq_init(wq, array, 0)).cast_signed() != 0 {
            return 2;
        }
        let _wq_callback: extern "C" fn(
            *const BpfMap,
            *mut i32,
            *mut u8,
        ) -> i32 = wq_callback;
        ended();
        0
    }

    #[inline(never)]
    fn test_wrong_wq_pointer_offset(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let array = &raw const ARRAY;
        let key: i32 = 0;
        let wq = bpf_map_lookup_elem(array, (&raw const key).cast());
        if wq.is_null() {
            return 1;
        }
        if low32(bpf_wq_init(wq, array, 0)).cast_signed() != 0 {
            return 2;
        }
        let _wq_cb_sleepable: extern "C" fn(
            *const BpfMap,
            *mut i32,
            *mut u8,
        ) -> i32 = wq_cb_sleepable;
        ended();
        0
    }

    #[inline(never)]
    fn test_bad_wq_off(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        unknown: u32,
    ) -> u64 {
        let array = &raw const ARRAY;
        let key: i32 = 42;
        let val = bpf_map_lookup_elem(array, (&raw const key).cast());
        if val.is_null() {
            return (-2_i64).cast_unsigned();
        }
        let _wq = val.wrapping_add(offset(u64::from(unknown)).wrapping_mul(16));
        ended();
        0
    }

    breaks!(
        test_wq_init_nomap,
        test_wq_init_wrong_map,
        test_wrong_wq_pointer,
        test_wrong_wq_pointer_offset,
        test_bad_wq_off,
        => [LinuxSafe, XDP]
    );
};

/// `progs/task_work_fail.c:18` to `:96`, task works of `perf_event`
/// programs with `process_work`, which copies the string at the global
/// `user_ptr` into `data` (128 bytes) of its value: the task work of the
/// value of `arrmap` scheduled with the map `hmap`; a task work of the
/// frame; `NULL` for the task work; and `NULL` for the map. `__failure`
/// with `__msg("doesn't match map pointer in R3")`, `__msg("R2 doesn't
/// point to a map value")`, `__msg("Possibly NULL pointer passed to trusted
/// R2")` and `__msg("Possibly NULL pointer passed to trusted R3")`: the
/// kernel ends the four calls.
const _: () = {
    /// `struct elem` (`progs/task_work_fail.c`, 136 bytes): `data` 0, `tw` 128.
    #[repr(C)]
    struct Elem {
        data: [u8; 128],
        tw: BpfTaskWork,
    }

    static ARRMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 136, 1, 0).value::<Elem>();
    static HMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 136, 1, BPF_F_NO_PREALLOC)
            .value::<Elem>();

    static mut USER_PTR: *const u8 = ptr::null();

    #[inline(never)]
    extern "C" fn process_work(
        _map: *const BpfMap,
        _key: *mut u8,
        value: *mut u8,
    ) -> i32 {
        // SAFETY: `USER_PTR` names the global `user_ptr` of the program,
        // which the callback reads alone.
        let user_ptr = unsafe { *(&raw const USER_PTR) };
        bpf_copy_from_user_str(value, 128, user_ptr, 0);
        0
    }

    #[inline(never)]
    fn mismatch_map(
        _context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
        key: &i32,
    ) -> u64 {
        let _hmap = &raw const HMAP;
        let arrmap = &raw const ARRMAP;
        let _task = bpf_get_current_task_btf();
        let work = bpf_map_lookup_elem(arrmap, ptr::from_ref(key).cast());
        if work.is_null() {
            return 0;
        }
        let _process_work: extern "C" fn(
            *const BpfMap,
            *mut u8,
            *mut u8,
        ) -> i32 = process_work;
        ended();
        0
    }

    #[inline(never)]
    fn no_map_task_work(
        _context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
    ) -> u64 {
        let _hmap = &raw const HMAP;
        let _task = bpf_get_current_task_btf();
        let _tw = MaybeUninit::<[u8; 8]>::uninit();
        ended();
        0
    }

    #[inline(never)]
    fn task_work_null(
        _context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
    ) -> u64 {
        let hmap = &raw const HMAP;
        let task = bpf_get_current_task_btf();
        bpf_task_work_schedule_resume(
            task,
            ptr::null_mut(),
            hmap,
            process_work,
        );
        0
    }

    #[inline(never)]
    fn map_null(
        _context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
        key: &i32,
    ) -> u64 {
        let arrmap = &raw const ARRMAP;
        let task = bpf_get_current_task_btf();
        let work = bpf_map_lookup_elem(arrmap, ptr::from_ref(key).cast());
        if work.is_null() {
            return 0;
        }
        bpf_task_work_schedule_resume(
            task,
            work.wrapping_add(128),
            ptr::null(),
            process_work,
        );
        0
    }

    breaks!(mismatch_map, no_map_task_work, task_work_null, map_null, => [LinuxSafe, XDP]);
};

/// `progs/timer.c:15` to `:517`, the timers of `hmap` and `hmap_malloc`
/// (`struct hmap_elem`, 32 bytes: `counter` at 0, the timer at 8, an unused
/// lock at 24), of `array` (2 entries), `lru` (4 entries), `abs_timer`,
/// `soft_timer_pinned`, `abs_timer_pinned` and `race_array` (`struct elem`,
/// the 16-byte timer alone). `timer_cb1` adds 5 to `bss_data`; for the key
/// `ARRAY` (1) it rearms its timer at `1ull << 35` and arms the `lru` timer
/// of the key `LRU` (4) with itself, and for the key `LRU` it adds the keys
/// 5 to 100 into its map until its own key changes and checks that
/// `bpf_timer_cancel` answers `-EINVAL`. `test1` (`fentry/bpf_fentry_test1`)
/// initializes the `array` timers 1 and 0 and the `lru` timer 4 with
/// `CLOCK_MONOTONIC` and starts the first with `timer_cb1`.
/// `test_async_cancel_succeed` (`syscall`) arms the `array` timer 1 with
/// `timer_error` at 100000 and cancels it with `bpf_timer_cancel_async`.
/// `timer_cb2` counts `callback_check` or `callback2_check` down, rearms
/// itself while `--val->counter` stays above 0, and otherwise cancels the
/// `array` timer 1 and itself (`-EDEADLK`) and deletes its key. `test2`
/// (`fentry/bpf_fentry_test2`) writes, initializes and rewrites the `HTAB`
/// (2), `HTAB_MALLOC` (3) and 0 keys of both hash maps with `counter` 10 and
/// returns the global function `bpf_timer_test`, which arms both with
/// `timer_cb2` on `CLOCK_BOOTTIME`. `test3` arms `abs_timer` with
/// `timer_cb3`, which rearms it at `bpf_ktime_get_boot_ns() + 1000` or `+
/// (1ull << 35)` with `BPF_F_TIMER_ABS`; `test4` and `test5` arm
/// `soft_timer_pinned` and `abs_timer_pinned` through `test_pinned_timer`
/// with `BPF_F_TIMER_CPU_PIN`. `race` (`syscall`) and `nmi_race`,
/// `nmi_update`, `nmi_cancel` (`perf_event`, each adding 1 to `test_hits`)
/// run `test_common`, which arms the `race_array` timer with
/// `race_timer_callback`, `update_self_callback` or `cancel_self_callback`
/// and cancels it. `prog_tests/timer.c` states `ASSERT_OK_PTR(timer_skel,
/// "timer_skel_load")` on `timer__open_and_load`: the kernel loads the ten
/// programs.
const _: () = {
    /// `struct hmap_elem` (`progs/timer.c:15`): `counter` 0, the timer 8 and
    /// the lock 24.
    #[repr(C)]
    struct HmapElem {
        counter: i32,
        timer: BpfTimer,
        lock: BpfSpinLock,
    }

    /// `struct elem` (`progs/timer.c:36`): the timer `t` 0.
    #[repr(C)]
    struct Elem {
        t: BpfTimer,
    }

    static HMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 32, 1000, 0).value::<HmapElem>();
    static HMAP_MALLOC: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 32, 1000, BPF_F_NO_PREALLOC)
            .value::<HmapElem>();

    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

    static ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 2, 0).value::<Elem>();
    static LRU: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_LRU_HASH, 4, 16, 4, 0).value::<Elem>();
    static ABS_TIMER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<Elem>();
    static SOFT_TIMER_PINNED: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<Elem>();
    static ABS_TIMER_PINNED: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<Elem>();
    static RACE_ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<Elem>();
    static mut BSS_DATA: u64 = 0;
    static mut ABS_DATA: u64 = 0;
    static mut ERR: u64 = 0;
    static mut OK: u64 = 0;
    static mut UPDATE_HITS: u64 = 0;
    static mut CANCEL_HITS: u64 = 0;
    static mut CALLBACK_CHECK: u64 = 52;
    static mut CALLBACK2_CHECK: u64 = 52;
    static mut PINNED_CALLBACK_CHECK: u64 = 0;
    static mut PINNED_CPU: i32 = 0;

    #[inline(never)]
    extern "C" fn timer_cb1(
        map: *const BpfMap,
        key: *mut i32,
        timer: *mut u8,
    ) -> i32 {
        // SAFETY: the callbacks and the programs of the block alone write the
        // globals, and `key` names the key of the element the timer fires
        // for.
        unsafe {
            *(&raw mut BSS_DATA) = (*(&raw const BSS_DATA)).wrapping_add(5);
            if *key == 1 {
                let lru_key: i32 = 4;
                if bpf_timer_start(timer, 1 << 35, 0).cast_signed() != 0 {
                    *(&raw mut ERR) |= 1;
                }
                let lru_timer = bpf_map_lookup_elem(
                    &raw const LRU,
                    (&raw const lru_key).cast(),
                );
                if lru_timer.is_null() {
                    return 0;
                }
                bpf_timer_set_callback(lru_timer, timer_cb1);
                if bpf_timer_start(lru_timer, 0, 0).cast_signed() != 0 {
                    *(&raw mut ERR) |= 2;
                }
            } else if *key == 4 {
                let mut i: i32 = 4 + 1;
                while i <= 100 {
                    let init = [0_u8; 16];
                    let lru_key = i;
                    bpf_map_update_elem(
                        map,
                        (&raw const lru_key).cast(),
                        init.as_ptr(),
                        0,
                    );
                    bpf_map_lookup_elem(map, (&raw const lru_key).cast());
                    if *key != 4 {
                        break;
                    }
                    i += 1;
                }
                if bpf_timer_cancel(timer).cast_signed() != -22 {
                    *(&raw mut ERR) |= 4;
                }
                *(&raw mut OK) |= 1;
            }
        }
        0
    }

    #[inline(never)]
    fn test1(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let init = [0_u8; 16];
        let lru_key: i32 = 4;
        let mut array_key: i32 = 1;
        let arr_timer = bpf_map_lookup_elem(
            &raw const ARRAY,
            (&raw const array_key).cast(),
        );
        if arr_timer.is_null() {
            return 0;
        }
        bpf_timer_init(arr_timer, &raw const ARRAY, 1);
        bpf_map_update_elem(
            &raw const LRU,
            (&raw const lru_key).cast(),
            init.as_ptr(),
            0,
        );
        let lru_timer =
            bpf_map_lookup_elem(&raw const LRU, (&raw const lru_key).cast());
        if lru_timer.is_null() {
            return 0;
        }
        bpf_timer_init(lru_timer, &raw const LRU, 1);
        bpf_timer_set_callback(arr_timer, timer_cb1);
        bpf_timer_start(arr_timer, 0, 0);
        array_key = 0;
        let arr_timer = bpf_map_lookup_elem(
            &raw const ARRAY,
            (&raw const array_key).cast(),
        );
        if arr_timer.is_null() {
            return 0;
        }
        bpf_timer_init(arr_timer, &raw const ARRAY, 1);
        0
    }

    #[inline(never)]
    extern "C" fn timer_error(
        _map: *const BpfMap,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        // SAFETY: the callbacks and the programs of the block alone write the
        // globals.
        unsafe { *(&raw mut ERR) = 42 };
        0
    }

    #[inline(never)]
    fn test_async_cancel_succeed(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let array_key: i32 = 1;
        let arr_timer = bpf_map_lookup_elem(
            &raw const ARRAY,
            (&raw const array_key).cast(),
        );
        if arr_timer.is_null() {
            return 0;
        }
        bpf_timer_init(arr_timer, &raw const ARRAY, 1);
        bpf_timer_set_callback(arr_timer, timer_error);
        bpf_timer_start(arr_timer, 100000, 0);
        bpf_timer_cancel_async(arr_timer);
        // SAFETY: the callbacks and the programs of the block alone write the
        // globals.
        unsafe { *(&raw mut OK) = 7 };
        0
    }

    #[inline(never)]
    extern "C" fn timer_cb2(
        map: *const BpfMap,
        key: *mut i32,
        val: *mut u8,
    ) -> i32 {
        // SAFETY: the callbacks and the programs of the block alone write the
        // globals, and `key` names the key of the element the timer fires
        // for.
        unsafe {
            if *key == 2 {
                *(&raw mut CALLBACK_CHECK) =
                    (*(&raw const CALLBACK_CHECK)).wrapping_sub(1);
            } else {
                *(&raw mut CALLBACK2_CHECK) =
                    (*(&raw const CALLBACK2_CHECK)).wrapping_sub(1);
            }
            let counter = low32(load32(val, 0)).cast_signed();
            let rearm = counter > 0 && {
                let counter = counter.wrapping_sub(1);
                store32(val, 0, u64::from(counter.cast_unsigned()));
                counter != 0
            };
            if rearm {
                bpf_timer_start(val.wrapping_add(8), 1000, 0);
            } else if *key == 2 {
                let array_key: i32 = 1;
                let arr_timer = bpf_map_lookup_elem(
                    &raw const ARRAY,
                    (&raw const array_key).cast(),
                );
                if arr_timer.is_null() {
                    return 0;
                }
                if bpf_timer_cancel(arr_timer).cast_signed() != 1 {
                    *(&raw mut ERR) |= 8;
                }
                if bpf_timer_cancel(val.wrapping_add(8)).cast_signed() != -35 {
                    *(&raw mut ERR) |= 16;
                }
                bpf_map_delete_elem(map, key.cast_const().cast());
                if bpf_timer_start(val.wrapping_add(8), 1000, 0).cast_signed()
                    != -22
                {
                    *(&raw mut ERR) |= 32;
                }
                *(&raw mut OK) |= 2;
            } else {
                if *key != 3 {
                    *(&raw mut ERR) |= 64;
                }
                if bpf_timer_cancel(val.wrapping_add(8)).cast_signed() != -35 {
                    *(&raw mut ERR) |= 128;
                }
                bpf_map_delete_elem(map, key.cast_const().cast());
                *(&raw mut OK) |= 4;
            }
        }
        0
    }

    #[inline(never)]
    fn bpf_timer_test() -> i32 {
        global();
        let hmap = &raw const HMAP;
        let hmap_malloc = &raw const HMAP_MALLOC;
        let key: i32 = 2;
        let key_malloc: i32 = 3;
        let val = bpf_map_lookup_elem(hmap, (&raw const key).cast());
        if !val.is_null() {
            if bpf_timer_init(val.wrapping_add(8), hmap, 7).cast_signed() != 0 {
                // SAFETY: the callbacks and the programs of the block alone
                // write the globals.
                unsafe { *(&raw mut ERR) |= 512 };
            }
            bpf_timer_set_callback(val.wrapping_add(8), timer_cb2);
            bpf_timer_start(val.wrapping_add(8), 1000, 0);
        }
        let val =
            bpf_map_lookup_elem(hmap_malloc, (&raw const key_malloc).cast());
        if !val.is_null() {
            if bpf_timer_init(val.wrapping_add(8), hmap_malloc, 7).cast_signed()
                != 0
            {
                // SAFETY: the callbacks and the programs of the block alone
                // write the globals.
                unsafe { *(&raw mut ERR) |= 1024 };
            }
            bpf_timer_set_callback(val.wrapping_add(8), timer_cb2);
            bpf_timer_start(val.wrapping_add(8), 1000, 0);
        }
        0
    }

    #[inline(never)]
    fn test2(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let hmap = &raw const HMAP;
        let hmap_malloc = &raw const HMAP_MALLOC;
        let mut init = [0_u32; 8];
        let mut key: i32 = 2;
        let mut key_malloc: i32 = 3;
        init[0] = 10;
        let init = init.as_ptr().cast::<u8>();
        bpf_map_update_elem(hmap, (&raw const key).cast(), init, 0);
        let val = bpf_map_lookup_elem(hmap, (&raw const key).cast());
        if !val.is_null() {
            bpf_timer_init(val.wrapping_add(8), hmap, 7);
        }
        bpf_map_update_elem(hmap, (&raw const key).cast(), init, 0);
        bpf_map_update_elem(
            hmap_malloc,
            (&raw const key_malloc).cast(),
            init,
            0,
        );
        let val =
            bpf_map_lookup_elem(hmap_malloc, (&raw const key_malloc).cast());
        if !val.is_null() {
            bpf_timer_init(val.wrapping_add(8), hmap_malloc, 7);
        }
        bpf_map_update_elem(
            hmap_malloc,
            (&raw const key_malloc).cast(),
            init,
            0,
        );
        key = 0;
        bpf_map_update_elem(hmap, (&raw const key).cast(), init, 0);
        let val = bpf_map_lookup_elem(hmap, (&raw const key).cast());
        if !val.is_null() {
            bpf_timer_init(val.wrapping_add(8), hmap, 7);
        }
        bpf_map_delete_elem(hmap, (&raw const key).cast());
        bpf_map_update_elem(hmap, (&raw const key).cast(), init, 0);
        let val = bpf_map_lookup_elem(hmap, (&raw const key).cast());
        if !val.is_null() {
            bpf_timer_init(val.wrapping_add(8), hmap, 7);
        }
        key_malloc = 0;
        bpf_map_update_elem(
            hmap_malloc,
            (&raw const key_malloc).cast(),
            init,
            0,
        );
        let val =
            bpf_map_lookup_elem(hmap_malloc, (&raw const key_malloc).cast());
        if !val.is_null() {
            bpf_timer_init(val.wrapping_add(8), hmap_malloc, 7);
        }
        bpf_map_delete_elem(hmap_malloc, (&raw const key_malloc).cast());
        bpf_map_update_elem(
            hmap_malloc,
            (&raw const key_malloc).cast(),
            init,
            0,
        );
        let val =
            bpf_map_lookup_elem(hmap_malloc, (&raw const key_malloc).cast());
        if !val.is_null() {
            bpf_timer_init(val.wrapping_add(8), hmap_malloc, 7);
        }
        u64::from(bpf_timer_test().cast_unsigned())
    }

    #[inline(never)]
    extern "C" fn timer_cb3(
        _map: *const BpfMap,
        _key: *mut i32,
        timer: *mut u8,
    ) -> i32 {
        // SAFETY: the callbacks and the programs of the block alone write the
        // globals.
        unsafe {
            *(&raw mut ABS_DATA) = (*(&raw const ABS_DATA)).wrapping_add(6);
            if *(&raw const ABS_DATA) < 12 {
                bpf_timer_start(
                    timer,
                    bpf_ktime_get_boot_ns().wrapping_add(1000),
                    1,
                );
            } else {
                bpf_timer_start(
                    timer,
                    bpf_ktime_get_boot_ns().wrapping_add(1 << 35),
                    1,
                );
            }
        }
        0
    }

    #[inline(never)]
    fn test3(
        _context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        boot_ns: u64,
    ) -> u64 {
        let abs_timer = &raw const ABS_TIMER;
        let key: i32 = 0;
        bpf_trace_printk(b"test3\0".as_ptr(), 6);
        let timer = bpf_map_lookup_elem(abs_timer, (&raw const key).cast());
        if !timer.is_null() {
            if bpf_timer_init(timer, abs_timer, 7).cast_signed() != 0 {
                // SAFETY: the callbacks and the programs of the block alone
                // write the globals.
                unsafe { *(&raw mut ERR) |= 2048 };
            }
            bpf_timer_set_callback(timer, timer_cb3);
            bpf_timer_start(timer, boot_ns.wrapping_add(1000), 1);
        }
        0
    }

    #[inline(never)]
    extern "C" fn timer_cb_pinned(
        _map: *const BpfMap,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        let cpu = low32(bpf_get_smp_processor_id()).cast_signed();
        // SAFETY: the callbacks and the programs of the block alone write the
        // globals.
        unsafe {
            if cpu != *(&raw const PINNED_CPU) {
                *(&raw mut ERR) |= 16384;
            }
            *(&raw mut PINNED_CALLBACK_CHECK) =
                (*(&raw const PINNED_CALLBACK_CHECK)).wrapping_add(1);
        }
        0
    }

    #[inline(always)]
    fn test_pinned_timer(soft: bool, boot_ns: u64) {
        let key: i32 = 0;
        let mut flags: u64 = 2;
        let map;
        let start_time;
        if soft {
            map = &raw const SOFT_TIMER_PINNED;
            start_time = 0;
        } else {
            map = &raw const ABS_TIMER_PINNED;
            start_time = boot_ns;
            flags |= 1;
        }
        let timer = bpf_map_lookup_elem(map, (&raw const key).cast());
        // SAFETY: the callbacks and the programs of the block alone write the
        // globals.
        unsafe {
            if !timer.is_null() {
                if bpf_timer_init(timer, map, 7).cast_signed() != 0 {
                    *(&raw mut ERR) |= 4096;
                }
                bpf_timer_set_callback(timer, timer_cb_pinned);
                *(&raw mut PINNED_CPU) =
                    low32(bpf_get_smp_processor_id()).cast_signed();
                bpf_timer_start(timer, start_time.wrapping_add(1000), flags);
            } else {
                *(&raw mut ERR) |= 8192;
            }
        }
    }

    #[inline(never)]
    fn test4(
        _context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        bpf_trace_printk(b"test4\0".as_ptr(), 6);
        test_pinned_timer(true, 0);
        0
    }

    #[inline(never)]
    fn test5(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        boot_ns: u64,
    ) -> u64 {
        bpf_trace_printk(b"test5\0".as_ptr(), 6);
        test_pinned_timer(false, boot_ns);
        0
    }

    #[inline(never)]
    extern "C" fn race_timer_callback(
        _race_array: *const BpfMap,
        _race_key: *mut i32,
        timer: *mut u8,
    ) -> i32 {
        bpf_timer_start(timer, 1000000, 0);
        0
    }

    #[inline(never)]
    extern "C" fn update_self_callback(
        map: *const BpfMap,
        key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        let init = [0_u8; 16];
        bpf_map_update_elem(map, key.cast_const().cast(), init.as_ptr(), 0);
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicU64::from_ptr(&raw mut UPDATE_HITS) }
            .fetch_add(1, Relaxed);
        0
    }

    #[inline(never)]
    extern "C" fn cancel_self_callback(
        _map: *const BpfMap,
        _key: *mut i32,
        timer: *mut u8,
    ) -> i32 {
        bpf_timer_cancel_async(timer);
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicU64::from_ptr(&raw mut CANCEL_HITS) }
            .fetch_add(1, Relaxed);
        0
    }

    #[inline(always)]
    fn test_common(mode: u32) -> u64 {
        let race_array = &raw const RACE_ARRAY;
        let init = [0_u8; 16];
        let key: i32 = 0;
        bpf_map_update_elem(
            race_array,
            (&raw const key).cast(),
            init.as_ptr(),
            0,
        );
        let timer = bpf_map_lookup_elem(race_array, (&raw const key).cast());
        if timer.is_null() {
            return 0;
        }
        let ret = bpf_timer_init(timer, race_array, 1).cast_signed();
        if ret != 0 && ret != -16 {
            return 0;
        }
        if mode == 0 || mode == 1 {
            bpf_timer_set_callback(timer, race_timer_callback);
        } else if mode == 2 {
            bpf_timer_set_callback(timer, update_self_callback);
        } else {
            bpf_timer_set_callback(timer, cancel_self_callback);
        }
        bpf_timer_start(timer, 0, 0);
        if mode == 1 {
            bpf_timer_cancel_async(timer);
        } else if mode == 0 {
            bpf_timer_cancel(timer);
        }
        0
    }

    #[inline(never)]
    fn race(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        async_cancel: &bool,
    ) -> u64 {
        sleepable();
        test_common(u32::from(*async_cancel))
    }

    #[inline(always)]
    fn add_test_hit(test_hits: &mut u64) {
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicU64::from_ptr(ptr::from_mut(test_hits)) }
            .fetch_add(1, Relaxed);
    }

    #[inline(never)]
    fn nmi_race(
        _context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
        test_hits: &mut u64,
    ) -> u64 {
        add_test_hit(test_hits);
        test_common(1)
    }

    #[inline(never)]
    fn nmi_update(
        _context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
        test_hits: &mut u64,
    ) -> u64 {
        add_test_hit(test_hits);
        test_common(2)
    }

    #[inline(never)]
    fn nmi_cancel(
        _context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
        test_hits: &mut u64,
    ) -> u64 {
        add_test_hit(test_hits);
        test_common(3)
    }

    holds!(test1, test2, test3, test4, test5 => [LinuxSafe, XDP]);
    pending!(test_async_cancel_succeed, race, nmi_race, nmi_update, nmi_cancel => [LinuxSafe, XDP]);
};

/// `progs/timer_interrupt.c:9` to `:48` with `get_preempt_count` and
/// `bpf_in_interrupt` of `bpf_experimental.h`: `test_timer_interrupt`
/// (`fentry/bpf_fentry_test1`) stores `bpf_in_interrupt()` into
/// `in_interrupt` and arms the timer of `array` (`struct elem`, 16 bytes)
/// with `timer_in_interrupt` on `CLOCK_MONOTONIC`, which stores
/// `get_preempt_count()` and `bpf_in_interrupt()` into `preempt_count` and
/// `in_interrupt_cb`. On x86-64 `get_preempt_count` reads the per-CPU
/// `__preempt_count` (`bpf_this_cpu_ptr(&__preempt_count)`, the weak ksym
/// the kernel holds), and `bpf_in_interrupt` masks it with `NMI_MASK |
/// HARDIRQ_MASK | SOFTIRQ_MASK` (`1 << 28`, `0xf << 24`, `0xff << 8`) where
/// the `__kconfig` `CONFIG_PREEMPT_RT` reads false; its other path reads
/// `softirq_disable_cnt` of `task_struct___preempt_rt`, a CO-RE field the
/// x86-64 kernel BTF lacks. `prog_tests/timer.c` states
/// `ASSERT_OK_PTR(skel, "timer_interrupt__open_and_load")`: the kernel loads
/// the program.
const _: () = {
    /// `struct elem` (`progs/timer_interrupt.c`, 16 bytes): `t` 0.
    #[repr(C)]
    struct Elem {
        t: BpfTimer,
    }

    const CONFIG_PREEMPT_RT: bool = false;
    const NMI_MASK: i32 = ((1 << 1) - 1) << 28;
    const HARDIRQ_MASK: i32 = ((1 << 4) - 1) << 24;
    const SOFTIRQ_MASK: i32 = ((1 << 8) - 1) << 8;

    static __PREEMPT_COUNT: PerCpu<i32> = PerCpu::new();
    static ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<Elem>();
    static mut PREEMPT_COUNT: i32 = 0;
    static mut IN_INTERRUPT_CB: i32 = 0;

    #[inline(always)]
    fn get_preempt_count() -> i32 {
        let pcnt = bpf_this_cpu_ptr((&raw const __PREEMPT_COUNT).cast());
        low32(load32(pcnt, 0)).cast_signed()
    }

    #[inline(always)]
    fn bpf_in_interrupt() -> i32 {
        let pcnt = get_preempt_count();
        if !CONFIG_PREEMPT_RT {
            return pcnt & (NMI_MASK | HARDIRQ_MASK | SOFTIRQ_MASK);
        }
        let _tsk = bpf_get_current_task_btf();
        (pcnt & (NMI_MASK | HARDIRQ_MASK))
            | (low32(ended()).cast_signed() & SOFTIRQ_MASK)
    }

    #[inline(never)]
    extern "C" fn timer_in_interrupt(
        _map: *const BpfMap,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        // SAFETY: the callback alone writes the two globals.
        unsafe {
            *(&raw mut PREEMPT_COUNT) = get_preempt_count();
            *(&raw mut IN_INTERRUPT_CB) = bpf_in_interrupt();
        }
        0
    }

    #[inline(never)]
    fn test_timer_interrupt(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        in_interrupt: &mut i32,
    ) -> u64 {
        let key: i32 = 0;
        let timer =
            bpf_map_lookup_elem(&raw const ARRAY, (&raw const key).cast());
        if timer.is_null() {
            return 0;
        }
        *in_interrupt = bpf_in_interrupt();
        bpf_timer_init(timer, &raw const ARRAY, 1);
        bpf_timer_set_callback(timer, timer_in_interrupt);
        bpf_timer_start(timer, 0, 0);
        0
    }

    pending!(test_timer_interrupt => [LinuxSafe, XDP]);
};

/// `progs/timer_crash.c:7` to `:52`: `sys_enter` (`fentry/do_nanosleep`)
/// picks `hmap` or `amap` (`struct map_elem`, 24 bytes: the timer at 0, a
/// lock at 16) by the global `crash_map`, returns 0 for a task whose
/// `tgid` differs from the global `pid`, writes `0xdeadcaf3` into the first
/// 8 bytes of the zeroed frame value and updates the key 0 with it, and for
/// `crash_map == 1` cancels the timer of the key 0. `prog_tests/timer_crash.c`
/// states `ASSERT_OK_PTR(skel, "timer_crash__open_and_load")`: the kernel
/// loads the program.
const _: () = {
    /// `struct map_elem` (`progs/timer_crash.c`, 24 bytes): `timer` 0, `lock`
    /// 16.
    #[repr(C)]
    struct MapElem {
        timer: BpfTimer,
        lock: BpfSpinLock,
    }

    static AMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 24, 1, 0).value::<MapElem>();
    static HMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 24, 1, 0).value::<MapElem>();

    #[inline(never)]
    fn sys_enter(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid: &i32,
        crash_map: &i32,
    ) -> u64 {
        let amap = &raw const AMAP;
        let hmap = &raw const HMAP;
        let mut value = [0_u64; 3];
        let map = if *crash_map != 0 { hmap } else { amap };
        if bpf_get_current_task_btf().tgid != *pid {
            return 0;
        }
        value[0] = 0xdeadcaf3;
        let key: i32 = 0;
        bpf_map_update_elem(
            map.cast(),
            (&raw const key).cast(),
            value.as_ptr().cast(),
            0,
        );
        if *crash_map == 1 {
            let key: i32 = 0;
            let e = bpf_map_lookup_elem(map.cast(), (&raw const key).cast());
            if e.is_null() {
                return 0;
            }
            bpf_timer_cancel(e);
        }
        0
    }

    holds!(sys_enter => [LinuxSafe, XDP]);
};

/// `progs/timer_lockup.c:12` to `:87`: `timer1_prog` and `timer2_prog`
/// (`tc`) arm the timers of `timer1_map` and `timer2_map` (`struct elem`, 16
/// bytes) on `CLOCK_BOOTTIME` with `timer_cb1` and `timer_cb2`, started at 1
/// with `BPF_F_TIMER_CPU_PIN`; each callback cancels the timer of the other
/// map and stores the answer into `timer2_err` or `timer1_err`.
/// `prog_tests/timer_lockup.c` states `ASSERT_OK_PTR(skel,
/// "timer_lockup__open_and_load")`: the kernel loads both programs.
const _: () = {
    /// `struct elem` (`progs/timer_lockup.c`, 16 bytes): `t` 0.
    #[repr(C)]
    struct Elem {
        t: BpfTimer,
    }

    static TIMER1_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<Elem>();
    static TIMER2_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<Elem>();
    static mut TIMER1_ERR: i32 = 0;
    static mut TIMER2_ERR: i32 = 0;

    #[inline(never)]
    extern "C" fn timer_cb1(
        _map: *const BpfMap,
        _k: *mut i32,
        _v: *mut u8,
    ) -> i32 {
        let key: i32 = 0;
        let timer =
            bpf_map_lookup_elem(&raw const TIMER2_MAP, (&raw const key).cast());
        if !timer.is_null() {
            // SAFETY: the callbacks alone write the two globals.
            unsafe {
                *(&raw mut TIMER2_ERR) =
                    low32(bpf_timer_cancel(timer)).cast_signed()
            };
        }
        0
    }

    #[inline(never)]
    extern "C" fn timer_cb2(
        _map: *const BpfMap,
        _k: *mut i32,
        _v: *mut u8,
    ) -> i32 {
        let key: i32 = 0;
        let timer =
            bpf_map_lookup_elem(&raw const TIMER1_MAP, (&raw const key).cast());
        if !timer.is_null() {
            // SAFETY: the callbacks alone write the two globals.
            unsafe {
                *(&raw mut TIMER1_ERR) =
                    low32(bpf_timer_cancel(timer)).cast_signed()
            };
        }
        0
    }

    #[inline(never)]
    fn timer1_prog(_ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let key: i32 = 0;
        let timer =
            bpf_map_lookup_elem(&raw const TIMER1_MAP, (&raw const key).cast());
        if !timer.is_null() {
            bpf_timer_init(timer, &raw const TIMER1_MAP, 7);
            bpf_timer_set_callback(timer, timer_cb1);
            bpf_timer_start(timer, 1, 2);
        }
        0
    }

    #[inline(never)]
    fn timer2_prog(_ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let key: i32 = 0;
        let timer =
            bpf_map_lookup_elem(&raw const TIMER2_MAP, (&raw const key).cast());
        if !timer.is_null() {
            bpf_timer_init(timer, &raw const TIMER2_MAP, 7);
            bpf_timer_set_callback(timer, timer_cb2);
            bpf_timer_start(timer, 1, 2);
        }
        0
    }

    pending!(timer1_prog, timer2_prog => [LinuxSafe, XDP]);
};

/// `progs/timer_mim.c:10` to `:88`: `test1` (`fentry/bpf_fentry_test1`)
/// looks up the inner hash map `inner_htab` at `ARRAY_KEY` (1) of the
/// array of maps `outer_arr`, writes and looks up its key `HASH_KEY`
/// (1234) (`struct hmap_elem`, 24 bytes: `pad` at 0, the timer at 8) and
/// arms the timer on the inner map with `timer_cb1`, which rearms it with
/// `timer_cb2` and looks up its own map and key; `timer_cb2` rearms it with
/// `timer_cb1`. `prog_tests/timer_mim.c` states `ASSERT_OK_PTR(timer_skel,
/// "timer_skel_load")` on `timer_mim__open_and_load`: the kernel loads the
/// program.
const _: () = {
    static OUTER_ARR: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 2, 0)
            .inner(&OUTER_ARR_INNER);
    static OUTER_ARR_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 24, 1024, 0);

    static mut ERR: u64 = 0;
    static mut OK: u64 = 0;
    static mut CNT: u64 = 0;

    #[inline(never)]
    extern "C" fn timer_cb2(
        _map: *const BpfMap,
        _key: *mut i32,
        val: *mut u8,
    ) -> i32 {
        // SAFETY: the callbacks and the program of the block alone write the
        // globals.
        unsafe {
            *(&raw mut CNT) = (*(&raw const CNT)).wrapping_add(1);
            bpf_timer_set_callback(val.wrapping_add(8), timer_cb1);
            if bpf_timer_start(val.wrapping_add(8), 1000, 0).cast_signed() != 0
            {
                *(&raw mut ERR) |= 1;
            }
            *(&raw mut OK) |= 1;
        }
        0
    }

    #[inline(never)]
    extern "C" fn timer_cb1(
        map: *const BpfMap,
        key: *mut i32,
        val: *mut u8,
    ) -> i32 {
        // SAFETY: the callbacks and the program of the block alone write the
        // globals.
        unsafe {
            *(&raw mut CNT) = (*(&raw const CNT)).wrapping_add(1);
            bpf_timer_set_callback(val.wrapping_add(8), timer_cb2);
            if bpf_timer_start(val.wrapping_add(8), 1000, 0).cast_signed() != 0
            {
                *(&raw mut ERR) |= 2;
            }
            bpf_map_lookup_elem(map, key.cast_const().cast());
            *(&raw mut OK) |= 2;
        }
        0
    }

    #[inline(never)]
    fn test1(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let outer_arr = &raw const OUTER_ARR;
        let init = [0_u64; 3];
        let array_key: i32 = 1;
        let hash_key: i32 = 1234;
        let inner_map =
            bpf_map_lookup_elem(outer_arr, (&raw const array_key).cast());
        if inner_map.is_null() {
            return 0;
        }
        bpf_map_update_elem(
            inner_map.cast(),
            (&raw const hash_key).cast(),
            init.as_ptr().cast(),
            0,
        );
        let val =
            bpf_map_lookup_elem(inner_map.cast(), (&raw const hash_key).cast());
        if val.is_null() {
            return 0;
        }
        bpf_timer_init(val.wrapping_add(8), inner_map.cast(), 1);
        // SAFETY: the callbacks and the program of the block alone write the
        // globals.
        unsafe {
            if bpf_timer_set_callback(val.wrapping_add(8), timer_cb1)
                .cast_signed()
                != 0
            {
                *(&raw mut ERR) |= 4;
            }
            if bpf_timer_start(val.wrapping_add(8), 0, 0).cast_signed() != 0 {
                *(&raw mut ERR) |= 8;
            }
        }
        0
    }

    holds!(test1 => [LinuxSafe, XDP]);
};

/// `progs/timer_mim_reject.c:10` to `:156`, the `?fentry/bpf_fentry_test1`
/// programs over the inner hash map `inner_htab` (`struct hmap_elem`, 24
/// bytes, the timer at 8) of `outer_arr` (`ARRAY_KEY` 1, `ARRAY_KEY2` 2):
/// `test1` initializes the timer of the value at `HASH_KEY` (1234) of the
/// map at 1 with the map at 2; `callback_map_uid_mismatch` arms it on its
/// own map with `timer_mismatch_cb`, which walks the map at 2 with
/// `bpf_for_each_map_elem` and initializes the timer of each element with
/// the map of the timer, handed in `struct callback_ctx`; and
/// `callback_map_uid_match` arms it with `timer_match_cb`, whose
/// `match_iter_cb` initializes each timer with the map it walks.
/// `prog_tests/timer_mim.c` loads each program alone and states
/// `ASSERT_ERR(err, "timer_reject_skel_load")`, `ASSERT_ERR(err,
/// "callback_reject_skel_load")` and `ASSERT_OK(err,
/// "callback_accept_skel_load")`; the kernel ends the first two at
/// `bpf_timer_init` (`timer pointer in R1 map_uid=%d doesn't match map
/// pointer in R2 map_uid=%d`) and loads the third.
const _: () = {
    static OUTER_ARR: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 2, 0)
            .inner(&OUTER_ARR_INNER);
    static OUTER_ARR_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 24, 1024, 0);

    #[inline(never)]
    extern "C" fn timer_cb(
        _map: *const BpfMap,
        _key: *mut i32,
        _val: *mut u8,
    ) -> i32 {
        0
    }

    #[inline(never)]
    fn test1(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let init = [0_u64; 3];
        let array_key: i32 = 1;
        let array_key2: i32 = 2;
        let hash_key: i32 = 1234;
        let inner_map = bpf_map_lookup_elem(
            &raw const OUTER_ARR,
            (&raw const array_key).cast(),
        );
        if inner_map.is_null() {
            return 0;
        }
        let inner_map2 = bpf_map_lookup_elem(
            &raw const OUTER_ARR,
            (&raw const array_key2).cast(),
        );
        if inner_map2.is_null() {
            return 0;
        }
        bpf_map_update_elem(
            inner_map.cast(),
            (&raw const hash_key).cast(),
            init.as_ptr().cast(),
            0,
        );
        let val =
            bpf_map_lookup_elem(inner_map.cast(), (&raw const hash_key).cast());
        if val.is_null() {
            return 0;
        }
        ended();
        bpf_timer_set_callback(val.wrapping_add(8), timer_cb);
        bpf_timer_start(val.wrapping_add(8), 0, 0);
        0
    }

    #[inline(never)]
    extern "C" fn mismatch_iter_cb(
        _map: *const BpfMap,
        _key: *const u8,
        _val: *mut u8,
        ctx: *mut u8,
    ) -> i64 {
        let _map = load64(ctx, 0);
        ended();
        0
    }

    #[inline(never)]
    extern "C" fn timer_mismatch_cb(
        map: *const BpfMap,
        _key: *mut i32,
        _val: *mut u8,
    ) -> i32 {
        let mut ctx = map;
        let array_key2: i32 = 2;
        let inner_map2 = bpf_map_lookup_elem(
            &raw const OUTER_ARR,
            (&raw const array_key2).cast(),
        );
        if inner_map2.is_null() {
            return 0;
        }
        bpf_for_each_map_elem(
            inner_map2.cast(),
            mismatch_iter_cb,
            (&raw mut ctx).cast(),
            0,
        );
        0
    }

    #[inline(never)]
    extern "C" fn match_iter_cb(
        map: *const BpfMap,
        _key: *const u8,
        val: *mut u8,
        _ctx: *mut u8,
    ) -> i64 {
        bpf_timer_init(val.wrapping_add(8), map, 1);
        0
    }

    #[inline(never)]
    extern "C" fn timer_match_cb(
        _map: *const BpfMap,
        _key: *mut i32,
        _val: *mut u8,
    ) -> i32 {
        let mut ctx: *const u8 = ptr::null();
        let array_key2: i32 = 2;
        let inner_map2 = bpf_map_lookup_elem(
            &raw const OUTER_ARR,
            (&raw const array_key2).cast(),
        );
        if inner_map2.is_null() {
            return 0;
        }
        bpf_for_each_map_elem(
            inner_map2.cast(),
            match_iter_cb,
            (&raw mut ctx).cast(),
            0,
        );
        0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro arm($($name:ident: $cb:ident;)+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
            ) -> u64 {
                let array_key: i32 = 1;
                let hash_key: i32 = 1234;
                let inner_map =
                    bpf_map_lookup_elem(&raw const OUTER_ARR, (&raw const array_key).cast());
                if inner_map.is_null() {
                    return 0;
                }
                let val = bpf_map_lookup_elem(inner_map.cast(), (&raw const hash_key).cast());
                if val.is_null() {
                    return 0;
                }
                bpf_timer_init(val.wrapping_add(8), inner_map.cast(), 1);
                bpf_timer_set_callback(val.wrapping_add(8), $cb);
                0
            }
        )+
    }

    arm!(
        callback_map_uid_mismatch: timer_mismatch_cb;
        callback_map_uid_match: timer_match_cb;
    );

    breaks!(test1, callback_map_uid_mismatch, => [LinuxSafe, XDP]);
    pending!(callback_map_uid_match => [LinuxSafe, XDP]);
};

/// `progs/timer_start_deadlock.c:11` to `:70`, the timer of `timer_map`
/// (`struct elem`, 16 bytes), which the array lookup of the constant key 0
/// answers non-null: `tp_hrtimer_start` (`tp_btf/hrtimer_start`) returns 0
/// unless the global `in_timer_start` and the argument `was_armed` both
/// hold, writes `tp_called` and starts the timer at `1000000000`; and
/// `start_timer` (`syscall`) initializes it on `CLOCK_MONOTONIC`, arms it
/// with `timer_cb` and starts it twice between writes of `in_timer_start`.
/// `prog_tests/timer_start_deadlock.c` states `ASSERT_OK_PTR(skel,
/// "skel_open_and_load")`: the kernel loads both programs.
const _: () = {
    /// `struct elem` (`progs/timer_start_deadlock.c`, 16 bytes): `timer` 0.
    #[repr(C)]
    struct Elem {
        timer: BpfTimer,
    }

    static TIMER_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<Elem>();

    #[inline(never)]
    extern "C" fn timer_cb(
        _map: *const BpfMap,
        _key: *mut i32,
        _value: *mut u8,
    ) -> i32 {
        0
    }

    #[inline(never)]
    fn tp_hrtimer_start(
        _context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        was_armed: bool,
        in_timer_start: &i32,
        tp_called: &mut i32,
    ) -> u64 {
        let timer_map = &raw const TIMER_MAP;
        let key: i32 = 0;
        if *in_timer_start == 0 || !was_armed {
            return 0;
        }
        *tp_called = 1;
        let timer = bpf_map_lookup_elem(timer_map, (&raw const key).cast());
        bpf_timer_start(timer, 1000000000, 0);
        0
    }

    #[inline(never)]
    fn start_timer(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        in_timer_start: &mut i32,
    ) -> u64 {
        sleepable();
        let timer_map = &raw const TIMER_MAP;
        let key: i32 = 0;
        let timer = bpf_map_lookup_elem(timer_map, (&raw const key).cast());
        bpf_timer_init(timer, timer_map, 1);
        bpf_timer_set_callback(timer, timer_cb);
        *in_timer_start = 1;
        bpf_timer_start(timer, 1000000000, 0);
        bpf_timer_start(timer, 1000000000, 0);
        *in_timer_start = 0;
        0
    }

    holds!(start_timer => [LinuxSafe, XDP]);
    pending!(tp_hrtimer_start => [LinuxSafe, XDP]);
};

/// `progs/timer_start_delete_race.c:7` to `:64`: `start_timer` (`syscall`)
/// initializes, arms with `timer_cb` (which adds 1 to `cb_cnt`) and starts
/// at `100000000` the timer of `timer_map` (`struct map_value`, 16 bytes)
/// `ITER_CNT` (2000) times, on the non-null answer of the array lookup of
/// the constant key 0; `delete_elem` (`syscall`) deletes the key 0 2000
/// times. `prog_tests/timer_start_delete_race.c` states
/// `ASSERT_OK_PTR(skel, "skel_open_and_load")`: the kernel loads both
/// programs.
const _: () = {
    /// `struct map_value` (`progs/timer_start_delete_race.c`, 16 bytes):
    /// `timer` 0.
    #[repr(C)]
    struct MapValue {
        timer: BpfTimer,
    }

    static TIMER_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<MapValue>();

    use core::sync::atomic::{AtomicI64, Ordering::Relaxed};

    static mut CB_CNT: i64 = 0;

    #[inline(never)]
    extern "C" fn timer_cb(
        _map: *const BpfMap,
        _key: *mut i32,
        _value: *mut u8,
    ) -> i32 {
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicI64::from_ptr(&raw mut CB_CNT) }.fetch_add(1, Relaxed);
        0
    }

    #[inline(never)]
    fn start_timer(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let timer_map = &raw const TIMER_MAP;
        let mut i: i32 = 0;
        while i < 2000 {
            let key: i32 = 0;
            let value = bpf_map_lookup_elem(timer_map, (&raw const key).cast());
            bpf_timer_init(value, timer_map, 1);
            bpf_timer_set_callback(value, timer_cb);
            bpf_timer_start(value, 100000000, 0);
            i += 1;
        }
        0
    }

    #[inline(never)]
    fn delete_elem(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let timer_map = &raw const TIMER_MAP;
        let mut i: i32 = 0;
        while i < 2000 {
            let key: i32 = 0;
            bpf_map_delete_elem(timer_map, (&raw const key).cast());
            i += 1;
        }
        0
    }

    holds!(delete_elem => [LinuxSafe, XDP]);
    holds!(start_timer => [LinuxSafe, XDP]);
};

/// `progs/free_timer.c:8` to `:79`: `start_timer` (`syscall`) runs
/// `bpf_loop(MAX_ENTRIES, start_cb, NULL, 0)` (8), and `start_cb` arms the
/// timer of `map` (`struct map_value`, 16 bytes) at its index with
/// `timer_cb`, started at 100000 with `BPF_F_TIMER_CPU_PIN`; `timer_cb` adds
/// `bpf_for(i, 0, 1024 * 1024)` into the volatile `sum`.
/// `overwrite_timer` runs `overwrite_cb` 8 times, which writes a zeroed
/// value at its index with `BPF_ANY`. `prog_tests/free_timer.c` states
/// `ASSERT_OK_PTR(skel, "open_load")` on `free_timer__open_and_load`: the
/// kernel loads both programs.
const _: () = {
    /// `struct map_value` (`progs/free_timer.c`, 16 bytes): `timer` 0.
    #[repr(C)]
    struct MapValue {
        timer: BpfTimer,
    }

    static MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 16, 8, 0).value::<MapValue>();

    #[rustc_macro_transparency = "semiopaque"]
    macro bpf_for($i:ident in $start:expr, $end:expr => $body:block) {{
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(
            it,
            i64::from($start).cast_unsigned(),
            i64::from($end).cast_unsigned(),
        );
        loop {
            let t = bpf_iter_num_next(it);
            if t.is_null() {
                break;
            }
            let $i = low32(load32(t, 0)).cast_signed();
            if !($start..$end).contains(&$i) {
                break;
            }
            $body
        }
        bpf_iter_num_destroy(it);
    }}

    #[inline(never)]
    extern "C" fn timer_cb(
        _map: *const BpfMap,
        _key: *mut i32,
        _value: *mut u8,
    ) -> i32 {
        let mut sum: i32 = 0;
        let sum = &raw mut sum;
        bpf_for!(i in 0, 1024 * 1024 => {
            // SAFETY: `sum` names the volatile frame local of the callback.
            unsafe { sum.write_volatile(sum.read_volatile().wrapping_add(i)) };
        });
        0
    }

    #[inline(never)]
    extern "C" fn start_cb(index: u64, _ctx: *mut u8) -> i64 {
        let key = low32(index).cast_signed();
        let value =
            bpf_map_lookup_elem(&raw const MAP, (&raw const key).cast());
        if value.is_null() {
            return 0;
        }
        bpf_timer_init(value, &raw const MAP, 1);
        bpf_timer_set_callback(value, timer_cb);
        bpf_timer_start(value, 100000, 2);
        0
    }

    #[inline(never)]
    extern "C" fn overwrite_cb(index: u64, _ctx: *mut u8) -> i64 {
        let key = low32(index).cast_signed();
        let zero = [0_u64; 2];
        bpf_map_update_elem(
            &raw const MAP,
            (&raw const key).cast(),
            zero.as_ptr().cast(),
            0,
        );
        0
    }

    #[inline(never)]
    fn start_timer(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        bpf_loop(8, start_cb, ptr::null_mut(), 0);
        0
    }

    #[inline(never)]
    fn overwrite_timer(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        bpf_loop(8, overwrite_cb, ptr::null_mut(), 0);
        0
    }

    holds!(start_timer => [LinuxSafe, XDP]);
    pending!(overwrite_timer => [LinuxSafe, XDP]);
};

/// `progs/rhash_timer.c:7` to `:96`, the `BPF_MAP_TYPE_RHASH` map
/// `timer_map` (`struct timer_value`, 24 bytes: the timer at 0, `data` at
/// 16; `u64` keys): `arm_deleted_timer` (`syscall`) walks it with
/// `arm_timer_cb`, which deletes the key of the element from a frame copy
/// and then initializes, arms with `timer_cb` and starts at `TIMER_NSEC`
/// (`60ULL * 1000 * 1000 * 1000`) with `BPF_F_TIMER_CPU_PIN` the timer of
/// the value it holds, storing a nonzero answer into its global and adding
/// 1 to `armed`; `cancel_recycled_timer` walks it with `cancel_timer_cb`,
/// which cancels each timer, stores an answer below 0 other than `-EINVAL`
/// into `timer_cancel_err` and adds 1 to `cancelled`. Both callbacks return
/// 1. `prog_tests/rhash_timer.c` states `ASSERT_OK_PTR(skel,
/// "open_and_load")`: the kernel loads both programs.
const _: () = {
    /// `struct timer_value` (`progs/rhash_timer.c`, 24 bytes): `timer` 0,
    /// `data` 16.
    #[repr(C)]
    struct TimerValue {
        timer: BpfTimer,
        data: u64,
    }

    static TIMER_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_RHASH, 8, 24, 1, BPF_F_NO_PREALLOC)
            .value::<TimerValue>();

    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

    static mut ARMED: u64 = 0;
    static mut CANCELLED: u64 = 0;
    static mut TIMER_INIT_ERR: i64 = 0;
    static mut TIMER_SET_CALLBACK_ERR: i64 = 0;
    static mut TIMER_START_ERR: i64 = 0;
    static mut TIMER_CANCEL_ERR: i64 = 0;

    #[inline(never)]
    extern "C" fn timer_cb(
        _map: *const BpfMap,
        _key: *mut i32,
        _value: *mut u8,
    ) -> i32 {
        0
    }

    #[inline(never)]
    extern "C" fn arm_timer_cb(
        map: *const BpfMap,
        key: *const u8,
        value: *mut u8,
        _ctx: *mut u8,
    ) -> i64 {
        let key_copy = load64(key, 0);
        let err = bpf_map_delete_elem(map, (&raw const key_copy).cast())
            .cast_signed();
        if err != 0 {
            return 1;
        }
        // SAFETY: the callbacks alone write the globals.
        unsafe {
            let err = bpf_timer_init(value, map, 1).cast_signed();
            if err != 0 {
                *(&raw mut TIMER_INIT_ERR) = err;
                return 1;
            }
            let err = bpf_timer_set_callback(value, timer_cb).cast_signed();
            if err != 0 {
                *(&raw mut TIMER_SET_CALLBACK_ERR) = err;
                return 1;
            }
            let err = bpf_timer_start(value, 60 * 1000 * 1000 * 1000, 2)
                .cast_signed();
            if err != 0 {
                *(&raw mut TIMER_START_ERR) = err;
                return 1;
            }
            AtomicU64::from_ptr(&raw mut ARMED).fetch_add(1, Relaxed);
        }
        1
    }

    #[inline(never)]
    extern "C" fn cancel_timer_cb(
        _map: *const BpfMap,
        _key: *const u8,
        value: *mut u8,
        _ctx: *mut u8,
    ) -> i64 {
        let err = bpf_timer_cancel(value).cast_signed();
        if err == -22 {
            return 1;
        }
        // SAFETY: the callbacks alone write the globals.
        unsafe {
            if err < 0 {
                *(&raw mut TIMER_CANCEL_ERR) = err;
                return 1;
            }
            AtomicU64::from_ptr(&raw mut CANCELLED).fetch_add(1, Relaxed);
        }
        1
    }

    #[inline(never)]
    fn arm_deleted_timer(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let timer_map = &raw const TIMER_MAP;
        bpf_for_each_map_elem(timer_map, arm_timer_cb, ptr::null_mut(), 0);
        0
    }

    #[inline(never)]
    fn cancel_recycled_timer(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let timer_map = &raw const TIMER_MAP;
        bpf_for_each_map_elem(timer_map, cancel_timer_cb, ptr::null_mut(), 0);
        0
    }

    pending!(arm_deleted_timer, cancel_recycled_timer => [LinuxSafe, XDP]);
};

/// `progs/wq.c:12` to `:206`, the workqueues of `array` (2 entries) and
/// `lru` (4 entries) (`struct elem`, 24 bytes: `ok_offset` at 0, the
/// `struct bpf_wq` at 8) and of `hmap` and `hmap_malloc` (`struct
/// hmap_elem`, 48 bytes: `counter` at 0, an unused timer at 8 and lock at
/// 24, the workqueue at 32). `test_elem_callback` and
/// `test_hmap_elem_callback` answer `-22` where the bit `*key` of `ok` or
/// `ok_sleepable` stands set, write the key (the `lru` value or the hash
/// value, zeroed), write `ok_offset`, and initialize, arm with the callback
/// they receive and start the workqueue, answering `-1` to `-5` at each
/// failing step. `wq_callback` calls `bpf_kfunc_common_test` and sets the
/// bit of its key in `ok`; `wq_cb_sleepable` reads `ok_offset`, returns 0
/// where it differs from the key, and calls `bpf_kfunc_call_test_sleepable`
/// and sets the bit in `ok_sleepable`. `test_call_array_sleepable` (`tc`,
/// key 0) and `test_syscall_array_sleepable` (`syscall`, key 1) arm
/// `array` with `wq_cb_sleepable`, `test_call_hash_sleepable` (key 2) and
/// `test_call_hash_malloc_sleepable` (key 3) arm the hash maps with
/// `wq_callback`, and `test_call_lru_sleepable` (key 4) arms `lru` with
/// `wq_callback`, each `__retval(0)`; `test_map_no_btf` (`tc`) initializes
/// the workqueue of the `array` value at the key 42 past its null check.
/// `RUN_TESTS(wq)` of `prog_tests/wq.c` loads the six programs.
/// `test_failure_map_no_btf` of `prog_tests/wq.c` (`wq_custom`) loads the
/// instructions of `test_map_no_btf` as `BPF_PROG_TYPE_TRACEPOINT` with
/// `array` replaced by `map_no_btf`, an array map of 100 values of 8 bytes
/// without BTF, and states `ASSERT_LT(ret, 0, "prog load failed")` with
/// `ASSERT_HAS_SUBSTR(log, "map 'map_no_btf' has to have BTF in order to
/// use bpf_wq", ...)`: the kernel ends that load at `bpf_wq_init`.
const _: () = {
    /// `struct hmap_elem` (`progs/wq.c`, 48 bytes): `counter` 0, `timer` 8,
    /// `lock` 24, `work` 32.
    #[repr(C)]
    struct HmapElem {
        counter: i32,
        timer: BpfTimer,
        lock: BpfSpinLock,
        work: BpfWq,
    }

    /// `struct elem` (`progs/wq.c`, 24 bytes): `ok_offset` 0, `w` 8.
    #[repr(C)]
    struct Elem {
        ok_offset: i32,
        w: BpfWq,
    }

    static MAP_NO_BTF: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 100, 0);

    static ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 24, 2, 0).value::<Elem>();
    static LRU: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_LRU_HASH, 4, 24, 4, 0).value::<Elem>();
    static HMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 48, 1000, 0).value::<HmapElem>();
    static HMAP_MALLOC: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 48, 1000, BPF_F_NO_PREALLOC)
            .value::<HmapElem>();
    static mut OK: u32 = 0;
    static mut OK_SLEEPABLE: u32 = 0;

    #[inline(always)]
    fn armed(key: i32) -> bool {
        let bit = 1_u32.wrapping_shl(key.cast_unsigned());
        // SAFETY: the callbacks alone write the two globals.
        unsafe {
            (*(&raw const OK) & bit) != 0
                || (*(&raw const OK_SLEEPABLE) & bit) != 0
        }
    }

    #[inline(always)]
    fn test_elem_callback(
        map: &'static BpfMap,
        key: &i32,
        callback_fn: extern "C" fn(*const BpfMap, *mut i32, *mut u8) -> i32,
    ) -> i64 {
        let init = [0_u64; 3];
        if armed(*key) {
            return -22;
        }
        if ptr::eq(map, &raw const LRU)
            && bpf_map_update_elem(
                map,
                ptr::from_ref(key).cast(),
                init.as_ptr().cast(),
                0,
            )
            .cast_signed()
                != 0
        {
            return -1;
        }
        let val = bpf_map_lookup_elem(map, ptr::from_ref(key).cast());
        if val.is_null() {
            return -2;
        }
        store32(val, 0, u64::from(key.cast_unsigned()));
        let wq = val.wrapping_add(8);
        if low32(bpf_wq_init(wq, map, 0)).cast_signed() != 0 {
            return -3;
        }
        if low32(bpf_wq_set_callback(wq, callback_fn, 0)).cast_signed() != 0 {
            return -4;
        }
        if low32(bpf_wq_start(wq, 0)).cast_signed() != 0 {
            return -5;
        }
        0
    }

    #[inline(always)]
    fn test_hmap_elem_callback(
        map: &'static BpfMap,
        key: &i32,
        callback_fn: extern "C" fn(*const BpfMap, *mut i32, *mut u8) -> i32,
    ) -> i64 {
        let init = [0_u64; 6];
        if armed(*key) {
            return -22;
        }
        if bpf_map_update_elem(
            map,
            ptr::from_ref(key).cast(),
            init.as_ptr().cast(),
            0,
        )
        .cast_signed()
            != 0
        {
            return -1;
        }
        let val = bpf_map_lookup_elem(map, ptr::from_ref(key).cast());
        if val.is_null() {
            return -2;
        }
        let wq = val.wrapping_add(32);
        if low32(bpf_wq_init(wq, map, 0)).cast_signed() != 0 {
            return -3;
        }
        if low32(bpf_wq_set_callback(wq, callback_fn, 0)).cast_signed() != 0 {
            return -4;
        }
        if low32(bpf_wq_start(wq, 0)).cast_signed() != 0 {
            return -5;
        }
        0
    }

    #[inline(never)]
    extern "C" fn wq_callback(
        _map: *const BpfMap,
        key: *mut i32,
        _value: *mut u8,
    ) -> i32 {
        bpf_kfunc_common_test();
        // SAFETY: the callbacks alone write the two globals, and `key` names
        // the key of the element the workqueue runs for.
        unsafe { *(&raw mut OK) |= 1_u32.wrapping_shl((*key).cast_unsigned()) };
        0
    }

    #[inline(never)]
    extern "C" fn wq_cb_sleepable(
        _map: *const BpfMap,
        key: *mut i32,
        value: *mut u8,
    ) -> i32 {
        let offset = low32(load32(value, 0)).cast_signed();
        // SAFETY: the callbacks alone write the two globals, and `key` names
        // the key of the element the workqueue runs for.
        unsafe {
            if *key != offset {
                return 0;
            }
            bpf_kfunc_call_test_sleepable();
            *(&raw mut OK_SLEEPABLE) |=
                1_u32.wrapping_shl(offset.cast_unsigned());
        }
        0
    }

    #[inline(never)]
    fn test_call_array_sleepable(
        _ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let key: i32 = 0;
        test_elem_callback(&ARRAY, &key, wq_cb_sleepable).cast_unsigned()
    }

    #[inline(never)]
    fn test_syscall_array_sleepable(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let key: i32 = 1;
        test_elem_callback(&ARRAY, &key, wq_cb_sleepable).cast_unsigned()
    }

    #[inline(never)]
    fn test_call_hash_sleepable(_ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let key: i32 = 2;
        test_hmap_elem_callback(&HMAP, &key, wq_callback).cast_unsigned()
    }

    #[inline(never)]
    fn test_call_hash_malloc_sleepable(
        _ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let key: i32 = 3;
        test_hmap_elem_callback(&HMAP_MALLOC, &key, wq_callback).cast_unsigned()
    }

    #[inline(never)]
    fn test_call_lru_sleepable(_ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let key: i32 = 4;
        test_elem_callback(&LRU, &key, wq_callback).cast_unsigned()
    }

    #[inline(never)]
    fn test_map_no_btf(_ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let key: i32 = 42;
        let val =
            bpf_map_lookup_elem(&raw const ARRAY, (&raw const key).cast());
        if val.is_null() {
            return (-2_i64).cast_unsigned();
        }
        let wq = val.wrapping_add(8);
        if low32(bpf_wq_init(wq, &raw const ARRAY, 0)).cast_signed() != 0 {
            return (-3_i64).cast_unsigned();
        }
        0
    }

    #[inline(never)]
    fn wq_custom_test_failure_map_no_btf(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let map_no_btf = &raw const MAP_NO_BTF;
        let key: i32 = 42;
        let val = bpf_map_lookup_elem(map_no_btf, (&raw const key).cast());
        if val.is_null() {
            return (-2_i64).cast_unsigned();
        }
        let _wq = val.wrapping_add(8);
        ended();
        0
    }

    pending!(
        test_call_array_sleepable,
        test_syscall_array_sleepable,
        test_call_hash_sleepable,
        test_call_hash_malloc_sleepable,
        test_call_lru_sleepable,
        test_map_no_btf,
        => [LinuxSafe, XDP]
    );
    breaks!(wq_custom_test_failure_map_no_btf => [LinuxSafe, XDP]);
};

/// `progs/task_work.c:14` to `:106`, the task works of `hmap`, `arrmap`
/// and `lrumap` (`struct elem`, 136 bytes: `data` at 0, the `struct
/// bpf_task_work` at 128), keyed by the global `key` (0), with
/// `process_work`, which copies the string at the global `user_ptr` into
/// `data` with `bpf_copy_from_user_str`. `oncpu_hash_map` writes the zeroed
/// value with `BPF_NOEXIST` and schedules the task work of its lookup with
/// `bpf_task_work_schedule_resume`; `oncpu_array_map` schedules the task
/// work of the array value with `bpf_task_work_schedule_signal`; and
/// `oncpu_lru_map` returns 0 where the key stands present, writes it, and
/// schedules its task work where `data[0]` reads 0.
/// `prog_tests/test_task_work.c` loads each `perf_event` program alone and
/// states `ASSERT_OK(err, "skel_load")`: the kernel loads the three programs.
const _: () = {
    /// `struct elem` (`progs/task_work.c`, 136 bytes): `data` 0, `tw` 128.
    #[repr(C)]
    struct Elem {
        data: [u8; 128],
        tw: BpfTaskWork,
    }

    static HMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 136, 1, BPF_F_NO_PREALLOC)
            .value::<Elem>();
    static ARRMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 136, 1, 0).value::<Elem>();
    static LRUMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_LRU_HASH, 4, 136, 1, 0).value::<Elem>();

    static mut USER_PTR: *const u8 = ptr::null();

    #[inline(never)]
    extern "C" fn process_work(
        _map: *const BpfMap,
        _key: *mut u8,
        value: *mut u8,
    ) -> i32 {
        // SAFETY: `USER_PTR` names the global `user_ptr` of the program,
        // which the callback reads alone.
        let user_ptr = unsafe { *(&raw const USER_PTR) };
        bpf_copy_from_user_str(value, 128, user_ptr, 0);
        0
    }

    #[inline(never)]
    fn oncpu_hash_map(
        _context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
        key: &i32,
    ) -> u64 {
        let hmap = &raw const HMAP;
        let empty_work = [0_u64; 17];
        let task = bpf_get_current_task_btf();
        let err = bpf_map_update_elem(
            hmap,
            ptr::from_ref(key).cast(),
            empty_work.as_ptr().cast(),
            1,
        )
        .cast_signed();
        if err != 0 {
            return 0;
        }
        let work = bpf_map_lookup_elem(hmap, ptr::from_ref(key).cast());
        if work.is_null() {
            return 0;
        }
        bpf_task_work_schedule_resume(
            task,
            work.wrapping_add(128),
            hmap,
            process_work,
        );
        0
    }

    #[inline(never)]
    fn oncpu_array_map(
        _context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
        key: &i32,
    ) -> u64 {
        let arrmap = &raw const ARRMAP;
        let task = bpf_get_current_task_btf();
        let work = bpf_map_lookup_elem(arrmap, ptr::from_ref(key).cast());
        if work.is_null() {
            return 0;
        }
        bpf_task_work_schedule_signal(
            task,
            work.wrapping_add(128),
            arrmap,
            process_work,
        );
        0
    }

    #[inline(never)]
    fn oncpu_lru_map(
        _context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
        key: &i32,
    ) -> u64 {
        let lrumap = &raw const LRUMAP;
        let empty_work = [0_u64; 17];
        let task = bpf_get_current_task_btf();
        let work = bpf_map_lookup_elem(lrumap, ptr::from_ref(key).cast());
        if !work.is_null() {
            return 0;
        }
        let err = bpf_map_update_elem(
            lrumap,
            ptr::from_ref(key).cast(),
            empty_work.as_ptr().cast(),
            1,
        )
        .cast_signed();
        if err != 0 {
            return 0;
        }
        let work = bpf_map_lookup_elem(lrumap, ptr::from_ref(key).cast());
        if work.is_null() || load8(work, 0) != 0 {
            return 0;
        }
        bpf_task_work_schedule_resume(
            task,
            work.wrapping_add(128),
            lrumap,
            process_work,
        );
        0
    }

    pending!(
        oncpu_hash_map,
        oncpu_array_map,
        oncpu_lru_map,
        => [LinuxSafe, XDP]
    );
};

/// `progs/task_work_stress.c:11` to `:73`, the task works of `hmap`
/// (`ENTRIES` 128, `struct elem`, 16 bytes: `count` at 0, the task work at
/// 8): `schedule_task_work` (`syscall`) takes the key
/// `bpf_ktime_get_ns() % ENTRIES`, writes the zeroed value where the lookup
/// answers null and looks it up again, schedules its task work with
/// `bpf_task_work_schedule_signal` and `process_work` (which adds 1 to
/// `callback_success`), and adds 1 to `schedule_error` or
/// `callback_scheduled`; `delete_task_work` deletes the key
/// `bpf_get_prandom_u32() % ENTRIES` and adds 1 to `delete_success` where
/// the delete answers 0. `prog_tests/task_work_stress.c` loads both programs
/// and states `ASSERT_OK(err, "skel_load")`: the kernel loads them.
const _: () = {
    /// `struct elem` (`progs/task_work_stress.c`, 16 bytes): `count` 0, `tw` 8.
    #[repr(C)]
    struct Elem {
        count: u32,
        tw: BpfTaskWork,
    }

    static HMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 16, 128, BPF_F_NO_PREALLOC)
            .value::<Elem>();

    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

    static mut CALLBACK_SUCCESS: u64 = 0;

    #[inline(always)]
    fn add_one(global: &mut u64) {
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicU64::from_ptr(ptr::from_mut(global)) }
            .fetch_add(1, Relaxed);
    }

    #[inline(never)]
    extern "C" fn process_work(
        _map: *const BpfMap,
        _key: *mut u8,
        _value: *mut u8,
    ) -> i32 {
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicU64::from_ptr(&raw mut CALLBACK_SUCCESS) }
            .fetch_add(1, Relaxed);
        0
    }

    #[inline(never)]
    fn schedule_task_work(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        ktime: u64,
        schedule_error: &mut u64,
        callback_scheduled: &mut u64,
    ) -> u64 {
        sleepable();
        let hmap = &raw const HMAP;
        let empty_work = [0_u64; 2];
        let key = low32(mod64(ktime, 128)).cast_signed();
        let mut work = bpf_map_lookup_elem(hmap, (&raw const key).cast());
        if work.is_null() {
            bpf_map_update_elem(
                hmap,
                (&raw const key).cast(),
                empty_work.as_ptr().cast(),
                1,
            );
            work = bpf_map_lookup_elem(hmap, (&raw const key).cast());
            if work.is_null() {
                return 0;
            }
        }
        let err = low32(bpf_task_work_schedule_signal(
            bpf_get_current_task_btf(),
            work.wrapping_add(8),
            hmap,
            process_work,
        ))
        .cast_signed();
        if err != 0 {
            add_one(schedule_error);
        } else {
            add_one(callback_scheduled);
        }
        0
    }

    #[inline(never)]
    fn delete_task_work(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        prandom: u32,
        delete_success: &mut u64,
    ) -> u64 {
        sleepable();
        let hmap = &raw const HMAP;
        let key = mod32(prandom, 128).cast_signed();
        let err =
            bpf_map_delete_elem(hmap, (&raw const key).cast()).cast_signed();
        if err == 0 {
            add_one(delete_success);
        }
        0
    }

    holds!(delete_task_work => [LinuxSafe, XDP]);
    pending!(schedule_task_work => [LinuxSafe, XDP]);
};

/// `progs/ksock_wq.c:11` to `:60` with `progs/ksock_common.h`:
/// `ksock_wq_start` (`syscall`) answers `-ENOENT` (`-2`) where the array
/// lookup of `work_map` (`struct ksock_wq_value`, the 16-byte workqueue)
/// answers null, and otherwise initializes the workqueue, arms it with
/// `ksock_wq_callback` and returns the answer of `bpf_wq_start`, each
/// nonzero answer returned at its step. The callback creates a kernel UDP
/// socket with `bpf_ksock_create` (`struct bpf_ksock_create_opts`, 4 bytes:
/// `AF_INET` 2, `SOCK_DGRAM` 2, `IPPROTO_UDP` 17), releases it where the
/// kfunc answers one, stores `err` into `create_err` and adds 1 to
/// `callback_done`. `prog_tests/ksock_wq.c` states `ASSERT_OK_PTR(skel,
/// "ksock_wq open and load")`: the kernel loads the program, the sleepable
/// callback calling the sleepable kfunc.
const _: () = {
    /// `struct ksock_wq_value` (`progs/ksock_wq.c`, 16 bytes): `work` 0.
    #[repr(C)]
    struct KsockWqValue {
        work: BpfWq,
    }

    use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

    static WORK_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<KsockWqValue>();

    static mut CREATE_ERR: i32 = 0;
    static mut CALLBACK_DONE: u32 = 0;

    #[inline(never)]
    extern "C" fn ksock_wq_callback(
        _map: *const BpfMap,
        _key: *mut i32,
        _value: *mut u8,
    ) -> i32 {
        let opts: [u8; 4] = [2, 2, 17, 0];
        let mut err: i32 = 0;
        if let Some(ks) = bpf_ksock_create(opts.as_ptr(), 4, &raw mut err) {
            bpf_ksock_release(ks);
        }
        // SAFETY: the callback alone writes the two globals.
        unsafe {
            *(&raw mut CREATE_ERR) = err;
            AtomicU32::from_ptr(&raw mut CALLBACK_DONE).fetch_add(1, Relaxed);
        }
        0
    }

    #[inline(never)]
    fn ksock_wq_start(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let work_map = &raw const WORK_MAP;
        let key: u32 = 0;
        let value = bpf_map_lookup_elem(work_map, (&raw const key).cast());
        if value.is_null() {
            return (-2_i64).cast_unsigned();
        }
        let err = low32(bpf_wq_init(value, work_map, 0)).cast_signed();
        if err != 0 {
            return i64::from(err).cast_unsigned();
        }
        let err = low32(bpf_wq_set_callback(value, ksock_wq_callback, 0))
            .cast_signed();
        if err != 0 {
            return i64::from(err).cast_unsigned();
        }
        i64::from(low32(bpf_wq_start(value, 0)).cast_signed()).cast_unsigned()
    }

    pending!(ksock_wq_start => [LinuxSafe, XDP]);
};
