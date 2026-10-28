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
    #[inline(never)]
    extern "C" fn timer_cb(
        _map: *const u8,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        let _data = MaybeUninit::<u32>::uninit();
        ended();
        0
    }

    #[inline(never)]
    extern "C" fn timer_sys_bpf_cb(
        _map: *const u8,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        let _attr: u64 = 0;
        ended();
        0
    }

    #[inline(never)]
    extern "C" fn timer_sys_close_cb(
        _map: *const u8,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        ended();
        0
    }

    #[inline(never)]
    extern "C" fn timer_btf_find_cb(
        _map: *const u8,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        let _name = *b"task_struct\0";
        ended();
        0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro arm($($name:ident: $cb:ident;)+) {
        $(
            #[inline(never)]
            fn $name(timer_map: *const u8) -> u64 {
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
        timer_non_sleepable_prog: timer_cb;
        timer_sleepable_prog: timer_cb;
        timer_sys_bpf_prog: timer_sys_bpf_cb;
        timer_sys_close_prog: timer_sys_close_cb;
        timer_btf_find_prog: timer_btf_find_cb;
    );
};

/// `progs/verifier_async_cb_context.c:140` to `:166`: the sleepable helpers
/// `bpf_sys_bpf`, `bpf_sys_close` and `bpf_btf_find_by_name_kind` called
/// from `syscall` programs themselves. `__success`: the kernel loads the
/// three programs.
const _: () = {
    #[inline(never)]
    fn syscall_sys_bpf_prog() -> u64 {
        let mut attr: u64 = 0;
        bpf_sys_bpf(22, (&raw mut attr).cast(), 8);
        0
    }

    #[inline(never)]
    fn syscall_sys_close_prog() -> u64 {
        bpf_sys_close(0);
        0
    }

    #[inline(never)]
    fn syscall_btf_find_prog() -> u64 {
        let name = *b"task_struct\0";
        bpf_btf_find_by_name_kind(name.as_ptr(), 12, 4, 0);
        0
    }

    holds!(
        syscall_sys_bpf_prog,
        syscall_sys_close_prog,
        syscall_btf_find_prog,
        => [LinuxSafe, XDP]
    );
};

/// `wq_cb` of `progs/verifier_async_cb_context.c`: a sleepable workqueue
/// callback copying 4 bytes from the user address `NULL`.
#[inline(never)]
extern "C" fn wq_cb(_map: *const u8, _key: *mut i32, _value: *mut u8) -> i32 {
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
    #[rustc_macro_transparency = "semiopaque"]
    macro arm($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(wq_map: *const u8) -> u64 {
                let key: i32 = 0;
                let val = bpf_map_lookup_elem(wq_map, (&raw const key).cast());
                if val.is_null() {
                    return 0;
                }
                if bpf_wq_init(val, wq_map, 0) != 0 {
                    return 0;
                }
                if bpf_wq_set_callback(val, wq_cb, 0) != 0 {
                    return 0;
                }
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    arm!(wq_non_sleepable_prog, wq_sleepable_prog);
};

/// `progs/verifier_async_cb_context.c:224` to `:264`: the global function
/// `wq_global_acquire`, which loads the task kptr of the value of `wq_map`
/// and acquires it past its null check, called from a workqueue callback
/// outside any RCU region. `SEC("fentry/bpf_fentry_test1") __failure
/// __msg("R1 must be a rcu pointer")`: the kernel ends the acquire in the
/// sleepable context of the callback.
const _: () = {
    static WQ_MAP: u8 = 0;

    #[inline(never)]
    fn wq_global_acquire() -> i32 {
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
        _map: *const u8,
        _key: *mut i32,
        _value: *mut u8,
    ) -> i32 {
        wq_global_acquire();
        0
    }

    #[inline(never)]
    fn wq_global_rcu_prog() -> u64 {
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
    static WQ_MAP: u8 = 0;

    #[inline(never)]
    fn wq_global_acquire() -> i32 {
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
        let acquired = bpf_task_acquire(unsafe { &*task.cast::<TaskStruct>() });
        if !acquired.is_null() {
            bpf_task_release(acquired);
        }
        0
    }

    #[inline(never)]
    extern "C" fn wq_global_rcu_lock_cb(
        _map: *const u8,
        _key: *mut i32,
        _value: *mut u8,
    ) -> i32 {
        bpf_rcu_read_lock();
        wq_global_acquire();
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn wq_global_rcu_lock_prog() -> u64 {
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
        0
    }

    #[inline(never)]
    extern "C" fn wq_global_no_rcu_cb(
        _map: *const u8,
        _key: *mut i32,
        _value: *mut u8,
    ) -> i32 {
        wq_global_no_rcu();
        0
    }

    #[inline(never)]
    fn wq_global_no_rcu_prog() -> u64 {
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

    holds!(wq_global_rcu_lock_prog, wq_global_no_rcu_prog, => [LinuxSafe, XDP]);
};

/// `progs/verifier_async_cb_context.c:322` to `:385`: the task work of the
/// value of `task_work_map` scheduled on the current task with
/// `task_work_cb`, which calls `bpf_copy_from_user`, from an
/// `fentry/bpf_fentry_test1` and from an `lsm.s/file_open` program.
/// `__success`: the kernel loads both programs, a task work callback being
/// sleepable.
const _: () = {
    #[inline(never)]
    extern "C" fn task_work_cb(
        _map: *const u8,
        _key: *mut u8,
        _value: *mut u8,
    ) -> i32 {
        let mut data = MaybeUninit::<u32>::uninit();
        bpf_copy_from_user(data.as_mut_ptr().cast(), 4, ptr::null());
        0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro schedule($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(task_work_map: *const u8) -> u64 {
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

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    schedule!(task_work_non_sleepable_prog, task_work_sleepable_prog);
};

/// `progs/async_stack_depth.c:9` to `:59`: the 256-byte frame of
/// `pseudo_call_check` calling `timer_cb`, whose frame holds 256 more
/// bytes, before arming it on the timer of the value of `hmap`; and
/// `bad_timer_cb`, 300 bytes calling `timer_cb`, armed as an asynchronous
/// root. `SEC("tc") __failure __msg("combined stack size of 2 calls is")`
/// twice: the kernel ends both loads, each call chain holding more than 512
/// bytes.
const _: () = {
    #[inline(never)]
    extern "C" fn timer_cb(
        _map: *const u8,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        let buf = [0_u8; 256];
        i32::from(buf[69].cast_signed())
    }

    #[inline(never)]
    extern "C" fn bad_timer_cb(
        _map: *const u8,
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
    fn pseudo_call_check(hmap: *const u8) -> u64 {
        let buf = [0_u8; 256];
        let key: i32 = 0;
        let elem = bpf_map_lookup_elem(hmap, (&raw const key).cast());
        if elem.is_null() {
            return 0;
        }
        timer_cb(ptr::null(), ptr::null_mut(), ptr::null_mut());
        bpf_timer_set_callback(elem, timer_cb)
            .wrapping_add(i64::from(buf[0].cast_signed()))
            .cast_unsigned()
    }

    #[inline(never)]
    fn async_call_root_check(hmap: *const u8) -> u64 {
        let buf = [0_u8; 256];
        let key: i32 = 0;
        let elem = bpf_map_lookup_elem(hmap, (&raw const key).cast());
        if elem.is_null() {
            return 0;
        }
        bpf_timer_set_callback(elem, bad_timer_cb)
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
    #[inline(never)]
    extern "C" fn timer_cb_ret_bad(
        _map: *const u8,
        _key: *mut i32,
        _timer: *mut u8,
    ) -> i32 {
        let mut r0 = u64::from(bpf_get_prandom_u32());
        if r0.cast_signed() <= 1000 {
            r0 = 0;
        }
        low32(bounded(r0, 0, 0)).cast_signed()
    }

    #[inline(never)]
    fn test_bad_ret(timer_map: *const u8) -> u64 {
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
    #[inline(never)]
    extern "C" fn wq_callback(
        _map: *const u8,
        _key: *mut i32,
        _value: *mut u8,
    ) -> i32 {
        bpf_kfunc_common_test();
        0
    }

    #[inline(never)]
    extern "C" fn wq_cb_sleepable(
        _map: *const u8,
        _key: *mut i32,
        _value: *mut u8,
    ) -> i32 {
        bpf_kfunc_call_test_sleepable();
        0
    }

    #[inline(never)]
    fn test_wq_init_nomap(array: *const u8) -> u64 {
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
    fn test_wq_init_wrong_map(array: *const u8, _lru: *const u8) -> u64 {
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
    fn test_wrong_wq_pointer(array: *const u8) -> u64 {
        let key: i32 = 0;
        let wq = bpf_map_lookup_elem(array, (&raw const key).cast());
        if wq.is_null() {
            return 1;
        }
        if bpf_wq_init(wq, array, 0) != 0 {
            return 2;
        }
        let _wq_callback: extern "C" fn(*const u8, *mut i32, *mut u8) -> i32 =
            wq_callback;
        ended();
        0
    }

    #[inline(never)]
    fn test_wrong_wq_pointer_offset(array: *const u8) -> u64 {
        let key: i32 = 0;
        let wq = bpf_map_lookup_elem(array, (&raw const key).cast());
        if wq.is_null() {
            return 1;
        }
        if bpf_wq_init(wq, array, 0) != 0 {
            return 2;
        }
        let _wq_cb_sleepable: extern "C" fn(
            *const u8,
            *mut i32,
            *mut u8,
        ) -> i32 = wq_cb_sleepable;
        ended();
        0
    }

    #[inline(never)]
    fn test_bad_wq_off(array: *const u8, unknown: u32) -> u64 {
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
    static mut USER_PTR: *const u8 = ptr::null();

    #[inline(never)]
    extern "C" fn process_work(
        _map: *const u8,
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
    fn mismatch_map(arrmap: *const u8, _hmap: *const u8, key: &i32) -> u64 {
        let _task = bpf_get_current_task_btf();
        let work = bpf_map_lookup_elem(arrmap, ptr::from_ref(key).cast());
        if work.is_null() {
            return 0;
        }
        let _process_work: extern "C" fn(*const u8, *mut u8, *mut u8) -> i32 =
            process_work;
        ended();
        0
    }

    #[inline(never)]
    fn no_map_task_work(_hmap: *const u8) -> u64 {
        let _task = bpf_get_current_task_btf();
        let _tw = MaybeUninit::<[u8; 8]>::uninit();
        ended();
        0
    }

    #[inline(never)]
    fn task_work_null(hmap: *const u8) -> u64 {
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
    fn map_null(arrmap: *const u8, key: &i32) -> u64 {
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
