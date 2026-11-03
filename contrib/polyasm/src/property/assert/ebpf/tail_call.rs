//! Tail calls: `bpf_tail_call`, which jumps into the program at an index of
//! a program array map and falls through where the slot stands empty or the
//! index lies outside the map; the kernel takes the map as a program array
//! (the same one on every path for the unprivileged loader), counts the
//! jumps a chain of programs and local functions takes to 33, and ends a
//! tail call under a spin lock, an RCU or preemption region, with a
//! reference held, or inside a callback.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_tailcall.c`: "invalid map type for tail call"
//!   (`invalid_map_for_tail_call`).
//! - `progs/verifier_tailcall_jit.c`: `main`, with its local function `sub`.
//! - `progs/verifier_runtime_jit.c`: "runtime/jit: tail_call within bounds,
//!   prog once", "prog loop", "no prog", "key 2", "key 2 / key 2, first
//!   branch", "key 2 / key 2, second branch", "key 0 / key 2, first branch",
//!   "key 0 / key 2, second branch", "different maps, first branch", "different
//!   maps, second branch", "runtime/jit: tail_call out of bounds",
//!   "runtime/jit: pass negative index to tail_call", "runtime/jit: pass >
//!   32bit index to tail_call", under the names of their functions.
//! - `progs/tailcall_bpf2bpf_hierarchy2.c`: `tailcall_bpf2bpf_hierarchy_2`.
//! - `progs/tailcall_bpf2bpf_hierarchy3.c`: `tailcall_bpf2bpf_hierarchy_3`.
//! - `progs/tailcall_callback.c`: `tailcall_callback_1` to
//!   `tailcall_callback_3`.
//! - `progs/tailcall_fail.c`: `reject_tail_call_spin_lock`,
//!   `reject_tail_call_rcu_lock`, `reject_tail_call_preempt_lock`,
//!   `reject_tail_call_ref`.
//! - `progs/tailcall1.c` to `progs/tailcall6.c`, with the verdicts
//!   `prog_tests/tailcalls.c` states on their `bpf_prog_test_load`:
//!   `classifier_0` to `classifier_2` and `entry` of `tailcall1.c`,
//!   `tailcall4.c` and `tailcall5.c`; `classifier_0` to `classifier_4` and
//!   `entry` of `tailcall2.c`; `classifier_0` and `entry` of `tailcall3.c` and
//!   `tailcall6.c`.
//! - `progs/tailcall_bpf2bpf1.c`, `progs/tailcall_bpf2bpf2.c`,
//!   `progs/tailcall_bpf2bpf3.c`, `progs/tailcall_bpf2bpf4.c`,
//!   `progs/tailcall_bpf2bpf6.c`, `progs/tailcall_bpf2bpf_fentry.c`,
//!   `progs/tailcall_bpf2bpf_fexit.c`, `progs/tailcall_bpf2bpf_hierarchy1.c`,
//!   `progs/tailcall_bpf2bpf_hierarchy_fentry.c`,
//!   `progs/tailcall_cgrp_storage_owner.c`, `progs/tailcall_cgrp_storage.c`,
//!   `progs/tailcall_cgrp_storage_no_storage.c`, `progs/tailcall_freplace.c`,
//!   `progs/tailcall_poke.c` and `progs/tailcall_sleepable.c`, with the
//!   verdicts `prog_tests/tailcalls.c` states on their loads: `classifier_0`,
//!   `classifier_1`, `entry`; `classifier_0`, `entry`; `classifier_0`,
//!   `classifier_1`, `entry`; `classifier_1`, `classifier_2`, `classifier_0`,
//!   `entry`; `classifier_0`, `entry`; `fentry`; `fexit`; `entry`; `fentry`;
//!   `prog_array_owner`; `caller_prog`, `callee_prog`,
//!   `tailcall_cgrp_storage_diff_storage`; `caller_prog`, `leaf_prog`,
//!   `tailcall_cgrp_storage_no_storage`,
//!   `tailcall_cgrp_storage_no_storage_bridge`; `entry_freplace`; `test`,
//!   `call1`, `call2`; `uprobe_normal`, `uprobe_sleepable_1`,
//!   `uprobe_sleepable_1_beside_uprobe_normal`, `uprobe_sleepable_2`.
//! - `progs/lsm_tailcall.c` and `progs/epilogue_tailcall.c`, with the verdicts
//!   `prog_tests/test_lsm.c` and `prog_tests/pro_epilogue.c` state on their
//!   `__open_and_load`: `lsm_file_permission_prog`,
//!   `lsm_kernfs_init_security_prog`, `lsm_kernfs_init_security_entry`;
//!   `test_epilogue_subprog`, `test_epilogue_tailcall`,
//!   `syscall_epilogue_tailcall`.
//!
//! The family gathers, below the kernel tree, the ten programs of
//! `tail_call_tests[]` of `lib/test_bpf.c` ("Tail call leaf" to "Tail call
//! error path, index out of range"), each with the instructions
//! `prepare_tail_call_tests` hands `bpf_prog_select_runtime`: the
//! `ld_imm64` of `TAIL_CALL_MARKER` holding the address of the program table
//! `progs`, the move of `r3` the index of its target, and
//! `BPF_JMP | BPF_TAIL_CALL` the internal opcode `0xf5`.
//!
//! The programs a source marks `__auxiliary` (the programs the maps hold)
//! stand outside the family: they carry no verdict of their own.
//! `bpf_tail_call_static(ctx, map, slot)` reads as [`bpf_tail_call`] with
//! the constant slot. A local function whose tail call falls through leaves
//! `r0` unwritten, so it returns `landed`, the `Option<u64>` argument of the
//! body. A tail call the kernel ends wherever it stands (`expected prog
//! array map for tail call`, `function calls are not allowed while holding
//! a lock`, `tail_call cannot be used inside bpf_rcu_read_lock-ed region`,
//! `tail_call cannot be used inside bpf_preempt_disable-ed region`,
//! `tail_call would lead to reference leak`, `cannot tail call within
//! callback`) reads as [`ended`].

use core::ptr;

use super::*;

/// `clobber_regs_stack()` of `progs/bpf_test_utils.h`: the string
/// `"123456789"` of the frame parsed by `bpf_strtoul` into a frame local.
#[inline(always)]
fn clobber_regs_stack() {
    let tmp_str = *b"123456789\0";
    let mut tmp: u64 = 0;
    bpf_strtoul(tmp_str.as_ptr(), 10, 0, &raw mut tmp);
}

/// `progs/verifier_tailcall.c:14` to `:29`, "invalid map type for tail
/// call": `bpf_tail_call` on `map_array`, an array map. `SEC("socket")
/// __failure __msg("expected prog array map for tail call")
/// __failure_unpriv`: the kernel ends the call.
///
/// The unprivileged loader reads as `invalid_map_for_tail_call_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    static MAP_ARRAY: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn invalid_map_for_tail_call(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _map_array = &raw const MAP_ARRAY;
        let _r3: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn invalid_map_for_tail_call_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let _map_array = &raw const MAP_ARRAY;
        let _r3: u64 = 0;
        ended()
    }

    breaks!(
        invalid_map_for_tail_call,
        invalid_map_for_tail_call_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_tailcall_jit.c:13` to `:104`: the local function `sub`
/// tail-calls slot 0 of `jmp_table` (`call 12`) with the context `main`
/// hands it and exits, and `main` calls `sub` and returns 0; the `__jited`
/// lines spell the tail call counter the x86-64 JIT keeps at `rbp[-8]` and
/// `rbp[-16]`. `SEC("tc") __success __arch_x86_64`: the kernel loads the
/// program.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn sub(
        r1: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        landed: Option<u64>,
    ) -> Option<u64> {
        let r3: u64 = 0;
        bpf_tail_call(r1.cast(), &raw const JMP_TABLE, u64::from(low32(r3)));
        landed
    }

    #[inline(never)]
    fn main(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        landed: Option<u64>,
    ) -> u64 {
        let _r0 = sub(core::ptr::from_ref(context), landed);
        0
    }

    holds!(main => [LinuxSafe, XDP]);
};

/// `progs/verifier_runtime_jit.c:85` to `:358`, tail calls of socket
/// programs into `map_prog1_socket` (4 slots: 0 `r0 = 42`, 1 a tail call of
/// slot 1, 2 `r0 = 24`) and `map_prog2_socket` (8 slots: 1, 2 and 7): slots
/// 0, 1, 3 and 2; slot 2 on both sides of a check of the byte `cb[0]` (48)
/// of the context the program writes 13 or 14; slot 0 or 2 by that byte;
/// slot 0 of `map_prog1_socket` or of `map_prog2_socket` by that byte; and
/// the indexes 256, -1 and `0x100000000`, each followed by `r0 = 1` or `r0 =
/// 2`. `__success __success_unpriv` with `__retval(42)`, `(41)`, `(1)`,
/// `(24)`, `(24)`, `(24)`, `(24)`, `(42)`, then `__success
/// __failure_unpriv __msg_unpriv("tail_call abusing map_ptr")` with
/// `__retval(1)` and `(42)`, then `__success __success_unpriv` with
/// `__retval(2)`, `(2)` and `(42)` (`__retval_unpriv(2)`): the kernel loads
/// eleven programs for both loaders and ends the two calls the unprivileged
/// loader reaches with two maps.
///
/// The unprivileged loader reads as the eleven `_unprivileged` bodies the
/// rows of `fixed` and `branch` name beside the bodies of the privileged
/// loader, `bounds_different_maps_first_branch_unprivileged` and
/// `bounds_different_maps_second_branch_unprivileged`: the kernel loads the
/// eleven programs and ends the last two loads for it.
const _: () = {
    static MAP_PROG1_SOCKET: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 4, 0);
    static MAP_PROG2_SOCKET: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 8, 0);

    #[rustc_macro_transparency = "semiopaque"]
    macro fixed($(
        $name:ident / $unprivileged:ident: $r3:expr => $r0:literal;
    )+) {
        $(
            #[inline(never)]
            fn $name(context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                let context = core::ptr::from_ref(context).cast::<u8>();
                let map_prog1_socket = &raw const MAP_PROG1_SOCKET;
                let r3: u64 = $r3;
                bpf_tail_call(context, map_prog1_socket, u64::from(low32(r3)));
                $r0
            }

            #[inline(never)]
            fn $unprivileged(context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                unprivileged();
                let context = core::ptr::from_ref(context).cast::<u8>();
                let map_prog1_socket = &raw const MAP_PROG1_SOCKET;
                let r3: u64 = $r3;
                bpf_tail_call(context, map_prog1_socket, u64::from(low32(r3)));
                $r0
            }
        )+

        holds!($($name, $unprivileged,)+ => [LinuxSafe, XDP]);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro branch($(
        $name:ident / $unprivileged:ident:
            $cb:literal, $other:literal, $taken:literal;
    )+) {
        $(
            #[inline(never)]
            fn $name(context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                let context = core::ptr::from_mut(context).cast::<u8>();
                let map_prog1_socket = &raw const MAP_PROG1_SOCKET;
                let mut r0: u64 = $cb;
                store8(context, 48, r0);
                r0 = load8(context, 48);
                let r3: u64 = if r0 == 13 { $taken } else { $other };
                let r2 = map_prog1_socket;
                bpf_tail_call(context, r2, u64::from(low32(r3)));
                1
            }

            #[inline(never)]
            fn $unprivileged(context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                unprivileged();
                let context = core::ptr::from_mut(context).cast::<u8>();
                let map_prog1_socket = &raw const MAP_PROG1_SOCKET;
                let mut r0: u64 = $cb;
                store8(context, 48, r0);
                r0 = load8(context, 48);
                let r3: u64 = if r0 == 13 { $taken } else { $other };
                let r2 = map_prog1_socket;
                bpf_tail_call(context, r2, u64::from(low32(r3)));
                1
            }
        )+

        holds!($($name, $unprivileged,)+ => [LinuxSafe, XDP]);
    }

    fixed!(
        call_within_bounds_prog_once
            / call_within_bounds_prog_once_unprivileged: 0 => 1;
        call_within_bounds_prog_loop
            / call_within_bounds_prog_loop_unprivileged: 1 => 1;
        call_within_bounds_no_prog
            / call_within_bounds_no_prog_unprivileged: 3 => 1;
        call_within_bounds_key_2
            / call_within_bounds_key_2_unprivileged: 2 => 1;
        tail_call_out_of_bounds
            / tail_call_out_of_bounds_unprivileged: 256 => 2;
        negative_index_to_tail_call
            / negative_index_to_tail_call_unprivileged:
            i64::from(-1_i32).cast_unsigned() => 2;
        _32bit_index_to_tail_call
            / _32bit_index_to_tail_call_unprivileged: 0x100000000 => 2;
    );

    branch!(
        _2_key_2_first_branch / _2_key_2_first_branch_unprivileged: 13, 2, 2;
        _2_key_2_second_branch / _2_key_2_second_branch_unprivileged: 14, 2, 2;
        _0_key_2_first_branch / _0_key_2_first_branch_unprivileged: 13, 0, 2;
        _0_key_2_second_branch / _0_key_2_second_branch_unprivileged: 14, 0, 2;
    );

    #[inline(never)]
    fn bounds_different_maps_first_branch(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_prog1_socket = &raw const MAP_PROG1_SOCKET;
        let map_prog2_socket = &raw const MAP_PROG2_SOCKET;
        let mut r0: u64 = 13;
        store8(core::ptr::from_mut(context).cast::<u8>(), 48, r0);
        r0 = load8(core::ptr::from_ref(context).cast::<u8>(), 48);
        let r3: u64 = 0;
        let r2 = if r0 == 13 {
            map_prog2_socket
        } else {
            map_prog1_socket
        };
        bpf_tail_call(
            core::ptr::from_ref(context).cast::<u8>(),
            r2.cast(),
            u64::from(low32(r3)),
        );
        1
    }

    #[inline(never)]
    fn bounds_different_maps_first_branch_unprivileged(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_prog1_socket = &raw const MAP_PROG1_SOCKET;
        let map_prog2_socket = &raw const MAP_PROG2_SOCKET;
        let mut r0: u64 = 13;
        store8(core::ptr::from_mut(context).cast::<u8>(), 48, r0);
        r0 = load8(core::ptr::from_ref(context).cast::<u8>(), 48);
        let r3: u64 = 0;
        let r2 = if r0 == 13 {
            map_prog2_socket
        } else {
            map_prog1_socket
        };
        bpf_tail_call(
            core::ptr::from_ref(context).cast::<u8>(),
            r2.cast(),
            u64::from(low32(r3)),
        );
        1
    }

    #[inline(never)]
    fn bounds_different_maps_second_branch(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_prog1_socket = &raw const MAP_PROG1_SOCKET;
        let map_prog2_socket = &raw const MAP_PROG2_SOCKET;
        let mut r0: u64 = 14;
        store8(core::ptr::from_mut(context).cast::<u8>(), 48, r0);
        r0 = load8(core::ptr::from_ref(context).cast::<u8>(), 48);
        let r3: u64 = 0;
        let r2 = if r0 == 13 {
            map_prog2_socket
        } else {
            map_prog1_socket
        };
        bpf_tail_call(
            core::ptr::from_ref(context).cast::<u8>(),
            r2.cast(),
            u64::from(low32(r3)),
        );
        1
    }

    #[inline(never)]
    fn bounds_different_maps_second_branch_unprivileged(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_prog1_socket = &raw const MAP_PROG1_SOCKET;
        let map_prog2_socket = &raw const MAP_PROG2_SOCKET;
        let mut r0: u64 = 14;
        store8(core::ptr::from_mut(context).cast::<u8>(), 48, r0);
        r0 = load8(core::ptr::from_ref(context).cast::<u8>(), 48);
        let r3: u64 = 0;
        let r2 = if r0 == 13 {
            map_prog2_socket
        } else {
            map_prog1_socket
        };
        bpf_tail_call(
            core::ptr::from_ref(context).cast::<u8>(),
            r2.cast(),
            u64::from(low32(r3)),
        );
        1
    }

    pending!(
        bounds_different_maps_first_branch,
        bounds_different_maps_second_branch,
        => [LinuxSafe, XDP]
    );
    breaks!(
        bounds_different_maps_first_branch_unprivileged,
        bounds_different_maps_second_branch_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/tailcall_bpf2bpf_hierarchy2.c:15` to `:81` and
/// `progs/tailcall_bpf2bpf_hierarchy3.c:14` to `:70`: the static
/// `subprog_tail0` and `subprog_tail1` tail-calling slots 0 and 1 of
/// `jmp_table` and returning 0 where the call falls through, both called
/// past `clobber_regs_stack()`, the program returning `(count1 << 16) |
/// count0` of the globals the target programs count; and a tail call of
/// slot 0 of `jmp_table0` past `clobber_regs_stack()`, returning 0.
/// `SEC("tc") __success __retval(33)`: the kernel loads both programs, the
/// chain of the targets ending at 33 jumps.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 2, 0);
    static JMP_TABLE0: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn subprog_tail0(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        landed: Option<u64>,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let ret: i32 = 0;
        bpf_tail_call(skb, &raw const JMP_TABLE, 0);
        if let Some(r0) = landed {
            return low32(r0).cast_signed();
        }
        ret
    }

    #[inline(never)]
    fn subprog_tail1(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        landed: Option<u64>,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let ret: i32 = 0;
        bpf_tail_call(skb, &raw const JMP_TABLE, 1);
        if let Some(r0) = landed {
            return low32(r0).cast_signed();
        }
        ret
    }

    #[inline(never)]
    fn tailcall_bpf2bpf_hierarchy_2(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        count0: &i32,
        count1: &i32,
        landed: Option<u64>,
    ) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let _ret: i32 = 0;
        clobber_regs_stack();
        let _ret1 = subprog_tail0(skb.cast(), landed);
        let _ret2 = subprog_tail1(skb.cast(), landed);
        i64::from((*count1 << 16) | *count0).cast_unsigned()
    }

    #[inline(never)]
    fn tailcall_bpf2bpf_hierarchy_3(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let jmp_table0 = &raw const JMP_TABLE0;
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let ret: i32 = 0;
        clobber_regs_stack();
        bpf_tail_call(skb, jmp_table0, 0);
        i64::from(ret).cast_unsigned()
    }

    holds!(
        tailcall_bpf2bpf_hierarchy_2,
        tailcall_bpf2bpf_hierarchy_3,
        => [LinuxSafe, XDP]
    );
};

/// `progs/tailcall_callback.c:14` to `:95`: `bpf_loop(1, callback_loop,
/// &skb, 0)`, whose callback calls `subprog_tail0`, which tail-calls slot 0
/// of `jmp_table`; `subprog_tail0` called from the program past
/// `clobber_regs_stack()`, then `bpf_loop(1, callback_empty, NULL, 0)`; and
/// `bpf_loop(1, callback_tail, &skb, 0)`, whose callback tail-calls itself.
/// `SEC("tc")` with `__failure __msg("cannot tail call within callback")`,
/// `__success __retval(0)` and `__failure __msg("cannot tail call within
/// callback")`: the kernel loads the second program and ends the tail calls
/// of the other two callbacks.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn subprog_tail0(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        landed: Option<u64>,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let ret: i32 = 0;
        bpf_tail_call(skb, &raw const JMP_TABLE, 0);
        if let Some(r0) = landed {
            return low32(r0).cast_signed();
        }
        ret
    }

    #[inline(never)]
    extern "C" fn callback_loop(_index: u64, _cb_ctx: *mut u8) -> i64 {
        ended();
        0
    }

    #[inline(never)]
    extern "C" fn callback_tail(_index: u64, _cb_ctx: *mut u8) -> i64 {
        ended();
        0
    }

    #[inline(never)]
    extern "C" fn callback_empty(_index: u64, _data: *mut u8) -> i64 {
        0
    }

    #[inline(never)]
    fn tailcall_callback_1(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let mut skb = skb;
        clobber_regs_stack();
        bpf_loop(1, callback_loop, (&raw mut skb).cast(), 0);
        0
    }

    #[inline(never)]
    fn tailcall_callback_2(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        landed: Option<u64>,
    ) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        clobber_regs_stack();
        let _ret = subprog_tail0(skb.cast(), landed);
        bpf_loop(1, callback_empty, ptr::null_mut(), 0);
        0
    }

    #[inline(never)]
    fn tailcall_callback_3(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let mut skb = skb;
        bpf_loop(1, callback_tail, (&raw mut skb).cast(), 0);
        0
    }

    pending!(tailcall_callback_2 => [LinuxSafe, XDP]);
    breaks!(tailcall_callback_1, tailcall_callback_3, => [LinuxSafe, XDP]);
};

/// `progs/tailcall_fail.c:23` to `:62`, a tail call of slot 0 of
/// `jmp_table` under `bpf_spin_lock` of the `.bss.A` global `lock`, inside
/// `bpf_rcu_read_lock`, inside the `bpf_preempt_disable` region of
/// `bpf_guard_preempt()`, and past `bpf_obj_new` of `struct foo` with the
/// object held. `SEC("?tc") __failure` with `__msg("function calls are not
/// allowed while holding a lock")`, `__msg("tail_call cannot be used inside
/// bpf_rcu_read_lock-ed region")`, `__msg("tail_call cannot be used inside
/// bpf_preempt_disable-ed region")` and `__msg("tail_call would lead to
/// reference leak")`: the kernel ends the four tail calls.
const _: () = {
    #[inline(never)]
    fn reject_tail_call_spin_lock(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        lock: &mut [u8; 4],
    ) -> u64 {
        bpf_spin_lock(lock.as_mut_ptr());
        ended();
        0
    }

    #[inline(never)]
    fn reject_tail_call_rcu_lock(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        bpf_rcu_read_lock();
        ended();
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn reject_tail_call_preempt_lock(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        bpf_preempt_disable();
        ended();
        bpf_preempt_enable();
        0
    }

    #[inline(never)]
    fn reject_tail_call_ref(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let _p = bpf_obj_new(local_type_id);
        ended();
        0
    }

    breaks!(
        reject_tail_call_spin_lock,
        reject_tail_call_rcu_lock,
        reject_tail_call_preempt_lock,
        reject_tail_call_ref,
        => [LinuxSafe, XDP]
    );
};

/// `progs/tailcall1.c:13` to `:35`, `classifier_0` to `classifier_2` and
/// `entry`: each `TAIL_FUNC(x)` program returns `x`, and `entry`
/// tail-calls the slots 0, 1 and 2 of the 3-slot program array `jmp_table`
/// four times each and returns 3. `prog_tests/tailcalls.c` states
/// `CHECK_FAIL(err)` on `bpf_prog_test_load` of `tailcall1.bpf.o`: the
/// kernel loads the four programs.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 3, 0);

    #[inline(never)]
    fn classifier_0(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        0
    }

    #[inline(never)]
    fn classifier_1(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        1
    }

    #[inline(never)]
    fn classifier_2(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        2
    }

    #[inline(never)]
    fn entry(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        let context = core::ptr::from_ref(context).cast::<u8>();
        for slot in [0_u32, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2] {
            bpf_tail_call(context, jmp_table, u64::from(slot));
        }
        3
    }

    holds!(classifier_0, classifier_1, classifier_2 => [LinuxSafe, XDP]);
    pending!(entry => [LinuxSafe, XDP]);
};

/// `progs/tailcall2.c:7` to `:45`, `classifier_0` to `classifier_4` and
/// `entry`: `classifier_0` tail-calls the slot 1 and returns 0,
/// `classifier_1` the slot 2 and returns 1, `classifier_2` returns 2,
/// `classifier_3` tail-calls the slot 4 and returns 3, `classifier_4` the
/// slot 3 and returns 4, and `entry` tail-calls the slots 0, 2 and 3 and
/// returns 3, over the 5-slot `jmp_table`. `prog_tests/tailcalls.c` states
/// `CHECK_FAIL(err)` on `bpf_prog_test_load` of `tailcall2.bpf.o`: the
/// kernel loads the six programs.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 5, 0);

    #[inline(never)]
    fn classifier_0(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        let context = core::ptr::from_ref(context).cast::<u8>();
        bpf_tail_call(context, jmp_table, 1);
        0
    }

    #[inline(never)]
    fn classifier_1(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        let context = core::ptr::from_ref(context).cast::<u8>();
        bpf_tail_call(context, jmp_table, 2);
        1
    }

    #[inline(never)]
    fn classifier_2(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        2
    }

    #[inline(never)]
    fn classifier_3(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        let context = core::ptr::from_ref(context).cast::<u8>();
        bpf_tail_call(context, jmp_table, 4);
        3
    }

    #[inline(never)]
    fn classifier_4(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        let context = core::ptr::from_ref(context).cast::<u8>();
        bpf_tail_call(context, jmp_table, 3);
        4
    }

    #[inline(never)]
    fn entry(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        let context = core::ptr::from_ref(context).cast::<u8>();
        bpf_tail_call(context, jmp_table, 0);
        bpf_tail_call(context, jmp_table, 2);
        bpf_tail_call(context, jmp_table, 3);
        3
    }

    holds!(
        classifier_0,
        classifier_1,
        classifier_2,
        classifier_3,
        classifier_4,
        entry,
        => [LinuxSafe, XDP]
    );
};

/// `progs/tailcall3.c:8` and `:16`, `classifier_0` and `entry`, and
/// `progs/tailcall6.c:8` and `:17`, `classifier_0` and `entry`: in
/// `tailcall3.c` `classifier_0` adds 1 to the global `count`, tail-calls
/// the slot 0 of the 2-slot `jmp_table` and returns 1, and `entry`
/// tail-calls the empty slot 1 and the slot 0 and returns 0; in
/// `tailcall6.c` both programs tail-call the slot the global `which` names
/// in the 1-slot `jmp_table`, `classifier_0` after adding 1 to `count`,
/// returning 1 and 0. `prog_tests/tailcalls.c` states `CHECK_FAIL(err)` on
/// `bpf_prog_test_load` of both objects through `test_tailcall_count`: the
/// kernel loads the four programs.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 2, 0);

    #[inline(never)]
    fn classifier_0(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        count: &mut i32,
    ) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        let context = core::ptr::from_ref(context).cast::<u8>();
        *count = count.wrapping_add(1);
        bpf_tail_call(context, jmp_table, 0);
        1
    }

    #[inline(never)]
    fn entry(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        let context = core::ptr::from_ref(context).cast::<u8>();
        bpf_tail_call(context, jmp_table, 1);
        bpf_tail_call(context, jmp_table, 0);
        0
    }

    holds!(classifier_0, entry => [LinuxSafe, XDP]);
};

const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn classifier_0(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        count: &mut i32,
        which: &i32,
    ) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        let context = core::ptr::from_ref(context).cast::<u8>();
        *count = count.wrapping_add(1);
        bpf_tail_call(context, jmp_table, u64::from(which.cast_unsigned()));
        1
    }

    #[inline(never)]
    fn entry(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>, which: &i32) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        let context = core::ptr::from_ref(context).cast::<u8>();
        bpf_tail_call(context, jmp_table, u64::from(which.cast_unsigned()));
        0
    }

    holds!(classifier_0, entry => [LinuxSafe, XDP]);
};

/// `progs/tailcall4.c:14` to `:22` and `progs/tailcall5.c:14` to `:27`,
/// `classifier_0` to `classifier_2` and `entry` of each: each `TAIL_FUNC(x)`
/// program returns `x`; `entry` of `tailcall4.c` tail-calls the slot the
/// global `selector` names and `entry` of `tailcall5.c` the slot 1 where
/// `selector` equals 1234, 2 where it equals 5678 and 0 otherwise, each
/// returning 3 past the call. `prog_tests/tailcalls.c` states
/// `CHECK_FAIL(err)` on `bpf_prog_test_load` of both objects: the kernel
/// loads the eight programs.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 3, 0);

    #[inline(never)]
    fn classifier_0(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        0
    }

    #[inline(never)]
    fn classifier_1(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        1
    }

    #[inline(never)]
    fn classifier_2(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        2
    }

    #[inline(never)]
    fn entry(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>, selector: &i32) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        let context = core::ptr::from_ref(context).cast::<u8>();
        bpf_tail_call(context, jmp_table, u64::from(selector.cast_unsigned()));
        3
    }

    holds!(classifier_0, classifier_1, classifier_2, entry => [
        LinuxSafe, XDP,
    ]);
};

const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 3, 0);

    #[inline(never)]
    fn classifier_0(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        0
    }

    #[inline(never)]
    fn classifier_1(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        1
    }

    #[inline(never)]
    fn classifier_2(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        2
    }

    #[inline(never)]
    fn entry(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>, selector: &i32) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut idx: i32 = 0;
        if *selector == 1234 {
            idx = 1;
        } else if *selector == 5678 {
            idx = 2;
        }
        bpf_tail_call(context, jmp_table, u64::from(idx.cast_unsigned()));
        3
    }

    holds!(classifier_0, classifier_1, classifier_2, entry => [
        LinuxSafe, XDP,
    ]);
};

/// `progs/tailcall_bpf2bpf1.c:13` to `:31`, `classifier_0`, `classifier_1`
/// and `entry`: each `TAIL_FUNC(x)` program returns `x`; the `__noinline`
/// `static` `subprog_tail` tail-calls the slot 0 of the 2-slot program array
/// `jmp_table` and returns `skb->len * 2`, and `entry` tail-calls the slot 1
/// and returns `subprog_tail(skb)`. `prog_tests/tailcalls.c`
/// (`tailcall_bpf2bpf_1`) states `CHECK_FAIL(err)` on `bpf_prog_test_load`
/// of `tailcall_bpf2bpf1.bpf.o`: the kernel loads the three programs.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 2, 0);

    #[inline(never)]
    fn classifier_0(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        0
    }

    #[inline(never)]
    fn classifier_1(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        1
    }

    #[inline(never)]
    fn subprog_tail(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        landed: Option<u64>,
    ) -> i32 {
        bpf_tail_call(
            core::ptr::from_ref(skb).cast::<u8>(),
            &raw const JMP_TABLE,
            0,
        );
        if let Some(r0) = landed {
            return low32(r0).cast_signed();
        }
        low32(load32(core::ptr::from_ref(skb).cast::<u8>(), 0))
            .wrapping_mul(2)
            .cast_signed()
    }

    #[inline(never)]
    fn entry(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        landed: Option<u64>,
    ) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        bpf_tail_call(core::ptr::from_ref(skb).cast::<u8>(), jmp_table, 1);
        i64::from(subprog_tail(skb, landed)).cast_unsigned()
    }

    holds!(classifier_0, classifier_1, entry => [LinuxSafe, XDP]);
};

/// `progs/tailcall_bpf2bpf2.c:13` to `:45`, `classifier_0` and `entry`: the
/// `__noinline` `static` `subprog_tail` sets `ret = 1`, tail-calls the slot
/// 1 of the 1-slot `jmp_table` where `load_byte(skb, 0)` (`LD_ABS`) answers
/// nonzero and the slot 0 otherwise, and returns `ret` (`barrier_var`);
/// `classifier_0` adds 1 to the global `count` and returns
/// `subprog_tail(skb)`; `entry` tail-calls the slot 0 and returns 0.
/// `prog_tests/tailcalls.c` states `CHECK_FAIL(err)` and `ASSERT_OK(err,
/// "load obj")` on each `bpf_prog_test_load` of `tailcall_bpf2bpf2.bpf.o`
/// (`tailcall_bpf2bpf_2`, the `fentry` and `fexit` rows of
/// `test_tailcall_count`, `tailcall_bpf2bpf_fentry_entry`): the kernel loads
/// both programs.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn subprog_tail(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        landed: Option<u64>,
    ) -> i32 {
        let ret: i32 = 1;
        let Some(byte) = legacy_load::<1>(packet, 0) else {
            return 0;
        };
        if byte != 0 {
            bpf_tail_call(
                core::ptr::from_ref(skb).cast::<u8>(),
                &raw const JMP_TABLE,
                1,
            );
        } else {
            bpf_tail_call(
                core::ptr::from_ref(skb).cast::<u8>(),
                &raw const JMP_TABLE,
                0,
            );
        }
        if let Some(r0) = landed {
            return low32(r0).cast_signed();
        }
        ret
    }

    #[inline(never)]
    fn classifier_0(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        count: &mut i32,
        landed: Option<u64>,
    ) -> u64 {
        *count = count.wrapping_add(1);
        i64::from(subprog_tail(skb, packet, landed)).cast_unsigned()
    }

    #[inline(never)]
    fn entry(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        bpf_tail_call(core::ptr::from_ref(skb).cast::<u8>(), jmp_table, 0);
        0
    }

    holds!(entry => [LinuxSafe, XDP]);
    pending!(classifier_0 => [LinuxSafe, XDP]);
};

/// `progs/tailcall_bpf2bpf3.c:13` to `:62`, `classifier_0`, `classifier_1`
/// and `entry`, each holding a zeroed 128-byte `volatile` array whose last
/// byte it keeps (`__sink`): the global `subprog_tail2` (a zeroed 64-byte
/// array) tail-calls the slot 10 of the 2-slot `jmp_table` where
/// `load_word(skb, 0)` or `load_half(skb, 0)` answers nonzero and the slot 1
/// otherwise, and returns `skb->len`; the `static` `subprog_tail` (a zeroed
/// 64-byte array) tail-calls the slot 0 and returns `skb->len * 2`;
/// `classifier_0` returns `subprog_tail2(skb)`, `classifier_1` returns
/// `skb->len * 3` and `entry` returns `subprog_tail(skb)`.
/// `prog_tests/tailcalls.c` (`tailcall_bpf2bpf_3`) states `CHECK_FAIL(err)`
/// on `bpf_prog_test_load` of `tailcall_bpf2bpf3.bpf.o`: the kernel loads the
/// three programs.
///
/// The global `subprog_tail2` takes its C prototype, `int subprog_tail2(struct
/// __sk_buff *skb)`: the context alone, its two legacy loads read through
/// [`skb_load`] on it, the map its own `ld_imm64` loads, and the instructions
/// past the tail call as the C body spells them.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 2, 0);

    #[inline(never)]
    fn subprog_tail2(skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        let arr = [0_u8; 64];
        let Some(word) = skb_load::<4, _>(skb, 0) else {
            return 0;
        };
        let taken = if word != 0 {
            true
        } else {
            let Some(half) = skb_load::<2, _>(skb, 0) else {
                return 0;
            };
            half != 0
        };
        let jmp_table = &raw const JMP_TABLE;
        if taken {
            bpf_tail_call(skb.cast::<u8>(), jmp_table, 10);
        } else {
            bpf_tail_call(skb.cast::<u8>(), jmp_table, 1);
        }
        let _sink = arr[63];
        low32(load32(skb.cast::<u8>(), 0)).cast_signed()
    }

    #[inline(never)]
    fn subprog_tail(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        landed: Option<u64>,
    ) -> i32 {
        let arr = [0_u8; 64];
        bpf_tail_call(
            core::ptr::from_ref(skb).cast::<u8>(),
            &raw const JMP_TABLE,
            0,
        );
        if let Some(r0) = landed {
            return low32(r0).cast_signed();
        }
        let _sink = arr[63];
        low32(load32(core::ptr::from_ref(skb).cast::<u8>(), 0))
            .wrapping_mul(2)
            .cast_signed()
    }

    #[inline(never)]
    fn classifier_0(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let arr = [0_u8; 128];
        let _sink = arr[127];
        i64::from(subprog_tail2(ptr::from_ref(skb))).cast_unsigned()
    }

    #[inline(never)]
    fn classifier_1(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let arr = [0_u8; 128];
        let _sink = arr[127];
        u64::from(
            low32(load32(core::ptr::from_ref(skb).cast::<u8>(), 0))
                .wrapping_mul(3),
        )
    }

    #[inline(never)]
    fn entry(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        landed: Option<u64>,
    ) -> u64 {
        let arr = [0_u8; 128];
        let _sink = arr[127];
        i64::from(subprog_tail(skb, landed)).cast_unsigned()
    }

    holds!(classifier_1, entry => [LinuxSafe, XDP]);
    pending!(classifier_0 => [LinuxSafe, XDP]);
};

/// `progs/tailcall_bpf2bpf4.c:7` to `:76`, `classifier_1`, `classifier_2`,
/// `classifier_0` and `entry`, over the array `nop_table` and the 3-slot
/// `jmp_table`: the global `subprog_tail_2` looks up the key 0 of
/// `nop_table` (the inlined `subprog_noise`) where the global `noise` holds
/// nonzero, tail-calls the slot 2 and returns `skb->len * 3`; the global
/// `subprog_tail_1` tail-calls the slot 1 and returns `skb->len * 2`; the
/// global `subprog_tail` tail-calls the slot 0 and returns `skb->len`.
/// `classifier_1` returns `subprog_tail_2(skb)`, `classifier_2` adds 1 to the
/// global `count` and returns `subprog_tail_2(skb)`, `classifier_0` returns
/// `subprog_tail_1(skb)` and `entry` returns `subprog_tail(skb)`.
/// `prog_tests/tailcalls.c` (`tailcall_bpf2bpf_4` and `tailcall_bpf2bpf_5`)
/// states `CHECK_FAIL(err)` on `bpf_prog_test_load` of
/// `tailcall_bpf2bpf4.bpf.o`: the kernel loads the four programs.
///
/// The three global functions take their C prototypes, `int
/// subprog_tail_2(struct __sk_buff *skb)`, `int subprog_tail_1(struct
/// __sk_buff *skb)` and `int subprog_tail(struct __sk_buff *skb)`: the
/// context alone, the maps their own `ld_imm64` loads, the global `noise` a
/// `static mut` of the block, and the instructions past the tail call as the
/// C body spells them.
const _: () = {
    static NOP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 3, 0);

    static mut NOISE: i32 = 0;

    #[inline(never)]
    fn subprog_tail_2(skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        // SAFETY: the global `noise` the loader keeps in `.bss`.
        if unsafe { (&raw const NOISE).read() } != 0 {
            let nop_table = &raw const NOP_TABLE;
            let key: u32 = 0;
            bpf_map_lookup_elem(nop_table, ptr::from_ref(&key).cast());
        }
        let jmp_table = &raw const JMP_TABLE;
        bpf_tail_call(skb.cast::<u8>(), jmp_table, 2);
        low32(load32(skb.cast::<u8>(), 0))
            .wrapping_mul(3)
            .cast_signed()
    }

    #[inline(never)]
    fn subprog_tail_1(skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        let jmp_table = &raw const JMP_TABLE;
        bpf_tail_call(skb.cast::<u8>(), jmp_table, 1);
        low32(load32(skb.cast::<u8>(), 0))
            .wrapping_mul(2)
            .cast_signed()
    }

    #[inline(never)]
    fn subprog_tail(skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        let jmp_table = &raw const JMP_TABLE;
        bpf_tail_call(skb.cast::<u8>(), jmp_table, 0);
        low32(load32(skb.cast::<u8>(), 0)).cast_signed()
    }

    #[inline(never)]
    fn classifier_1(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        i64::from(subprog_tail_2(ptr::from_ref(skb))).cast_unsigned()
    }

    #[inline(never)]
    fn classifier_2(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        count: &mut i32,
    ) -> u64 {
        *count = count.wrapping_add(1);
        i64::from(subprog_tail_2(ptr::from_ref(skb))).cast_unsigned()
    }

    #[inline(never)]
    fn classifier_0(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        i64::from(subprog_tail_1(ptr::from_ref(skb))).cast_unsigned()
    }

    #[inline(never)]
    fn entry(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        i64::from(subprog_tail(ptr::from_ref(skb))).cast_unsigned()
    }

    holds!(
        classifier_1,
        classifier_2,
        => [LinuxSafe, XDP]
    );
    pending!(
        classifier_0,
        entry,
        => [LinuxSafe, XDP]
    );
};

/// `progs/tailcall_bpf2bpf6.c:14` to `:38`, `classifier_0` and `entry`:
/// `classifier_0` sets the global `done` to 1 and returns 0; the
/// `__noinline` `static` `subprog_tail` sets the `volatile int ret = 1`,
/// tail-calls the slot 0 of `jmp_table` and returns `ret`; `entry` keeps the
/// one byte of a zeroed `volatile char arr[1]` (`__sink`) and returns
/// `subprog_tail(skb)`. `prog_tests/tailcalls.c` (`tailcall_bpf2bpf_6`)
/// states `ASSERT_OK_PTR(obj, "open and load")` on
/// `tailcall_bpf2bpf6__open_and_load`: the kernel loads both programs.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn classifier_0(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        done: &mut i32,
    ) -> u64 {
        *done = 1;
        0
    }

    #[inline(never)]
    fn subprog_tail(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        landed: Option<u64>,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let ret: i32 = 1;
        bpf_tail_call(skb, &raw const JMP_TABLE, 0);
        if let Some(r0) = landed {
            return low32(r0).cast_signed();
        }
        ret
    }

    #[inline(never)]
    fn entry(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        landed: Option<u64>,
    ) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let arr = [0_u8; 1];
        let _sink = arr[0];
        i64::from(subprog_tail(skb.cast(), landed)).cast_unsigned()
    }

    holds!(classifier_0, entry => [LinuxSafe, XDP]);
};

/// `progs/tailcall_bpf2bpf_fentry.c:9` and `progs/tailcall_bpf2bpf_fexit.c:9`,
/// `fentry` and `fexit` on the local function `subprog_tail` of the `tc`
/// program `prog_tests/tailcalls.c` loads first, and
/// `progs/tailcall_bpf2bpf_hierarchy_fentry.c:22`, `fentry` on its `entry`:
/// the first two add 1 to the global `count` and return 0; the third keeps
/// `clobber_regs_stack()`, adds 1 to `count`, calls the `__noinline`
/// `static` `subprog_tail(ctx)` twice, which tail-calls the slot 0 of the
/// 1-slot `jmp_table` with the tracing context and returns 0 where the call
/// falls through (`barrier_var(ret)`), keeps both answers and returns 0.
/// `prog_tests/tailcalls.c` states `ASSERT_OK(err, "load fentry_obj")` and
/// `ASSERT_OK(err, "load fexit_obj")` on each load against its target: the
/// kernel loads the three programs.
const _: () = {
    #[inline(never)]
    fn fentry(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        count: &mut i32,
    ) -> u64 {
        let _ = context;
        *count = count.wrapping_add(1);
        0
    }

    #[inline(never)]
    fn fexit(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        count: &mut i32,
    ) -> u64 {
        let _ = context;
        *count = count.wrapping_add(1);
        0
    }

    holds!(fentry, fexit => [LinuxSafe, XDP]);
};

/// The `fentry` program of `progs/tailcall_bpf2bpf_hierarchy_fentry.c:22`,
/// which the block above names.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn subprog_tail(
        ctx: *const BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        landed: Option<u64>,
    ) -> i32 {
        let ret: i32 = 0;
        bpf_tail_call(ctx.cast(), &raw const JMP_TABLE, 0);
        if let Some(r0) = landed {
            return low32(r0).cast_signed();
        }
        ret
    }

    #[inline(never)]
    fn fentry(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        count: &mut i32,
        landed: Option<u64>,
    ) -> u64 {
        clobber_regs_stack();
        *count = count.wrapping_add(1);
        let _ret1 = subprog_tail(core::ptr::from_ref(context), landed);
        let _ret2 = subprog_tail(core::ptr::from_ref(context), landed);
        0
    }

    holds!(fentry => [LinuxSafe, XDP]);
};

/// `progs/tailcall_bpf2bpf_hierarchy1.c:22`, `entry`: the program sets `ret
/// = 1`, keeps `clobber_regs_stack()`, adds 1 to the global `count`, calls
/// the `__noinline` `static` `subprog_tail(skb)` twice, which tail-calls the
/// slot 0 of the 1-slot `jmp_table` and returns 0 where the call falls
/// through, keeps both answers and returns `ret`. `prog_tests/tailcalls.c`
/// (`tailcall_bpf2bpf_hierarchy_1` and the `fentry`, `fexit` and `entry`
/// rows of `test_tailcall_hierarchy_count`) states `ASSERT_OK(err, "load
/// obj")`: the kernel loads the program.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn subprog_tail(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        landed: Option<u64>,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let ret: i32 = 0;
        bpf_tail_call(skb, &raw const JMP_TABLE, 0);
        if let Some(r0) = landed {
            return low32(r0).cast_signed();
        }
        ret
    }

    #[inline(never)]
    fn entry(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        count: &mut i32,
        landed: Option<u64>,
    ) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let ret: i32 = 1;
        clobber_regs_stack();
        *count = count.wrapping_add(1);
        let _ret1 = subprog_tail(skb.cast(), landed);
        let _ret2 = subprog_tail(skb.cast(), landed);
        i64::from(ret).cast_unsigned()
    }

    holds!(entry => [LinuxSafe, XDP]);
};

/// `progs/tailcall_cgrp_storage_owner.c:19`, `prog_array_owner`;
/// `progs/tailcall_cgrp_storage.c:19` and `:32`, `caller_prog` and
/// `callee_prog`; `progs/tailcall_cgrp_storage_no_storage.c:13` and `:20`,
/// `caller_prog` and `leaf_prog`, `cgroup_skb/egress` programs. The owner
/// and `caller_prog` of `tailcall_cgrp_storage.c` store 1 into the `__u64`
/// `bpf_get_local_storage(&storage_map, 0)` answers (a per-CPU cgroup
/// storage) where it answers a value, tail-call the slot 0 of `prog_array`
/// and return 1; `callee_prog` stores 1 the same way and returns 1; the
/// `caller_prog` of the storage-free object tail-calls the slot 0 and returns
/// 1, and `leaf_prog` returns 1. The kernel fixes the attributes of a program
/// array at its first program (`bpf_check_tail_call` past the walk) and ends
/// the load of a program that tail-calls through it with another cgroup
/// storage, or with none where the owner holds one. `prog_tests/tailcalls.c`
/// states `ASSERT_OK_PTR(owner_skel, "owner_open_and_load")` on the owner;
/// `ASSERT_OK(err, "tailcall_cgrp_storage__load")` on `caller_prog` and
/// `callee_prog` sharing its `prog_array` and `storage_map`
/// (`tailcall_cgrp_storage`) and on `callee_prog` alone
/// (`tailcall_cgrp_storage_no_storage_bridge`); `ASSERT_OK_PTR(skel,
/// "tailcall_cgrp_storage_no_storage__open_and_load")` on the storage-free
/// object over its own `prog_array` (`tailcall_cgrp_storage_no_storage_leaf`);
/// and `ASSERT_ERR` on `caller_prog` of `tailcall_cgrp_storage.c` over the
/// owner's `prog_array` with its own storage
/// (`tailcall_cgrp_storage_diff_storage`) and on `caller_prog` of the
/// storage-free object over the owner's `prog_array`
/// (`tailcall_cgrp_storage_no_storage`,
/// `tailcall_cgrp_storage_no_storage_bridge`): the kernel loads the owner and
/// the four programs of the first settings and ends the three loads of the
/// other settings.
const _: () = {
    static STORAGE_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE, 16, 8, 0, 0);
    static PROG_ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn prog_array_owner(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
    ) -> u64 {
        let storage_map = &raw const STORAGE_MAP;
        let prog_array = &raw const PROG_ARRAY;
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let storage = bpf_get_local_storage(storage_map, 0);
        if !storage.is_null() {
            store64(storage, 0, 1);
        }
        bpf_tail_call(skb, prog_array, 0);
        1
    }

    holds!(prog_array_owner => [LinuxSafe, XDP]);
};

/// The programs of `progs/tailcall_cgrp_storage.c`, which the block above
/// names.
const _: () = {
    static STORAGE_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE, 16, 8, 0, 0);
    static PROG_ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn caller_prog(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
    ) -> u64 {
        let storage_map = &raw const STORAGE_MAP;
        let prog_array = &raw const PROG_ARRAY;
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let storage = bpf_get_local_storage(storage_map, 0);
        if !storage.is_null() {
            store64(storage, 0, 1);
        }
        bpf_tail_call(skb, prog_array, 0);
        1
    }

    #[inline(never)]
    fn callee_prog(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
    ) -> u64 {
        let storage_map = &raw const STORAGE_MAP;
        let storage = bpf_get_local_storage(storage_map, 0);
        if !storage.is_null() {
            store64(storage, 0, 1);
        }
        1
    }

    #[inline(never)]
    fn tailcall_cgrp_storage_diff_storage(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
    ) -> u64 {
        ended()
    }

    holds!(caller_prog, callee_prog => [LinuxSafe, XDP]);
    breaks!(tailcall_cgrp_storage_diff_storage => [LinuxSafe, XDP]);
};

/// The programs of `progs/tailcall_cgrp_storage_no_storage.c`, which the
/// block above names.
const _: () = {
    static PROG_ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn caller_prog(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
    ) -> u64 {
        let prog_array = &raw const PROG_ARRAY;
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        bpf_tail_call(skb, prog_array, 0);
        1
    }

    #[inline(never)]
    fn leaf_prog(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
    ) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let _ = skb;
        1
    }

    #[inline(never)]
    fn tailcall_cgrp_storage_no_storage(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn tailcall_cgrp_storage_no_storage_bridge(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
    ) -> u64 {
        ended()
    }

    holds!(caller_prog, leaf_prog => [LinuxSafe, XDP]);
    breaks!(
        tailcall_cgrp_storage_no_storage,
        tailcall_cgrp_storage_no_storage_bridge,
        => [LinuxSafe, XDP]
    );
};

/// `progs/tailcall_freplace.c:15`, `entry_freplace`: the `freplace` program,
/// which `prog_tests/tailcalls.c` targets at the global `subprog_tc` of
/// `progs/tc_bpf2bpf.c`, adds 1 to the global `count`, tail-calls the slot
/// 0 of the 1-slot `jmp_table` and returns `count`. `ASSERT_OK(err,
/// "tailcall_freplace__load")` in `tailcall_freplace` and
/// `tailcall_bpf2bpf_freplace`: the kernel loads the program.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn entry_freplace(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        count: &mut i32,
    ) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        *count = count.wrapping_add(1);
        bpf_tail_call(ptr::from_ref(skb).cast::<u8>(), jmp_table, 0);
        i64::from(*count).cast_unsigned()
    }

    holds!(entry_freplace => [LinuxSafe, XDP]);
};

/// `progs/tailcall_poke.c:15` to `:32`, `test`, `call1` and `call2`,
/// `fentry` programs on `bpf_fentry_test1`: `test` tail-calls the slot 0 of
/// the 1-slot `jmp_table` with the tracing context and returns 0, `call1`
/// and `call2` return 0. `prog_tests/tailcalls.c` (`tailcall_poke`) states
/// `ASSERT_OK_PTR(call, "tailcall_poke__open")` on
/// `tailcall_poke__open_and_load` (`call1`, `call2`) and `ASSERT_OK(err,
/// "tailcall_poke__load")` on each load of `test` alone over the pinned
/// `jmp_table`: the kernel loads the three programs.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn test(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        bpf_tail_call(core::ptr::from_ref(context).cast::<u8>(), jmp_table, 0);
        0
    }

    #[inline(never)]
    fn call1(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let _ = context;
        0
    }

    #[inline(never)]
    fn call2(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let _ = context;
        0
    }

    holds!(test, call1, call2 => [LinuxSafe, XDP]);
};

/// `progs/tailcall_sleepable.c:14` to `:41`, `uprobe_normal`,
/// `uprobe_sleepable_1` and `uprobe_sleepable_2`: the first two tail-call
/// the slot 0 of the 1-slot `jmp_table` and return 0; `uprobe_sleepable_2`
/// returns 0 where the upper half of `bpf_get_current_pid_tgid()` differs
/// from the global `my_pid`, and otherwise adds 1 to the global `executed`
/// and returns 0. `prog_tests/tailcalls.c` (`tailcall_sleepable`) states
/// `ASSERT_ERR(err, "tailcall_sleepable__load")` on `uprobe_normal` with
/// `uprobe_sleepable_1`: `uprobe_normal` fixes `jmp_table` to non-sleepable
/// programs and `bpf_check_tail_call` ends the sleepable
/// `uprobe_sleepable_1` past the walk (the row
/// `uprobe_sleepable_1_beside_uprobe_normal`); and `ASSERT_OK(err,
/// "tailcall_sleepable__load")` on `uprobe_sleepable_1` with
/// `uprobe_sleepable_2`: the kernel loads `uprobe_normal` and the two
/// sleepable programs of the second load and ends the first load of
/// `uprobe_sleepable_1`.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn uprobe_normal(context: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        let context = core::ptr::from_ref(context).cast::<u8>();
        bpf_tail_call(context, jmp_table, 0);
        0
    }

    #[inline(never)]
    fn uprobe_sleepable_1(context: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        sleepable();
        let jmp_table = &raw const JMP_TABLE;
        let context = core::ptr::from_ref(context).cast::<u8>();
        bpf_tail_call(context, jmp_table, 0);
        0
    }

    #[inline(never)]
    fn uprobe_sleepable_1_beside_uprobe_normal(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn uprobe_sleepable_2(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        pid_tgid: u64,
        my_pid: &i32,
        executed: &mut i32,
    ) -> u64 {
        sleepable();
        let pid = low32(pid_tgid >> 32).cast_signed();
        if pid != *my_pid {
            return 0;
        }
        *executed = executed.wrapping_add(1);
        0
    }

    holds!(
        uprobe_normal,
        uprobe_sleepable_1,
        uprobe_sleepable_2,
        => [LinuxSafe, XDP]
    );
    breaks!(uprobe_sleepable_1_beside_uprobe_normal => [LinuxSafe, XDP]);
};

/// `progs/lsm_tailcall.c:17` to `:34`, `lsm_file_permission_prog`,
/// `lsm_kernfs_init_security_prog` and `lsm_kernfs_init_security_entry`:
/// the first two return 0; the third tail-calls the slot 0 of the 1-slot
/// `jmp_table` with its context and returns 0. `prog_tests/test_lsm.c`
/// states `ASSERT_OK_PTR(skel, "lsm_tailcall__skel_load")` on
/// `lsm_tailcall__open_and_load`: the kernel loads the three programs.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn lsm_file_permission_prog(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FilePermission,
        >,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let _ = context;
        0
    }

    #[inline(never)]
    fn lsm_kernfs_init_security_prog(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::KernfsInitSecurity,
        >,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let _ = context;
        0
    }

    #[inline(never)]
    fn lsm_kernfs_init_security_entry(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::KernfsInitSecurity,
        >,
    ) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        let context = core::ptr::from_ref(context).cast::<u8>();
        bpf_tail_call(context, jmp_table, 0);
        0
    }

    holds!(
        lsm_file_permission_prog,
        lsm_kernfs_init_security_prog,
        lsm_kernfs_init_security_entry,
        => [LinuxSafe, XDP]
    );
};

/// `progs/epilogue_tailcall.c:12` to `:58`, `test_epilogue_subprog`,
/// `test_epilogue_tailcall` and `syscall_epilogue_tailcall`: the
/// `__noinline` `static` `subprog` adds 1 to `args->a` (the `int` at 0 of
/// `struct st_ops_args`) and returns it; `test_epilogue_subprog`, a
/// `struct_ops` program of `bpf_testmod_st_ops`, calls `subprog(args)` and
/// returns `args->a`; `test_epilogue_tailcall` tail-calls the slot 0 of
/// `epilogue_map`, which holds `test_epilogue_subprog`, and returns 0; the
/// `syscall` program returns `bpf_kfunc_st_ops_test_epilogue(args)`.
/// `prog_tests/pro_epilogue.c` states `ASSERT_OK_PTR(skel,
/// "epilogue_tailcall__open_and_load")`: the kernel loads the three
/// programs.
const _: () = {
    static EPILOGUE_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn subprog(args: *mut u8) -> i32 {
        store32(args, 0, u64::from(low32(load32(args, 0)).wrapping_add(1)));
        low32(load32(args, 0)).cast_signed()
    }

    #[inline(never)]
    fn test_epilogue_subprog(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let args: *mut u8 = trusted_argument::<kernel::StOpsArgs>(
            core::ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr()
        .cast_mut()
        .cast();
        subprog(args);
        u64::from(low32(load32(args, 0)))
    }

    #[inline(never)]
    fn test_epilogue_tailcall(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        let epilogue_map = &raw const EPILOGUE_MAP;
        bpf_tail_call(
            core::ptr::from_ref(context).cast::<u8>(),
            epilogue_map,
            0,
        );
        0
    }

    #[inline(never)]
    fn syscall_epilogue_tailcall(
        args: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        i64::from(
            low32(bpf_kfunc_st_ops_test_epilogue(
                ptr::from_mut(args).cast::<u8>(),
            ))
            .cast_signed(),
        )
        .cast_unsigned()
    }

    holds!(test_epilogue_tailcall => [LinuxSafe, XDP]);
    pending!(
        test_epilogue_subprog,
        syscall_epilogue_tailcall,
        => [LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:15474` to `:15596`, the programs of `tail_call_tests[]`,
/// which `prepare_tail_call_tests` creates through `bpf_prog_alloc` and
/// `bpf_prog_select_runtime` as `BPF_PROG_TYPE_SOCKET_FILTER` programs with
/// `bpf_check` uncalled, after it writes the address of the program table
/// `progs` into each `ld_imm64` of `TAIL_CALL_MARKER` (`progs`, an argument
/// of the body), the index of the target into each `w3 =
/// TAIL_CALL_MARKER` (the offset of the row, `TAIL_CALL_NULL` reading 10 and
/// `TAIL_CALL_INVALID` 11, with the `off` field cleared) and the address of a
/// kernel function into each `BPF_CALL_REL` (`BPF_EMIT_CALL`):
///
/// - `:15474`, "Tail call leaf" (`.result = 1`): `r0 = r1; r0 += 1; exit`
///   returns the context pointer moved by 1, a value the privileged loader
///   returns from a socket filter: the kernel and uBPF load it.
/// - `:15483`, `:15494` and `:15505`, "Tail call 2", "Tail call 3" and "Tail
///   call 4" (`.result = 3`, `6`, `10`): `r1 += 2` (`3`, `4`), the `ld_imm64`
///   of `progs` into `r2`, `w3 = 0` (`1`, `2`), then `BPF_JMP | BPF_TAIL_CALL`,
///   an opcode `bpf_opcode_in_insntable` leaves out (`unknown opcode f5`) and
///   uBPF `validate` ends (`unknown opcode 0xf5 at PC 4`).
/// - `:15516`, "Tail call load/store leaf" (`.result = 0`, `.stack_depth =
///   32`): two stores at `r3 - 8` and `r3 - 16` through the copy `r3 = r10`,
///   read back through `r10`: the kernel and uBPF load it.
/// - `:15534`, "Tail call load/store" (`.result = 0`, `.stack_depth = 16`): the
///   store of 3 at `r10 - 8`, `progs` into `r2` and `w3 = 4` before the tail
///   call opcode, which both checkers end.
/// - `:15547`, `:15583` and `:15596`, "Tail call error path, max count
///   reached", "Tail call error path, NULL target" and "Tail call error path,
///   index out of range" (`FLAG_NEED_STATE | FLAG_RESULT_IN_STATE`): `w2 =
///   *(u32 *)(r1 + 0)` loads `len` of the context, `r2 += 1`, and `*(u32 *)(r1
///   + 0) = w2` stores into `len`, which `sk_filter_is_valid_access` keeps
///   read-only for a socket filter (`invalid bpf_context access off=0 size=4`),
///   before the tail call opcode both checkers end.
/// - `:15560`, "Tail call count preserved across function calls" (`.stack_depth
///   = 8`): the same load, increment and store into `len` before the six
///   `BPF_CALL_REL` the table relocates into calls of kernel functions, which
///   uBPF `validate` ends as calls of unregistered helpers, and the tail call
///   opcode.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a
/// socket filter of the privileged loader and the verdict of uBPF `validate`:
/// the two leaves load, and every other program ends for both checkers.
const _: () = {
    #[inline(never)]
    fn tail_call_leaf(context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0 = ptr::from_ref(context).cast::<u8>();
        let r0 = r0.wrapping_add(1);
        address(r0)
    }

    #[inline(never)]
    fn tail_call_2(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        progs: u64,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let _r1 = r1.wrapping_add(2);
        let _r2 = progs;
        let _r3 = u64::from(0_u32);
        ended()
    }

    #[inline(never)]
    fn tail_call_3(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        progs: u64,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let _r1 = r1.wrapping_add(3);
        let _r2 = progs;
        let _r3 = u64::from(1_u32);
        ended()
    }

    #[inline(never)]
    fn tail_call_4(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        progs: u64,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let _r1 = r1.wrapping_add(4);
        let _r2 = progs;
        let _r3 = u64::from(2_u32);
        ended()
    }

    #[inline(never)]
    fn tail_call_load_store_leaf(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3 = r10;
        store64(r3, -8, r1);
        store64(r3, -16, r2);
        let mut r0 = load64(r10, -8);
        'insn10: {
            if r0 != r1 {
                break 'insn10;
            }
            r0 = load64(r10, -16);
            if r0 != r2 {
                break 'insn10;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn tail_call_load_store(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        progs: u64,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 3;
        store64(r10, -8, r0);
        let _r2 = progs;
        let _r3 = u64::from(4_u32);
        ended()
    }

    #[inline(never)]
    fn tail_call_error_path_max_count_reached(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let r2 = load32(r1, 0);
        let _r2 = r2.wrapping_add(1);
        ended()
    }

    #[inline(never)]
    fn tail_call_count_preserved_across_function_calls(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let r2 = load32(r1, 0);
        let _r2 = r2.wrapping_add(1);
        ended()
    }

    #[inline(never)]
    fn tail_call_error_path_null_target(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let r2 = load32(r1, 0);
        let _r2 = r2.wrapping_add(1);
        ended()
    }

    #[inline(never)]
    fn tail_call_error_path_index_out_of_range(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let r2 = load32(r1, 0);
        let _r2 = r2.wrapping_add(1);
        ended()
    }

    holds!(tail_call_load_store_leaf => [EBPF, LinuxSafe, XDP]);
    pending!(tail_call_leaf => [EBPF, LinuxSafe, XDP]);
    breaks!(
        tail_call_2,
        tail_call_3,
        tail_call_4,
        tail_call_load_store,
        tail_call_error_path_max_count_reached,
        tail_call_count_preserved_across_function_calls,
        tail_call_error_path_null_target,
        tail_call_error_path_index_out_of_range,
        => [EBPF, LinuxSafe, XDP]
    );
};
