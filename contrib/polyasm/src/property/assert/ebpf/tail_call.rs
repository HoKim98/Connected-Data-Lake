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
const _: () = {
    #[inline(never)]
    fn invalid_map_for_tail_call(_map_array: *const u8) -> u64 {
        let _r3: u64 = 0;
        ended()
    }

    breaks!(invalid_map_for_tail_call => [LinuxSafe, XDP]);
};

/// `progs/verifier_tailcall_jit.c:13` to `:104`: the local function `sub`
/// tail-calls slot 0 of `jmp_table` (`call 12`) with the context `main`
/// hands it and exits, and `main` calls `sub` and returns 0; the `__jited`
/// lines spell the tail call counter the x86-64 JIT keeps at `rbp[-8]` and
/// `rbp[-16]`. `SEC("tc") __success __arch_x86_64`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn sub(
        r1: *const u8,
        jmp_table: *const u8,
        landed: Option<u64>,
    ) -> Option<u64> {
        let r3: u64 = 0;
        bpf_tail_call(r1, jmp_table, low32(r3));
        landed
    }

    #[inline(never)]
    fn main(
        context: *const u8,
        jmp_table: *const u8,
        landed: Option<u64>,
    ) -> u64 {
        let _r0 = sub(context, jmp_table, landed);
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
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro fixed($($name:ident: $r3:expr => $r0:literal;)+) {
        $(
            #[inline(never)]
            fn $name(context: *const u8, map_prog1_socket: *const u8) -> u64 {
                let r3: u64 = $r3;
                bpf_tail_call(context, map_prog1_socket, low32(r3));
                $r0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro branch($($name:ident: $cb:literal, $other:literal, $taken:literal;)+) {
        $(
            #[inline(never)]
            fn $name(context: &mut [u8; 192], map_prog1_socket: *const u8) -> u64 {
                let mut r0: u64 = $cb;
                store8(context.as_mut_ptr(), 48, r0);
                r0 = load8(context.as_ptr(), 48);
                let r3: u64 = if r0 == 13 { $taken } else { $other };
                let r2 = map_prog1_socket;
                bpf_tail_call(context.as_ptr(), r2, low32(r3));
                1
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    fixed!(
        call_within_bounds_prog_once: 0 => 1;
        call_within_bounds_prog_loop: 1 => 1;
        call_within_bounds_no_prog: 3 => 1;
        call_within_bounds_key_2: 2 => 1;
        tail_call_out_of_bounds: 256 => 2;
        negative_index_to_tail_call: i64::from(-1_i32).cast_unsigned() => 2;
        _32bit_index_to_tail_call: 0x100000000 => 2;
    );

    branch!(
        _2_key_2_first_branch: 13, 2, 2;
        _2_key_2_second_branch: 14, 2, 2;
        _0_key_2_first_branch: 13, 0, 2;
        _0_key_2_second_branch: 14, 0, 2;
    );

    #[inline(never)]
    fn bounds_different_maps_first_branch(
        context: &mut [u8; 192],
        map_prog1_socket: *const u8,
        map_prog2_socket: *const u8,
    ) -> u64 {
        let mut r0: u64 = 13;
        store8(context.as_mut_ptr(), 48, r0);
        r0 = load8(context.as_ptr(), 48);
        let r3: u64 = 0;
        let r2 = if r0 == 13 {
            map_prog2_socket
        } else {
            map_prog1_socket
        };
        bpf_tail_call(context.as_ptr(), r2, low32(r3));
        1
    }

    #[inline(never)]
    fn bounds_different_maps_second_branch(
        context: &mut [u8; 192],
        map_prog1_socket: *const u8,
        map_prog2_socket: *const u8,
    ) -> u64 {
        let mut r0: u64 = 14;
        store8(context.as_mut_ptr(), 48, r0);
        r0 = load8(context.as_ptr(), 48);
        let r3: u64 = 0;
        let r2 = if r0 == 13 {
            map_prog2_socket
        } else {
            map_prog1_socket
        };
        bpf_tail_call(context.as_ptr(), r2, low32(r3));
        1
    }

    breaks!(
        bounds_different_maps_first_branch,
        bounds_different_maps_second_branch,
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
    #[inline(never)]
    fn subprog_tail0(
        skb: *const u8,
        jmp_table: *const u8,
        landed: Option<u64>,
    ) -> i32 {
        let ret: i32 = 0;
        bpf_tail_call(skb, jmp_table, 0);
        if let Some(r0) = landed {
            return low32(r0).cast_signed();
        }
        ret
    }

    #[inline(never)]
    fn subprog_tail1(
        skb: *const u8,
        jmp_table: *const u8,
        landed: Option<u64>,
    ) -> i32 {
        let ret: i32 = 0;
        bpf_tail_call(skb, jmp_table, 1);
        if let Some(r0) = landed {
            return low32(r0).cast_signed();
        }
        ret
    }

    #[inline(never)]
    fn tailcall_bpf2bpf_hierarchy_2(
        skb: *const u8,
        jmp_table: *const u8,
        count0: &i32,
        count1: &i32,
        landed: Option<u64>,
    ) -> u64 {
        let _ret: i32 = 0;
        clobber_regs_stack();
        let _ret1 = subprog_tail0(skb, jmp_table, landed);
        let _ret2 = subprog_tail1(skb, jmp_table, landed);
        i64::from((*count1 << 16) | *count0).cast_unsigned()
    }

    #[inline(never)]
    fn tailcall_bpf2bpf_hierarchy_3(
        skb: *const u8,
        jmp_table0: *const u8,
    ) -> u64 {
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
    #[inline(never)]
    fn subprog_tail0(
        skb: *const u8,
        jmp_table: *const u8,
        landed: Option<u64>,
    ) -> i32 {
        let ret: i32 = 0;
        bpf_tail_call(skb, jmp_table, 0);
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
    fn tailcall_callback_1(skb: *const u8) -> u64 {
        let mut skb = skb;
        clobber_regs_stack();
        bpf_loop(1, callback_loop, (&raw mut skb).cast(), 0);
        0
    }

    #[inline(never)]
    fn tailcall_callback_2(
        skb: *const u8,
        jmp_table: *const u8,
        landed: Option<u64>,
    ) -> u64 {
        clobber_regs_stack();
        let _ret = subprog_tail0(skb, jmp_table, landed);
        bpf_loop(1, callback_empty, ptr::null_mut(), 0);
        0
    }

    #[inline(never)]
    fn tailcall_callback_3(skb: *const u8) -> u64 {
        let mut skb = skb;
        bpf_loop(1, callback_tail, (&raw mut skb).cast(), 0);
        0
    }

    holds!(tailcall_callback_2 => [LinuxSafe, XDP]);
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
    fn reject_tail_call_spin_lock(lock: &mut [u8; 4]) -> u64 {
        bpf_spin_lock(lock.as_mut_ptr());
        ended();
        0
    }

    #[inline(never)]
    fn reject_tail_call_rcu_lock() -> u64 {
        bpf_rcu_read_lock();
        ended();
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn reject_tail_call_preempt_lock() -> u64 {
        bpf_preempt_disable();
        ended();
        bpf_preempt_enable();
        0
    }

    #[inline(never)]
    fn reject_tail_call_ref(local_type_id: u64) -> u64 {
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
