//! Precision: the scalars the kernel tracks exactly where a pointer, a size
//! or a return range reads them, backtracked through moves, negations, byte
//! swaps, frame spills, atomics, local calls, callbacks and tail calls, and
//! the paths the kernel walks apart where a null scalar and a non-null one
//! reach a pointer argument.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_precision.c`: `bpf_neg`, `bpf_end_to_le`, `bpf_end_to_be`,
//!   `bpf_end_bswap`, `bpf_load_acquire`, `bpf_store_release`,
//!   `state_loop_first_last_equal`, `bpf_cond_op_r10` with `__bpf_cond_op_r10`,
//!   `bpf_cond_op_not_r10`, `bpf_neg_2` to `bpf_neg_5`,
//!   `bpf_atomic_fetch_add_precision`, `bpf_atomic_xchg_precision`,
//!   `bpf_atomic_fetch_or_precision`, `bpf_atomic_fetch_and_precision`,
//!   `bpf_atomic_fetch_xor_precision`, `bpf_atomic_cmpxchg_precision`,
//!   `bpf_atomic_fetch_add_dual_precision`,
//!   `bpf_atomic_cmpxchg_dual_precision`, `bpf_atomic_fetch_add_map_precision`,
//!   `bpf_atomic_cmpxchg_map_precision`,
//!   `bpf_atomic_fetch_add_32bit_precision`,
//!   `bpf_atomic_cmpxchg_32bit_precision`, `null_mem_arg_zero_size`,
//!   `null_mem_arg_global_subprog` with `subprog_mem_arg`,
//!   `null_kfunc_arg_dynptr_slice`.
//! - `progs/verifier_subprog_precision.c`: `subprog_result_precise`,
//!   `fp_precise_subprog_result`, `sneaky_fp_precise_subprog_result`,
//!   `global_subprog_result_precise`, `callback_precise_return_fail`,
//!   `callback_result_precise`, `parent_callee_saved_reg_precise`,
//!   `parent_callee_saved_reg_precise_global`,
//!   `parent_callee_saved_reg_precise_with_callback`,
//!   `parent_stack_slot_precise`, `parent_stack_slot_precise_global`,
//!   `parent_stack_slot_precise_with_callback`, `subprog_arg_precise`,
//!   `subprog_spill_into_parent_stack_slot_precise`,
//!   `stack_slot_aliases_precision`, `subprog_result_tail_call`,
//!   `ld_abs_backtrack_both_paths`, with the local functions
//!   `identity_subprog`, `global_identity_subprog`, `callback_subprog`,
//!   `fp_leaking_subprog`, `sneaky_fp_leaking_subprog`, `loop_callback_bad`,
//!   `subprog_with_precise_arg`, `subprog_spill_reg_precise`,
//!   `identity_tail_call` and `ld_abs_subprog`.
//! - `progs/stack_arg_precision.c`: `stack_arg_precision_bpf2bpf` with
//!   `subprog_call_mem_kfunc` ("stack_arg: precision backtracking across
//!   bpf2bpf call for kfunc"), and `dummy_test` ("stack_arg_precision: not
//!   supported, dummy test"), the program a build without stack arguments loads
//!   in its place.
//! - `verifier/precise.c`: "precise: test 1", "precise: test 2", "precise:
//!   cross frame pruning", "precise: ST zero to stack insn is supported",
//!   "precise: STX insn causing spi > allocated_stack", "precise:
//!   mark_chain_precision for ARG_CONST_ALLOC_SIZE_OR_ZERO", "precise: program
//!   doesn't prematurely prune branches".
//!
//! A `raw_tp` program without a BTF target returns any value, and an
//! `lsm.s/socket_connect` program returns an error number, its low 32 bits
//! in `[-4095, 0]`.

use core::{
    convert::identity,
    mem::MaybeUninit,
    ptr,
    sync::atomic::{
        AtomicU32, AtomicU64,
        Ordering::{Acquire, Relaxed, Release, SeqCst},
    },
};

use super::*;

/// `progs/verifier_precision.c:17` to `:96`, `bpf_neg`, `bpf_end_to_le`,
/// `bpf_end_to_be` and `bpf_end_bswap`: `r2 = 8; r2 = -r2`, `r2 = 0; r2 =
/// le16 r2`, `r2 = 0; r2 = be16 r2` and `r2 = 0; r2 = bswap16 r2`, then `if
/// r2 != -8` (or `!= 0`) skips `r1 = r10; r1 += r2`, the addition that marks
/// `r2` precise, and the program returns 0. `SEC("?raw_tp") __success
/// __log_level(2)` with `__msg("mark_precise: frame0: regs=r2 stack= before
/// 1: (87) r2 = -r2")`, `(d4) r2 = le16 r2`, `(dc) r2 = be16 r2` and `(d7)
/// r2 = bswap16 r2`: the kernel loads the four programs.
const _: () = {
    #[inline(never)]
    fn bpf_neg(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let frame = [0_u8; 8];
        let r10 = frame.as_ptr().wrapping_add(8);
        let mut r2: u64 = 8;
        r2 = r2.wrapping_neg();
        if r2 == i64::from(-8_i32).cast_unsigned() {
            let mut r1 = r10;
            r1 = r1.wrapping_offset(r2.cast_signed() as isize);
            let _r1 = r1;
        }
        0
    }

    #[inline(never)]
    fn bpf_end_to_le(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let frame = [0_u8; 8];
        let r10 = frame.as_ptr().wrapping_add(8);
        let mut r2: u64 = 0;
        r2 = u64::from(low16(r2));
        if r2 == 0 {
            let mut r1 = r10;
            r1 = r1.wrapping_add(offset(r2));
            let _r1 = r1;
        }
        0
    }

    #[inline(never)]
    fn bpf_end_to_be(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let frame = [0_u8; 8];
        let r10 = frame.as_ptr().wrapping_add(8);
        let mut r2: u64 = 0;
        r2 = u64::from(low16(r2).swap_bytes());
        if r2 == 0 {
            let mut r1 = r10;
            r1 = r1.wrapping_add(offset(r2));
            let _r1 = r1;
        }
        0
    }

    #[inline(never)]
    fn bpf_end_bswap(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let frame = [0_u8; 8];
        let r10 = frame.as_ptr().wrapping_add(8);
        let mut r2: u64 = 0;
        r2 = u64::from(low16(r2).swap_bytes());
        if r2 == 0 {
            let mut r1 = r10;
            r1 = r1.wrapping_add(offset(r2));
            let _r1 = r1;
        }
        0
    }

    holds!(
        bpf_neg,
        bpf_end_to_le,
        bpf_end_to_be,
        bpf_end_bswap,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_precision.c:105` and `:127`, `bpf_load_acquire` and
/// `bpf_store_release`: `r1 = 8` stored at `r10 - 8` and read back through
/// `load_acquire((u64 *)(r10 - 8))` into `r2`, and stored through
/// `store_release((u64 *)(r10 - 8), r1)` and read back with a plain load
/// into `r1`; `r3 = r10; r3 += r2` (or `r2 = r10; r2 += r1`) marks the
/// loaded register precise. `SEC("?raw_tp") __success __log_level(2)` with
/// `__msg("mark_precise: frame0: regs= stack=-8 before 1: (7b) *(u64 *)(r10
/// -8) = r1")` and `__msg("mark_precise: frame0: regs= stack=-8 before 1:
/// (db) store_release((u64 *)(r10 -8), r1)")`: the kernel loads both
/// programs.
const _: () = {
    #[inline(never)]
    fn bpf_load_acquire(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let r1: u64 = 8;
        let slot = AtomicU64::new(r1);
        let r2 = slot.load(Acquire);
        let r10 = slot.as_ptr().cast::<u8>().wrapping_add(8);
        let mut r3 = r10;
        r3 = r3.wrapping_add(offset(r2));
        let _r3 = r3;
        0
    }

    #[inline(never)]
    fn bpf_store_release(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut r1: u64 = 8;
        let slot = AtomicU64::new(0);
        slot.store(r1, Release);
        r1 = slot.load(Relaxed);
        let r10 = slot.as_ptr().cast::<u8>().wrapping_add(8);
        let mut r2 = r10;
        r2 = r2.wrapping_add(offset(r1));
        let _r2 = r2;
        0
    }

    pending!(bpf_load_acquire, bpf_store_release => [LinuxSafe, XDP]);
};

/// `progs/verifier_precision.c:152`, `state_loop_first_last_equal`: `r0`
/// climbs by 2 from 0 until `if r0 >= 10` leaves the loop, a checkpoint
/// whose first and last instruction match. `SEC("?raw_tp") __success
/// __log_level(2)` with `__msg("mark_precise: frame0: last_idx 3 first_idx 3
/// subseq_idx -1")` and `__msg("3: R0=6")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn state_loop_first_last_equal(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut r0: u64 = 0;
        loop {
            r0 = r0.wrapping_add(1);
            r0 = r0.wrapping_add(1);
            if r0 >= 10 {
                break;
            }
        }
        r0
    }

    holds!(state_loop_first_last_equal => [LinuxSafe, XDP]);
};

/// `progs/verifier_precision.c:190` to `:236`, `bpf_cond_op_r10` and
/// `bpf_cond_op_not_r10`: the local function `__bpf_cond_op_r10` compares
/// `r2 = 2314885393468386424 ll` with `r10` (`if r2 <= r10 goto +3`), then
/// `r1` with `-1835016`, `r2` with 8 and `r3` with 0, each jump landing on
/// the next instruction, and exits; the main program sets `r3 = 0 ll`, calls
/// it and returns 0. The second program compares `r3 = r10` with the same
/// `r2` (`if r3 <= r2 goto +1`), then `r2` with 8 (`goto +2`), and returns 0
/// or `r0 = 2 ll`. `SEC("?raw_tp") __success __log_level(2)` with
/// `__msg("8: (bd) if r2 <= r10 goto pc+3")` and `__msg("4: (bd) if r3 <= r2
/// goto pc+1")`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn __bpf_cond_op_r10(r1: *const u8, r3: u64) {
        let frame = [0_u8; 0];
        let r10 = address(frame.as_ptr());
        let r2: u64 = 2314885393468386424;
        if r2 <= r10 {
            return;
        }
        'l9: {
            if address(r1) >= i64::from(-1835016_i32).cast_unsigned() {
                break 'l9;
            }
        }
        'l10: {
            if r2 <= 8 {
                break 'l10;
            }
        }
        'l11: {
            if r3 <= 0 {
                break 'l11;
            }
        }
    }

    #[inline(never)]
    fn bpf_cond_op_r10(
        context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r3: u64 = 0;
        __bpf_cond_op_r10(context, r3);
        0
    }

    #[inline(never)]
    fn bpf_cond_op_not_r10(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let frame = [0_u8; 0];
        let mut r0: u64 = 0;
        let r2: u64 = 2314885393468386424;
        let r3 = address(frame.as_ptr());
        'insn6: {
            if r3 <= r2 {
                break 'insn6;
            }
            if r2 <= 8 {
                return r0;
            }
        }
        r0 = 2;
        r0
    }

    pending!(
        bpf_cond_op_r10,
        bpf_cond_op_not_r10,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_precision.c:243` to `:310`, `bpf_neg_2` to `bpf_neg_5`:
/// an `lsm.s/socket_connect` program returns `w0 = -w0` on `r0 = 1`, `w0 =
/// -w0` on `r0 = 10000`, `r0 = -r0` on `r0 = 1` and `r0 = -r0` on `r0 =
/// 10000`, the hook bounding the low 32 bits to `[-4095, 0]`. `__success
/// __log_level(2)` with `__msg("1: (84) w0 = -w0                      ;
/// R0=0xffffffff")`, `__failure __msg("At program exit the register R0
/// has")`, `__success __log_level(2)` with `__msg("1: (87) r0 = -r0
/// ; R0=-1")` and `__failure __msg("At program exit the register R0 has")`:
/// the kernel loads the first and the third program and ends the other
/// two.
const _: () = {
    #[inline(never)]
    fn bpf_neg_2(
        _context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::SocketConnect,
        >,
    ) -> u64 {
        sleepable();
        let mut r0: u64 = 1;
        r0 = u64::from(low32(r0).wrapping_neg());
        bounded32(r0, -4095, 0)
    }

    #[inline(never)]
    fn bpf_neg_3(
        _context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::SocketConnect,
        >,
    ) -> u64 {
        sleepable();
        let mut r0: u64 = 10000;
        r0 = u64::from(low32(r0).wrapping_neg());
        bounded32(r0, -4095, 0)
    }

    #[inline(never)]
    fn bpf_neg_4(
        _context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::SocketConnect,
        >,
    ) -> u64 {
        sleepable();
        let mut r0: u64 = 1;
        r0 = r0.wrapping_neg();
        bounded32(r0, -4095, 0)
    }

    #[inline(never)]
    fn bpf_neg_5(
        _context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::SocketConnect,
        >,
    ) -> u64 {
        sleepable();
        let mut r0: u64 = 10000;
        r0 = r0.wrapping_neg();
        bounded32(r0, -4095, 0)
    }

    holds!(bpf_neg_2, bpf_neg_4 => [LinuxSafe, XDP]);
    breaks!(bpf_neg_3, bpf_neg_5 => [LinuxSafe, XDP]);
};

/// `progs/verifier_precision.c:313` to `:461`, the fetching atomics on the
/// frame: `r1 = 8` stored at `r10 - 8`, then `r2 = 0` and `r2 =
/// atomic_fetch_add(*(u64 *)(r10 - 8), r2)`, `atomic_xchg`,
/// `atomic_fetch_or`, `atomic_fetch_and` and `atomic_fetch_xor`, or `r0 =
/// 0; r2 = 0` and `r0 = atomic_cmpxchg(*(u64 *)(r10 - 8), r0, r2)`; `r3 =
/// r10; r3 += r2` (or `+= r0`) marks the fetched register precise.
/// `SEC("?raw_tp") __success __log_level(2)` with `__msg("mark_precise:
/// frame0: regs=r2 stack= before 3: (db) r2 = atomic64_fetch_add((u64
/// *)(r10 -8), r2)")` and the matching lines of the other five: the kernel
/// loads the six programs, the precision of the fetched register reaching
/// the slot.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_fetch_add_precision(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let r1: u64 = 8;
        let slot = AtomicU64::new(r1);
        let mut r2: u64 = 0;
        r2 = slot.fetch_add(r2, SeqCst);
        let r10 = slot.as_ptr().cast::<u8>().wrapping_add(8);
        let mut r3 = r10;
        r3 = r3.wrapping_add(offset(r2));
        let _r3 = r3;
        0
    }

    #[inline(never)]
    fn bpf_atomic_xchg_precision(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let r1: u64 = 8;
        let slot = AtomicU64::new(r1);
        let mut r2: u64 = 0;
        r2 = slot.swap(r2, SeqCst);
        let r10 = slot.as_ptr().cast::<u8>().wrapping_add(8);
        let mut r3 = r10;
        r3 = r3.wrapping_add(offset(r2));
        let _r3 = r3;
        0
    }

    #[inline(never)]
    fn bpf_atomic_fetch_or_precision(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let r1: u64 = 8;
        let slot = AtomicU64::new(r1);
        let mut r2: u64 = 0;
        r2 = slot.fetch_or(r2, SeqCst);
        let r10 = slot.as_ptr().cast::<u8>().wrapping_add(8);
        let mut r3 = r10;
        r3 = r3.wrapping_add(offset(r2));
        let _r3 = r3;
        0
    }

    #[inline(never)]
    fn bpf_atomic_fetch_and_precision(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let r1: u64 = 8;
        let slot = AtomicU64::new(r1);
        let mut r2: u64 = 0;
        r2 = slot.fetch_and(r2, SeqCst);
        let r10 = slot.as_ptr().cast::<u8>().wrapping_add(8);
        let mut r3 = r10;
        r3 = r3.wrapping_add(offset(r2));
        let _r3 = r3;
        0
    }

    #[inline(never)]
    fn bpf_atomic_fetch_xor_precision(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let r1: u64 = 8;
        let slot = AtomicU64::new(r1);
        let mut r2: u64 = 0;
        r2 = slot.fetch_xor(r2, SeqCst);
        let r10 = slot.as_ptr().cast::<u8>().wrapping_add(8);
        let mut r3 = r10;
        r3 = r3.wrapping_add(offset(r2));
        let _r3 = r3;
        0
    }

    #[inline(never)]
    fn bpf_atomic_cmpxchg_precision(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let r1: u64 = 8;
        let slot = AtomicU64::new(r1);
        let mut r0: u64 = 0;
        let r2: u64 = 0;
        r0 = slot
            .compare_exchange(r0, r2, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        let r10 = slot.as_ptr().cast::<u8>().wrapping_add(8);
        let mut r3 = r10;
        r3 = r3.wrapping_add(offset(r0));
        let _r3 = r3;
        0
    }

    pending!(
        bpf_atomic_fetch_add_precision,
        bpf_atomic_xchg_precision,
        bpf_atomic_fetch_or_precision,
        bpf_atomic_fetch_and_precision,
        bpf_atomic_fetch_xor_precision,
        bpf_atomic_cmpxchg_precision,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_precision.c:465` and `:493`,
/// `bpf_atomic_fetch_add_dual_precision` and
/// `bpf_atomic_cmpxchg_dual_precision`: past the fetching atomic on `r10 -
/// 8` (`fetch_add` of 0, or `cmpxchg` of `r0 = 8` with `r2 = 0`), `r3`
/// reloads the slot, `r4` adds the fetched register and `r3`, `r4 &= 7` and
/// `r5 = r10; r5 += r4` marks both precise. `SEC("?raw_tp") __success
/// __log_level(2)` with `__msg("mark_precise: frame0: regs=r2,r3 stack=
/// before 4: (79) r3 = *(u64 *)(r10 -8)")` and `__msg("mark_precise:
/// frame0: regs=r0,r3 stack= before 5: (79) r3 = *(u64 *)(r10 -8)")`: the
/// kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_fetch_add_dual_precision(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let r1: u64 = 8;
        let slot = AtomicU64::new(r1);
        let mut r2: u64 = 0;
        r2 = slot.fetch_add(r2, SeqCst);
        let r3 = slot.load(Relaxed);
        let mut r4 = r2;
        r4 = r4.wrapping_add(r3);
        r4 &= 7;
        let r10 = slot.as_ptr().cast::<u8>().wrapping_add(8);
        let mut r5 = r10;
        r5 = r5.wrapping_add(offset(r4));
        let _r5 = r5;
        0
    }

    #[inline(never)]
    fn bpf_atomic_cmpxchg_dual_precision(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let r1: u64 = 8;
        let slot = AtomicU64::new(r1);
        let mut r0: u64 = 8;
        let r2: u64 = 0;
        r0 = slot
            .compare_exchange(r0, r2, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        let r3 = slot.load(Relaxed);
        let mut r4 = r0;
        r4 = r4.wrapping_add(r3);
        r4 &= 7;
        let r10 = slot.as_ptr().cast::<u8>().wrapping_add(8);
        let mut r5 = r10;
        r5 = r5.wrapping_add(offset(r4));
        let _r5 = r5;
        0
    }

    holds!(bpf_atomic_fetch_add_dual_precision => [LinuxSafe, XDP]);
    holds!(bpf_atomic_cmpxchg_dual_precision => [LinuxSafe, XDP]);
};

/// `progs/verifier_precision.c:523` to `:645`, the fetching atomics on a map
/// value: the program looks up key 0 of `precision_map` (an array of one
/// `__u64`) and, past the null check, answers `r1 =
/// atomic_fetch_add(*(u64 *)(r0 + 0), r1)` on `r1 = 0`, `r0 =
/// atomic_cmpxchg(*(u64 *)(r6 + 0), r0, r1)` on `r6 = r0; r0 = 0; r1 = 0`,
/// and the 32-bit forms of both; the answer `&= 7` moves `r2 = r10`.
/// `SEC("?raw_tp") __success __log_level(2)` with `__msg("mark_precise:
/// frame0: regs=r1 stack= before 9: (db) r1 = atomic64_fetch_add((u64
/// *)(r0 +0), r1)")`, the matching `cmpxchg` and 32-bit lines, and
/// `__not_msg("falling back to forcing all scalars precise")`: the kernel
/// loads the four programs.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_fetch_add_map_precision(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let frame = [0_u8; 8];
        let r10 = frame.as_ptr().wrapping_add(8);
        let Some(r0) = value else {
            return 0;
        };
        let mut r1: u64 = 0;
        // SAFETY: `r0` names the 8 bytes of the `__u64` value the lookup
        // answers.
        r1 = unsafe { AtomicU64::from_ptr(r0.as_mut_ptr().cast::<u64>()) }
            .fetch_add(r1, SeqCst);
        r1 &= 7;
        let mut r2 = r10;
        r2 = r2.wrapping_add(offset(r1));
        let _r2 = r2;
        0
    }

    #[inline(never)]
    fn bpf_atomic_cmpxchg_map_precision(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let frame = [0_u8; 8];
        let r10 = frame.as_ptr().wrapping_add(8);
        let Some(r0) = value else {
            return 0;
        };
        let r6 = r0.as_mut_ptr();
        let mut r0: u64 = 0;
        let r1: u64 = 0;
        // SAFETY: `r6` names the 8 bytes of the `__u64` value the lookup
        // answers.
        r0 = unsafe { AtomicU64::from_ptr(r6.cast::<u64>()) }
            .compare_exchange(r0, r1, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        r0 &= 7;
        let mut r2 = r10;
        r2 = r2.wrapping_add(offset(r0));
        let _r2 = r2;
        0
    }

    #[inline(never)]
    fn bpf_atomic_fetch_add_32bit_precision(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let frame = [0_u8; 8];
        let r10 = frame.as_ptr().wrapping_add(8);
        let Some(r0) = value else {
            return 0;
        };
        let mut r1: u64 = 0;
        // SAFETY: `r0` names the first 4 bytes of the `__u64` value the
        // lookup answers.
        r1 = u64::from(
            unsafe { AtomicU32::from_ptr(r0.as_mut_ptr().cast::<u32>()) }
                .fetch_add(low32(r1), SeqCst),
        );
        r1 &= 7;
        let mut r2 = r10;
        r2 = r2.wrapping_add(offset(r1));
        let _r2 = r2;
        0
    }

    #[inline(never)]
    fn bpf_atomic_cmpxchg_32bit_precision(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let frame = [0_u8; 8];
        let r10 = frame.as_ptr().wrapping_add(8);
        let Some(r0) = value else {
            return 0;
        };
        let r6 = r0.as_mut_ptr();
        let mut r0: u64 = 0;
        let r1: u64 = 0;
        // SAFETY: `r6` names the first 4 bytes of the `__u64` value the
        // lookup answers.
        r0 = u64::from(
            unsafe { AtomicU32::from_ptr(r6.cast::<u32>()) }
                .compare_exchange(low32(r0), low32(r1), SeqCst, SeqCst)
                .unwrap_or_else(identity),
        );
        r0 &= 7;
        let mut r2 = r10;
        r2 = r2.wrapping_add(offset(r0));
        let _r2 = r2;
        0
    }

    holds!(
        bpf_atomic_fetch_add_map_precision,
        bpf_atomic_fetch_add_32bit_precision,
        => [LinuxSafe, XDP]
    );
    holds!(
        bpf_atomic_cmpxchg_map_precision,
        bpf_atomic_cmpxchg_32bit_precision,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_precision.c:653` to `:735`, `null_mem_arg_zero_size`,
/// `null_mem_arg_global_subprog` and `null_kfunc_arg_dynptr_slice`: `r1 =
/// 42`, or `r1 = 0` where `bpf_get_prandom_u32() <= 42`, hands `r1` to
/// `bpf_csum_diff(r1, 0, 0, 0, 0)`, whose `from` admits null and memory
/// alone, and to the global `subprog_mem_arg(int *p)`, which answers `*p`
/// past `if (p)`; and `r3 = 42` or `r3 = 0` hands `r3` as `buffer__opt` to
/// `bpf_dynptr_slice(&ptr, 0, r3, 8)` on a dynptr over the packet.
/// `SEC("?tc") __flag(BPF_F_TEST_STATE_FREQ) __failure __msg("R1
/// type=scalar expected=fp")`, `SEC("?raw_tp")` with the same verdict, and
/// `SEC("?tc") __failure __msg("R3 type=scalar expected=fp")`: the kernel
/// ends the three loads on the path of 42, which the checkpoint of the path
/// of 0 leaves unpruned.
const _: () = {
    #[inline(never)]
    fn null_mem_arg_zero_size(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        random: u64,
    ) -> u64 {
        let r0 = random;
        let mut r1: u64 = 42;
        if r0 <= 42 {
            r1 = 0;
        }
        let from = ptr::with_exposed_provenance(offset(r1));
        bpf_csum_diff(from, 0, ptr::null(), 0, 0);
        0
    }

    #[inline(never)]
    fn subprog_mem_arg(p: *const i32) -> i32 {
        global();
        if !p.is_null() {
            // SAFETY: the kernel takes a non-null `p` as the 4 readable
            // bytes of an `int`.
            return unsafe { p.read_unaligned() };
        }
        0
    }

    #[inline(never)]
    fn null_mem_arg_global_subprog(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        random: u64,
    ) -> u64 {
        let r0 = random;
        let mut r1: u64 = 42;
        if r0 <= 42 {
            r1 = 0;
        }
        subprog_mem_arg(ptr::with_exposed_provenance(offset(r1)));
        0
    }

    #[inline(never)]
    fn null_kfunc_arg_dynptr_slice(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        random: u64,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut dynptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb, 0, dynptr.as_mut_ptr().cast());
        let r0 = random;
        let mut r3: u64 = 42;
        if r0 <= 42 {
            r3 = 0;
        }
        let r1 = dynptr.as_ptr().cast::<u8>();
        let r2: u64 = 0;
        let r4: u64 = 8;
        bpf_dynptr_slice(
            r1,
            r2,
            ptr::with_exposed_provenance_mut(offset(r3)),
            r4,
        );
        0
    }

    breaks!(
        null_mem_arg_zero_size,
        null_mem_arg_global_subprog,
        null_kfunc_arg_dynptr_slice,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_subprog_precision.c:13` to `:164`, `identity_subprog`,
/// `global_identity_subprog`, `fp_leaking_subprog` and
/// `sneaky_fp_leaking_subprog` with `subprog_result_precise`,
/// `fp_precise_subprog_result`, `sneaky_fp_precise_subprog_result` and
/// `global_subprog_result_precise`: `r6 = 3` passes through `r1` into the
/// static identity function and back as `r0`; `r0 = (s8)r10` (or `r1 = r10;
/// r0 = (s8)r1`) comes back and `r0 &= 3`; and `r6 = 3` passes into the
/// global identity function, whose answer the program clamps to
/// `vals_arr_sz - 1` past `if r0 < vals_arr_sz` (4). Each program then
/// takes `r0 *= 4` as the offset of a 4-byte load from `vals`, the 16 bytes
/// of `int vals[] = {1, 2, 3, 4}` in `.data.vals`. `SEC("?raw_tp")
/// __success __log_level(2)` with `__msg("mark_precise: frame1: regs=r1
/// stack= before 4: (85) call pc+5")`, `__msg("mark_precise: frame1: regs=r0
/// stack= before 9: (bf) r0 = (s8)r10")`, `__msg("mark_precise: frame1:
/// regs=r1 stack= before 9: (bf) r1 = r10")` and `__msg("mark_precise:
/// frame0: regs=r0 stack= before 4: (85) call pc+7")`: the kernel loads the
/// four programs.
const _: () = {
    #[inline(never)]
    fn identity_subprog(r1: u64) -> u64 {
        r1
    }

    #[inline(never)]
    fn global_identity_subprog(x: u64) -> u64 {
        global();
        x
    }

    #[inline(never)]
    fn fp_leaking_subprog() -> u64 {
        let frame = [0_u8; 0];
        let r10 = address(frame.as_ptr());
        i64::from(low8(r10).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn sneaky_fp_leaking_subprog() -> u64 {
        let frame = [0_u8; 0];
        let r1 = address(frame.as_ptr());
        i64::from(low8(r1).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn subprog_result_precise(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        vals: &[u8; 16],
    ) -> u64 {
        let r6: u64 = 3;
        let r1 = r6;
        let mut r0 = identity_subprog(r1);
        r0 = r0.wrapping_mul(4);
        let mut r1 = vals.as_ptr();
        r1 = r1.wrapping_add(offset(r0));
        load32(r1, 0)
    }

    #[inline(never)]
    fn fp_precise_subprog_result(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        vals: &[u8; 16],
    ) -> u64 {
        let mut r0 = fp_leaking_subprog();
        r0 &= 3;
        r0 = r0.wrapping_mul(4);
        let mut r1 = vals.as_ptr();
        r1 = r1.wrapping_add(offset(r0));
        load32(r1, 0)
    }

    #[inline(never)]
    fn sneaky_fp_precise_subprog_result(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        vals: &[u8; 16],
    ) -> u64 {
        let mut r0 = sneaky_fp_leaking_subprog();
        r0 &= 3;
        r0 = r0.wrapping_mul(4);
        let mut r1 = vals.as_ptr();
        r1 = r1.wrapping_add(offset(r0));
        load32(r1, 0)
    }

    #[inline(never)]
    fn global_subprog_result_precise(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        vals: &[u8; 16],
    ) -> u64 {
        let r6: u64 = 3;
        let r1 = r6;
        let mut r0 = global_identity_subprog(r1);
        if r0 >= 4 {
            r0 = 4 - 1;
        }
        r0 = r0.wrapping_mul(4);
        let mut r1 = vals.as_ptr();
        r1 = r1.wrapping_add(offset(r0));
        load32(r1, 0)
    }

    holds!(
        subprog_result_precise,
        global_subprog_result_precise,
        => [LinuxSafe, XDP]
    );
    pending!(
        fp_precise_subprog_result,
        sneaky_fp_precise_subprog_result,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_subprog_precision.c:205` to `:325`, `loop_callback_bad`
/// with `callback_precise_return_fail`, and `callback_subprog` with
/// `callback_result_precise`: a `bpf_loop(1, ...)` callback answers
/// `bpf_get_prandom_u32()` where it lies above 1000 (signed) and 0
/// otherwise; and `bpf_loop(r6 = 3, callback_subprog, 0, 0)`, whose callback
/// answers 0, hands its answer to `r6`, which exits past `if r6 > 3` and
/// otherwise takes `r6 *= 4` as the offset of a 4-byte load from `vals`.
/// `__failure __log_level(2) __flag(BPF_F_TEST_STATE_FREQ)` with
/// `__msg("At callback return the register R0 has smin=1001 should have
/// been in [0, 1]")`, and `__success __log_level(2)` with `__msg("frame 0:
/// propagating r1,r3,r4")` and `__msg("from 18 to 9: safe")`: the kernel
/// ends the first load and loads the second.
const _: () = {
    #[inline(never)]
    extern "C" fn loop_callback_bad(_index: u64, _ctx: *mut u8) -> i64 {
        let mut r0 = bpf_get_prandom_u32();
        'l1: {
            if r0.cast_signed() > 1000 {
                break 'l1;
            }
            r0 = 0;
        }
        bounded(r0, 0, 1).cast_signed()
    }

    #[inline(never)]
    fn callback_precise_return_fail(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let r1: u64 = 1;
        let r3 = ptr::null_mut();
        let r4: u64 = 0;
        bpf_loop(u64::from(low32(r1)), loop_callback_bad, r3, r4);
        0
    }

    #[inline(never)]
    extern "C" fn callback_subprog(_index: u64, _ctx: *mut u8) -> i64 {
        let r0: u64 = 0;
        bounded(r0, 0, 1).cast_signed()
    }

    #[inline(never)]
    fn callback_result_precise(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        vals: &[u8; 16],
    ) -> u64 {
        let r6: u64 = 3;
        let r1 = r6;
        let r3 = ptr::null_mut();
        let r4: u64 = 0;
        let mut r0 = bpf_loop(u64::from(low32(r1)), callback_subprog, r3, r4);
        let mut r6 = r0;
        if r6 > 3 {
            return r0;
        }
        r6 = r6.wrapping_mul(4);
        let mut r1 = vals.as_ptr();
        r1 = r1.wrapping_add(offset(r6));
        r0 = load32(r1, 0);
        r0
    }

    breaks!(callback_precise_return_fail => [LinuxSafe, XDP]);
    pending!(callback_result_precise => [LinuxSafe, XDP]);
};

/// `progs/verifier_subprog_precision.c:327` to `:625`, the callee-saved
/// registers and frame slots across a call: `r6 = 3` (also spilled at `r10 -
/// 8` and reloaded past the call in the `parent_stack_slot_precise`
/// programs) survives a call of `identity_subprog(0)`, of
/// `global_identity_subprog(0)` and of `bpf_loop(1, callback_subprog, 0,
/// 0)` (`bpf_loop(r6, ...)` for the slot), and `r6 *= 4` is the offset of a
/// 4-byte load from `vals`. `SEC("?raw_tp") __success __log_level(2)` with
/// `__msg("mark_precise: frame0: regs=r6 stack= before 2: (b7) r6 = 3")`,
/// `__msg("frame 0: propagating r1,r3,r4,r6")`, `__msg("mark_precise:
/// frame0: regs= stack=-8 before 3: (7b) *(u64 *)(r10 -8) = r6")` and
/// `__msg("frame 0: propagating r1,r3,r4,fp-8")`: the kernel loads the six
/// programs.
const _: () = {
    #[inline(never)]
    fn identity_subprog(r1: u64) -> u64 {
        r1
    }

    #[inline(never)]
    fn global_identity_subprog(x: u64) -> u64 {
        global();
        x
    }

    #[inline(never)]
    extern "C" fn callback_subprog(_index: u64, _ctx: *mut u8) -> i64 {
        let r0: u64 = 0;
        bounded(r0, 0, 1).cast_signed()
    }

    #[inline(never)]
    fn parent_callee_saved_reg_precise(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        vals: &[u8; 16],
    ) -> u64 {
        let mut r6: u64 = 3;
        let r1: u64 = 0;
        identity_subprog(r1);
        r6 = r6.wrapping_mul(4);
        let mut r1 = vals.as_ptr();
        r1 = r1.wrapping_add(offset(r6));
        load32(r1, 0)
    }

    #[inline(never)]
    fn parent_callee_saved_reg_precise_global(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        vals: &[u8; 16],
    ) -> u64 {
        let mut r6: u64 = 3;
        let r1: u64 = 0;
        global_identity_subprog(r1);
        r6 = r6.wrapping_mul(4);
        let mut r1 = vals.as_ptr();
        r1 = r1.wrapping_add(offset(r6));
        load32(r1, 0)
    }

    #[inline(never)]
    fn parent_callee_saved_reg_precise_with_callback(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        vals: &[u8; 16],
    ) -> u64 {
        let mut r6: u64 = 3;
        let r1: u64 = 1;
        let r3 = ptr::null_mut();
        let r4: u64 = 0;
        bpf_loop(u64::from(low32(r1)), callback_subprog, r3, r4);
        r6 = r6.wrapping_mul(4);
        let mut r1 = vals.as_ptr();
        r1 = r1.wrapping_add(offset(r6));
        load32(r1, 0)
    }

    #[inline(never)]
    fn parent_stack_slot_precise(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        vals: &[u8; 16],
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r6: u64 = 3;
        store64(r10, -8, r6);
        let r1: u64 = 0;
        identity_subprog(r1);
        let mut r6 = load64(r10, -8);
        r6 = r6.wrapping_mul(4);
        let mut r1 = vals.as_ptr();
        r1 = r1.wrapping_add(offset(r6));
        load32(r1, 0)
    }

    #[inline(never)]
    fn parent_stack_slot_precise_global(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        vals: &[u8; 16],
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r6: u64 = 3;
        store64(r10, -8, r6);
        let r1: u64 = 0;
        global_identity_subprog(r1);
        let mut r6 = load64(r10, -8);
        r6 = r6.wrapping_mul(4);
        let mut r1 = vals.as_ptr();
        r1 = r1.wrapping_add(offset(r6));
        load32(r1, 0)
    }

    #[inline(never)]
    fn parent_stack_slot_precise_with_callback(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        vals: &[u8; 16],
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r6: u64 = 3;
        store64(r10, -8, r6);
        let r1 = r6;
        let r3 = ptr::null_mut();
        let r4: u64 = 0;
        bpf_loop(u64::from(low32(r1)), callback_subprog, r3, r4);
        let mut r6 = load64(r10, -8);
        r6 = r6.wrapping_mul(4);
        let mut r1 = vals.as_ptr();
        r1 = r1.wrapping_add(offset(r6));
        load32(r1, 0)
    }

    holds!(
        parent_callee_saved_reg_precise,
        parent_callee_saved_reg_precise_global,
        => [LinuxSafe, XDP]
    );
    pending!(
        parent_callee_saved_reg_precise_with_callback,
        parent_stack_slot_precise,
        parent_stack_slot_precise_global,
        parent_stack_slot_precise_with_callback,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_subprog_precision.c:621` to `:806`,
/// `subprog_with_precise_arg` with `subprog_arg_precise`,
/// `subprog_spill_reg_precise` with
/// `subprog_spill_into_parent_stack_slot_precise`, and
/// `stack_slot_aliases_precision`: `r6 = 3` passes into a static function
/// that answers `vals[x]` (`r1 <<= 2` as the offset of a 4-byte load,
/// sign-extended into the `__u64` answer), and the program returns `r0 +=
/// r6`; `r6 = 1` passes with `r1 = r10 - 8` into a static function that
/// spills `r2` into the slot of the caller and into its own `r10 - 16` and
/// answers the sum of both reloads, and `r7` reloads the slot of the caller
/// as `r7 *= 4`, the offset of a 4-byte load from `vals`; and the answer of
/// `identity_subprog(r6 = 1)` travels through `r10 - 16` by `r10`, `r7 =
/// r10 - 8` and `r8 = r10 - 32` (`*(u64 *)(r7 - 8)` and `*(u64 *)(r8 +
/// 16)`) and comes back as `r0 *= 4`, the offset of the same load.
/// `SEC("?raw_tp") __success __log_level(2)` with `__msg("mark_precise:
/// frame1: regs=r1 stack= before 2: (85) call pc+2")`, `__msg("mark_precise:
/// frame0: parent state regs= stack=-8:
/// R8=map_value(map=.data.vals,ks=4,vs=16) R10=fp0 fp-8=P1")` and
/// `__msg("mark_precise: frame0: regs= stack=-16 before 13: (7b) *(u64 *)(r7
/// -8) = r0")`: the kernel loads the three programs.
const _: () = {
    #[inline(never)]
    fn identity_subprog(r1: u64) -> u64 {
        r1
    }

    #[inline(never)]
    fn subprog_with_precise_arg(mut r1: u64, vals: &[u8; 16]) -> u64 {
        r1 <<= 2;
        let mut r2 = vals.as_ptr();
        r2 = r2.wrapping_add(offset(r1));
        i64::from(low32(load32(r2, 0)).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn subprog_arg_precise(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        vals: &[u8; 16],
    ) -> u64 {
        let r6: u64 = 3;
        let r1 = r6;
        let mut r0 = subprog_with_precise_arg(r1, vals);
        r0 = r0.wrapping_add(r6);
        r0
    }

    #[inline(never)]
    fn subprog_spill_reg_precise(r1: *mut u8, r2: u64) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        store64(r1, 0, r2);
        store64(r10, -16, r2);
        let mut r0 = load64(r10, -16);
        let r2 = load64(r1, 0);
        r0 = r0.wrapping_add(r2);
        r0
    }

    #[inline(never)]
    fn subprog_spill_into_parent_stack_slot_precise(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        vals: &[u8; 16],
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r6: u64 = 1;
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let r2 = r6;
        subprog_spill_reg_precise(r1, r2);
        let mut r7 = load64(r10, -8);
        r7 = r7.wrapping_mul(4);
        let mut r1 = vals.as_ptr();
        r1 = r1.wrapping_add(offset(r7));
        load32(r1, 0)
    }

    #[inline(never)]
    fn stack_slot_aliases_precision(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        vals: &[u8; 16],
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        let r6: u64 = 1;
        let r1 = r6;
        let mut r0 = identity_subprog(r1);
        let mut r7 = r10;
        r7 = r7.wrapping_offset(-8);
        let mut r8 = r10;
        r8 = r8.wrapping_offset(-32);
        store64(r10, -16, r0);
        r0 = load64(r7, -8);
        store64(r8, 16, r0);
        r0 = load64(r8, 16);
        store64(r7, -8, r0);
        r0 = load64(r10, -16);
        r0 = r0.wrapping_mul(4);
        let mut r1 = vals.as_ptr();
        r1 = r1.wrapping_add(offset(r0));
        load32(r1, 0)
    }

    holds!(subprog_arg_precise => [LinuxSafe, XDP]);
    pending!(
        subprog_spill_into_parent_stack_slot_precise,
        stack_slot_aliases_precision,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_subprog_precision.c:808` to `:841`, `identity_tail_call`
/// with `subprog_result_tail_call`: a static function keeps `r6 = r2`,
/// tail-calls slot 0 of `map_array` (a program array of one slot) and
/// answers `r6`; the main program passes `r2 = 3` and takes the answer as
/// `r0 *= 4`, the offset of a 4-byte load from `vals`. `SEC("?raw_tp")
/// __failure __log_level(2)` with `__msg("to caller at 4:")`,
/// `__msg("R0=scalar() R6=map_value(map=.data.vals,ks=4,vs=16) R10=fp0")`
/// and `__msg("math between map_value pointer and register with unbounded
/// min value is not allowed")`: the kernel walks the tail call as a return
/// of an unknown number from the static function and ends the load.
const _: () = {
    static MAP_ARRAY: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn identity_tail_call(
        r1: *const BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        r2: u64,
        landed: Option<u64>,
    ) -> u64 {
        let r6 = r2;
        let r3: u64 = 0;
        bpf_tail_call(r1.cast(), &raw const MAP_ARRAY, u64::from(low32(r3)));
        if let Some(r0) = landed {
            return r0;
        }
        r6
    }

    #[inline(never)]
    fn subprog_result_tail_call(
        context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        vals: &[u8; 16],
        landed: Option<u64>,
    ) -> u64 {
        let r2: u64 = 3;
        let mut r0 = identity_tail_call(ptr::from_ref(context), r2, landed);
        r0 = r0.wrapping_mul(4);
        let mut r1 = vals.as_ptr();
        r1 = r1.wrapping_add(offset(r0));
        load32(r1, 0)
    }

    breaks!(subprog_result_tail_call => [LinuxSafe, XDP]);
};

/// `progs/verifier_subprog_precision.c:843` to `:898`, `ld_abs_subprog` with
/// `ld_abs_backtrack_both_paths`: `r7 = -8` survives a call of a static
/// function that writes its own `r6` and `r7` and answers `r0 = *(u32
/// *)skb[0]`, whose early exit returns from the static function; `r1 = r10;
/// r1 += r7` then stores 0 at `r10 - 8`. `SEC("socket") __success
/// __log_level(2)` with `__msg("mark_precise: frame0: regs=r7 stack= before
/// 9: (20) r0 = *(u32 *)skb[0]")` and `__msg("mark_precise: frame0: regs=r7
/// stack= before 10: (95) exit")`: the kernel loads the program, walking
/// both exits of the static function.
const _: () = {
    #[inline(never)]
    fn ld_abs_subprog(r1: &[u8]) -> u64 {
        let _r6 = r1;
        let _r7 = r1;
        let Some(r0) = legacy_load::<4>(r1, 0) else {
            return 0;
        };
        r0
    }

    #[inline(never)]
    fn ld_abs_backtrack_both_paths(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r7 = i64::from(-8_i32).cast_unsigned();
        ld_abs_subprog(packet);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(r7.cast_signed() as isize);
        store64(r1, 0, 0);
        0
    }

    pending!(ld_abs_backtrack_both_paths => [LinuxSafe, XDP]);
};

/// `progs/stack_arg_precision.c:28` to `:116`, `subprog_call_mem_kfunc` with
/// `stack_arg_precision_bpf2bpf` ("stack_arg: precision backtracking across
/// bpf2bpf call for kfunc"), and `dummy_test` ("stack_arg_precision: not
/// supported, dummy test"): a `tc` program writes 4 into its outgoing slot
/// `r11 - 8` where `bpf_get_prandom_u32()` stands at 2 and above, and 6
/// below, and calls a static function of six arguments, which stores
/// `0x0807060504030201 ll` at its `r10 - 8` and hands `r10 - 8` and its
/// sixth argument to `bpf_kfunc_call_stack_arg_mem(1, 2, 3, 4, 5, buf,
/// size)` as `mem` and `mem__sz`; a build without stack arguments loads a
/// `socket` program that returns 0 in its place. `__success __log_level(2)
/// __flag(BPF_F_TEST_STATE_FREQ)` with `__msg("mark_precise: frame1: regs=r1
/// stack= before 13: (79) r1 = *(u64 *)(r11 +8)")` and `__msg("mark_precise:
/// frame0: regs= stack= before 10: (7a) *(u64 *)(r11 -8) = 6")`, and
/// `__success`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn subprog_call_mem_kfunc(
        _a: u64,
        _b: u64,
        _c: u64,
        _d: u64,
        _e: u64,
        size: u64,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1 = size;
        let r2: u64 = 0x0807060504030201;
        store64(r10, -8, r2);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        bpf_kfunc_call_stack_arg_mem(
            1,
            2,
            3,
            4,
            5,
            r2,
            i64::from(low32(r1).cast_signed()).cast_unsigned(),
        )
    }

    #[inline(never)]
    fn stack_arg_precision_bpf2bpf(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        random: u64,
    ) -> u64 {
        let r6 = random;
        let arg6 = if r6 >= 2 { 4 } else { 6 };
        subprog_call_mem_kfunc(1, 2, 3, 4, 5, arg6)
    }

    #[inline(never)]
    fn dummy_test(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        0
    }

    holds!(dummy_test => [LinuxSafe, XDP]);
    pending!(stack_arg_precision_bpf2bpf => [LinuxSafe, XDP]);
};

/// `verifier/precise.c:1` to `:107`, "precise: test 1" and "precise: test
/// 2": a `tracepoint` program looks up the key 0 at `r10 - 8` twice in an
/// array of 48-byte values, subtracts the second answer from the first (`r9
/// -= r8`, a scalar), exits where the difference stands at 8 and above, and
/// hands `r2 = difference + 1` to `bpf_probe_read_kernel(r10 - 8, r2, 0)`;
/// the second program runs under `BPF_F_TEST_STATE_FREQ`. `.result =
/// VERBOSE_ACCEPT` with `.errstr` "mark_precise: frame0: regs=r8,r9 stack=
/// before 17" (both): the kernel loads both programs, the size precise back
/// to the subtraction.
const _: () = {
    #[inline(never)]
    fn precise_test_1(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        first: Option<&[u8; 48]>,
        second: Option<&[u8; 48]>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let _r0: u64 = 1;
        store64(r10, -8, 0);
        let Some(r0) = first else {
            return 0;
        };
        let mut r9 = address(r0.as_ptr());
        let Some(r0) = second else {
            return 0;
        };
        let r8 = address(r0.as_ptr());
        r9 = r9.wrapping_sub(r8);
        let mut r2 = r9;
        if r2 >= 8 {
            return address(r0.as_ptr());
        }
        r2 = r2.wrapping_add(1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let r3 = ptr::null();
        bpf_probe_read_kernel(r1, u64::from(low32(r2)), r3)
    }

    #[inline(never)]
    fn precise_test_2(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        first: Option<&[u8; 48]>,
        second: Option<&[u8; 48]>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let _r0: u64 = 1;
        store64(r10, -8, 0);
        let Some(r0) = first else {
            return 0;
        };
        let mut r9 = address(r0.as_ptr());
        let Some(r0) = second else {
            return 0;
        };
        let r8 = address(r0.as_ptr());
        r9 = r9.wrapping_sub(r8);
        let mut r2 = r9;
        if r2 >= 8 {
            return address(r0.as_ptr());
        }
        r2 = r2.wrapping_add(1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let r3 = ptr::null();
        bpf_probe_read_kernel(r1, u64::from(low32(r2)), r3)
    }

    pending!(
        precise_test_1,
        precise_test_2,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/precise.c:108` to `:130`, "precise: cross frame pruning": an XDP
/// program sets `r8` and `r9` to 0, or to 1 where `bpf_get_prandom_u32()`
/// answers 0, calls a local function on `r1 = r0` that compares `r1` with 0
/// and exits, and loads a byte through `r2`, which the call leaves
/// unwritten, where `r8 != 1`. `BPF_F_TEST_STATE_FREQ`, `.errstr =
/// "!read_ok"`, `.result = REJECT`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn subprog_14(r1: u64) {
        'l15: {
            if r1 == 0 {
                break 'l15;
            }
        }
    }

    #[inline(never)]
    fn precise_cross_frame_pruning(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
        first: u64,
        second: u64,
    ) -> u64 {
        let r0 = first;
        let mut r8: u64 = 0;
        if r0 == 0 {
            r8 = 1;
        }
        let r0 = second;
        let mut _r9: u64 = 0;
        if r0 == 0 {
            _r9 = 1;
        }
        let r1 = r0;
        subprog_14(r1);
        if r8 != 1 {
            let _r1 = ended();
        }
        0
    }

    breaks!(precise_cross_frame_pruning => [LinuxSafe, XDP]);
};

/// `verifier/precise.c:131` to `:191`, "precise: ST zero to stack insn is
/// supported" and "precise: STX insn causing spi > allocated_stack": an XDP
/// program stores the immediate 0 through `r3 = r10` at `r3 - 8` (past `if
/// r3 != 123 goto +0`), or stores `bpf_get_prandom_u32() & 0xff` there,
/// reloads the slot into `r4` and compares it with `r0 = -1`, the value the
/// program returns. `BPF_F_TEST_STATE_FREQ`, `.result = VERBOSE_ACCEPT`,
/// `.retval = -1` (both), with `.errstr` "5: R0=-1 R4=0" and
/// "mark_precise: frame0: regs= stack=-8 before 4: (7b) *(u64 *)(r3 -8) =
/// r0": the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn precise_st_zero_to_stack_insn_is_supported(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r3 = r10;
        'l2: {
            if address(r3) != 123 {
                break 'l2;
            }
        }
        store64(r3, -8, 0);
        let r4 = load64(r10, -8);
        let r0 = i64::from(-1_i32).cast_unsigned();
        'l6: {
            if r4 > r0 {
                break 'l6;
            }
        }
        r0
    }

    #[inline(never)]
    fn precise_stx_insn_causing_spi_allocated_stack(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r0 = random;
        r0 &= 0xff;
        let r3 = r10;
        'l4: {
            if address(r3) != 123 {
                break 'l4;
            }
        }
        store64(r3, -8, r0);
        let r4 = load64(r10, -8);
        let r0 = i64::from(-1_i32).cast_unsigned();
        'l8: {
            if r4 > r0 {
                break 'l8;
            }
        }
        r0
    }

    pending!(
        precise_st_zero_to_stack_insn_is_supported,
        precise_stx_insn_causing_spi_allocated_stack,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/precise.c:192` to `:215`, "precise: mark_chain_precision for
/// ARG_CONST_ALLOC_SIZE_OR_ZERO": an XDP program reserves `r2 = 1` byte of a
/// ring buffer where `ingress_ifindex` stands at 0 and `r2 = 0x1000` bytes
/// otherwise, loads 8 bytes at offset 42 of the reservation past its null
/// check and submits it. `BPF_F_TEST_STATE_FREQ |
/// F_NEEDS_EFFICIENT_UNALIGNED_ACCESS`, `.errstr = "invalid access to
/// memory, mem_size=1 off=42 size=8"`, `.result = REJECT`: the kernel ends
/// the load on the path of 1 byte.
const _: () = {
    static MAP_RINGBUF: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[inline(never)]
    fn precise_mark_chain_precision_for_arg_const_alloc_size_or_zero(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
        ingress_ifindex: u32,
    ) -> u64 {
        let r4 = u64::from(ingress_ifindex);
        let r6 = &raw const MAP_RINGBUF;
        let r1 = r6;
        let mut r2: u64 = 1;
        let r3: u64 = 0;
        if r4 != 0 {
            r2 = 0x1000;
        }
        let r0 = bpf_ringbuf_reserve(r1.cast(), r2, r3);
        if r0.is_null() {
            return 0;
        }
        let r1 = r0;
        let _r2 = load64(r0, 42);
        bpf_ringbuf_submit(r1, 0);
        0
    }

    breaks!(
        precise_mark_chain_precision_for_arg_const_alloc_size_or_zero
            => [LinuxSafe, XDP]
    );
};

/// `verifier/precise.c:216` to `:264`, "precise: program doesn't
/// prematurely prune branches": an XDP program keeps `r6 =
/// bpf_get_prandom_u32()` past `if r6 <= r9 goto +2` on `r9 = 0x80000000`
/// (sign-extended), `r6 %= 1` and `r9 = 0` on the fall-through, and `r6 = 0`
/// where `r6 > r9`; it then looks up the key 0 at `r10 - 4` in an array of
/// 48-byte values and, past the null check, loads 8 bytes at `r0 + (r6 >>
/// 10) * 8192` and stores them at the start of the value. `.result =
/// REJECT`, `.errstr = "register with unbounded min value is not allowed"`:
/// the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn precise_program_doesn_t_prematurely_prune_branches(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
        random: u64,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let mut r6 = random;
        let _r7: u64 = 0;
        let _r8: u64 = 0;
        let mut r9 = i64::from(0x80000000_u32.cast_signed()).cast_unsigned();
        'insn9: {
            if r6 <= r9 {
                break 'insn9;
            }
            r6 = mod64(r6, 1);
            r9 = 0;
        }
        if r6 > r9 {
            r6 = 0;
        }
        let r0: u64 = 0;
        store32(r10, -4, r0);
        let Some(r0) = value else {
            return 0;
        };
        r6 >>= 10;
        r6 = r6.wrapping_mul(8192);
        let r1 = r0.as_mut_ptr();
        let mut r0 = r1;
        r0 = r0.wrapping_add(offset(r6));
        let r3 = load64(r0, 0);
        store64(r1, 0, r3);
        address(r0)
    }

    breaks!(
        precise_program_doesn_t_prematurely_prune_branches
            => [LinuxSafe, XDP]
    );
};
