//! Liveness: the registers and frame slots the kernel holds live at each
//! instruction, the uses and definitions it gathers through local calls,
//! callbacks, helpers and kfuncs, and the state pruning that rests on them,
//! where a slot or a register the kernel drops as dead would let a path
//! with a pointer prune a path with a scalar.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_live_stack.c`: `simple_read_simple_write`,
//!   `read_write_join`, `must_write_not_same_slot`, `must_write_not_same_type`,
//!   `caller_stack_write` with `write_first_param`, `caller_stack_read` with
//!   `read_first_param`, `arg_track_join_convergence`, `caller_stack_pruning`
//!   with `read_first_param2`, `caller_stack_pruning_callback` with `loop_cb`,
//!   `syzbot_postorder_bug1`, `caller_stack_write_tail_call` with
//!   `write_tail_call`, `subprog_precise_stack_access` with `precise_read_two`,
//!   `subprog_multilevel_conservative` with `forward_to_inner` and
//!   `inner_callee`, `callee_consumed_caller_stack` with
//!   `consume_and_call_inner` and `do_nothing2`,
//!   `stack_zero_to_misc_unsound_array_lookup`,
//!   `subprog_stack_zero_to_misc_unsound` with `maybe_clobber_key`,
//!   `spill_reload_inflates_stack_liveness` with `modifier2` and
//!   `spill_reload_reader2`, `kfunc_iter_stack_liveness`,
//!   `spill_ptr_liveness_type_confusion`, `four_byte_write_kills_slot`,
//!   `dead_half_spi_write`, `four_byte_read_upper_half`,
//!   `two_byte_write_no_kill`, `one_byte_write_no_kill`,
//!   `high_stack_second_bitmask_word`, `two_four_byte_writes_kill_full_spi`,
//!   `both_branches_kill_slot`, `half_spi_clean_preserves_stack_zero`,
//!   `dead_spill_at_merge_enables_pruning`,
//!   `fp_add_loses_precision_kills_liveness`,
//!   `fp_spill_loses_precision_kills_liveness`, `conditional_stx_in_subprog`,
//!   `multiple_callsites_different_offsets`, `nested_fp_passthrough`,
//!   `callee_must_write_before_read`, `return_site_liveness_bleeding`,
//!   `callback_conditional_read_beyond_ctx`,
//!   `callback_write_before_read_kills`,
//!   `callback_conditional_write_preserves`,
//!   `callback_two_calls_different_ctx`,
//!   `transitive_parent_stack_read_unsound`, `two_fp_clear_stack_threshold`,
//!   `one_fp_clear_stack_threshold`, `helper_parent_stack_read_unsound`,
//!   `helper_arg_fallback_keeps_scanning`, `propagate_callee_ancestor_chain`,
//!   `spilled_fp_cross_frame_deref`, `test_merge_nonlocal_live`,
//!   `bpf_loop_two_callbacks`, `stack_or_non_stack_write`,
//!   `shared_instance_must_write_overwrite`, `stale_must_write_cross_callsite`,
//!   `load_acquire_dont_clear_dst`, `imprecise_fill_loses_cross_frame`,
//!   `spill_join_with_multi_off`, `spill_join_with_imprecise_off`,
//!   `st_imm_join_with_multi_off`, `st_imm_join_with_single_off`,
//!   `st_imm_join_with_imprecise_off`, `imprecise_dst_spill_join`, each with
//!   the local functions it calls.
//! - `progs/verifier_liveness_exp.c`: `liveness_exponential_complexity`.
//! - `progs/verifier_search_pruning.c`: `state_equality_check_way_1`,
//!   `state_equality_check_way_2`, `liveness_pruning_and_write_screening`,
//!   `varlen_map_value_access_pruning`, `should_be_verified_nop_operation`,
//!   `be_verified_invalid_stack_access`, `tracking_for_u32_spill_fill`,
//!   `for_u32_spills_u64_fill`, `allocated_stack`,
//!   `and_register_parent_chain_bug`, `short_loop1`.
//! - `progs/compute_live_registers.c`: `assign_chain`, `arithmetics`, `store`,
//!   `load`, `endian`, `atomic`, `atomic_load_acq_store_rel`, `regular_call`,
//!   `if1`, `if2`, `if3_jset_bug`, `loop`, `gotol`, `may_goto`, `ldimm64`,
//!   `ldabs`, `subprog1` with `aux1`; its `gotox` program stands in
//!   `control_flow` and its `addr_space_cast` program in `arena`, with the
//!   other indirect jumps and arena programs.
//!
//! A `socket` program the source gives no verdict loads for the privileged
//! loader, which reads unwritten frame bytes as data.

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

/// `progs/verifier_live_stack.c:26` to `:104`, `simple_read_simple_write`,
/// `read_write_join`, `must_write_not_same_slot` and
/// `must_write_not_same_type`: loads of the unwritten `r10 - 8` and `r10 -
/// 24` and a store back at `r10 - 8`; a load of `r10 - 8` or `r10 - 16`
/// (where `bpf_get_prandom_u32() > 42`) stored at `r10 - 32` (and `r10 -
/// 40`); a store of the random number at `r10 - 16`, or at `r10 - 8` where it
/// lies above 42, through `r2 = r10; r2 += r1`; and a store of 42 through
/// the answer of a lookup of `map` (a hash of `long long` values) at the key
/// 0 of `r10 - 8`, or through `r10 - 16` where the lookup answers null, the
/// program returning the pointer. `SEC("socket") __log_level(2)` with
/// `__msg("0: (79) r1 = *(u64 *)(r10 -8)        ; use: fp0-8")`,
/// `__msg("6: (79) r0 = *(u64 *)(r10 -16)       ; use: fp0-16")`,
/// `__msg("6: (7b) *(u64 *)(r2 +0) = r0{{$}}")` and `__msg("5: (85) call
/// bpf_map_lookup_elem#1   ; use: fp0-8h")`, under the success the loader
/// takes by default: the kernel loads the four programs for the privileged
/// loader.
const _: () = {
    #[inline(never)]
    fn simple_read_simple_write(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 24]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(24);
        let r1 = load64(r10, -8);
        let _r2 = load64(r10, -24);
        store64(r10, -8, r1);
        0
    }

    #[inline(never)]
    fn read_write_join(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 40]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let mut r0 = random;
        if r0 > 42 {
            r0 = load64(r10, -16);
            store64(r10, -32, r0);
            return r0;
        }
        r0 = load64(r10, -8);
        store64(r10, -32, r0);
        store64(r10, -40, r0);
        r0
    }

    #[inline(never)]
    fn must_write_not_same_slot(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let r0 = random;
        let mut r1 = i64::from(-8_i32).cast_unsigned();
        if r0 <= 42 {
            r1 = i64::from(-16_i32).cast_unsigned();
        }
        let mut r2 = r10;
        r2 = r2.wrapping_offset(r1.cast_signed() as isize);
        store64(r2, 0, r0);
        r0
    }

    #[inline(never)]
    fn must_write_not_same_type(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        store64(r10, -8, 0);
        let r0 = match value {
            Some(value) => value.as_mut_ptr(),
            None => r10.wrapping_offset(-16),
        };
        store64(r0, 0, 42);
        address(r0)
    }

    holds!(
        simple_read_simple_write,
        read_write_join,
        must_write_not_same_slot,
        => [LinuxSafe, XDP]
    );
    pending!(must_write_not_same_type => [LinuxSafe, XDP]);
};

/// `progs/verifier_live_stack.c:109` to `:189`, `caller_stack_write`,
/// `caller_stack_read` and `arg_track_join_convergence`: a local function
/// stores 7 through its first argument `r10 - 8` of the caller and answers
/// 0; a local function loads through its first argument, called on the
/// unwritten `r10 - 8` and `r10 - 16` of the caller; and a local function
/// answers `r1` or `r2` past `if r1 == 0`, then 0, called on `r1 = 1, r2 =
/// 2`. `__log_level(2)` with `__msg("4: (7a) *(u64 *)(r1 +0) = 7          ;
/// def: fp0-8")` and `__msg("7: (79) r0 = *(u64 *)(r1 +0)         ; use:
/// fp0-16{{$}}")`, under the success the loader takes by default, and
/// `__success`: the kernel loads the three programs.
const _: () = {
    #[inline(never)]
    fn write_first_param(r1: *mut u8) -> u64 {
        store64(r1, 0, 7);
        0
    }

    #[inline(never)]
    fn caller_stack_write(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        write_first_param(r1)
    }

    #[inline(never)]
    fn read_first_param(r1: *const u8) -> u64 {
        load64(r1, 0)
    }

    #[inline(never)]
    fn caller_stack_read(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_ptr().cast::<u8>().wrapping_add(16);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        read_first_param(r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-16);
        read_first_param(r1)
    }

    #[inline(never)]
    fn arg_track_join_convergence_subprog(r1: u64, r2: u64) -> u64 {
        let _r0 = if r1 == 0 { r2 } else { r1 };
        0
    }

    #[inline(never)]
    fn arg_track_join_convergence(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1: u64 = 1;
        let r2: u64 = 2;
        arg_track_join_convergence_subprog(r1, r2);
        0
    }

    holds!(
        caller_stack_write,
        caller_stack_read,
        arg_track_join_convergence,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_live_stack.c:194` to `:303`, `caller_stack_pruning` and
/// `caller_stack_pruning_callback`: `r10 - 8` holds the map pointer `map`,
/// or the scalar 42 where `bpf_get_prandom_u32()` answers 42, and a local
/// function loads it through its first argument, then answers 0 past `goto
/// +0`; and `r10 - 8` holds `map` when `bpf_loop(2, loop_cb, r10 - 8, 0)`
/// runs a callback that loads the slot as the map of a lookup of its own
/// key 7 and stores 0 into the slot, so the second call hands the scalar 0
/// to the lookup. `__flag(BPF_F_TEST_STATE_FREQ) __log_level(2)` with
/// `__msg("12: safe")`, under the success the loader takes by default, and
/// `__flag(BPF_F_TEST_STATE_FREQ) __failure __msg("R1 type=scalar
/// expected=map_ptr")`: the kernel loads the first program and ends the
/// second.
const _: () = {
    static MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 1, 0);

    #[inline(never)]
    fn read_first_param2(r1: *const u8) -> u64 {
        let _r0 = load64(r1, 0);
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn caller_stack_pruning(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let map = &raw const MAP;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r0 = random;
        if r0 != 42 {
            r0 = address(map);
        }
        store64(r10, -8, r0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        read_first_param2(r1)
    }

    #[inline(never)]
    extern "C" fn loop_cb(_index: u64, r2: *mut u8) -> i64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r6 = r2;
        let r1 = load64(r6, 0);
        store64(r10, -8, 7);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        bpf_map_lookup_elem(ptr::with_exposed_provenance(offset(r1)), r2);
        store64(r6, 0, 0);
        bounded(0, 0, 1).cast_signed()
    }

    #[inline(never)]
    fn caller_stack_pruning_callback(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map = &raw const MAP;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0 = address(map);
        store64(r10, -8, r0);
        let r1: u64 = 2;
        let mut r3 = r10;
        r3 = r3.wrapping_offset(-8);
        let r4: u64 = 0;
        bpf_loop(u64::from(low32(r1)), loop_cb, r3, r4);
        42
    }

    pending!(caller_stack_pruning => [LinuxSafe, XDP]);
    breaks!(caller_stack_pruning_callback => [LinuxSafe, XDP]);
};

/// `progs/verifier_live_stack.c:305`, `syzbot_postorder_bug1`: `r0 = 0` and
/// `if r0 != 0 goto -1`, a jump onto itself the program never takes, then
/// `exit`. `SEC("socket")` under the success the loader takes by default:
/// the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn syzbot_postorder_bug1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        while r0 != 0 {}
        r0
    }

    holds!(syzbot_postorder_bug1 => [LinuxSafe, XDP]);
};

/// `progs/verifier_live_stack.c:320`, `caller_stack_write_tail_call` with
/// `write_tail_call`: `r10 - 8` holds -8, or -1024 where
/// `bpf_get_prandom_u32()` answers anything but 42, and a local function
/// tail-calls slot 0 of `map_array` before it stores -16 through its second
/// argument `r10 - 8`; the program then loads 8 bytes at `r10` plus the
/// slot. `__failure __msg("invalid read from stack R2 off=-1024 size=8")
/// __flag(BPF_F_TEST_STATE_FREQ)`: the kernel ends the load on the path
/// where the tail call lands and the slot keeps -1024.
const _: () = {
    static MAP_ARRAY: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn write_tail_call(
        r1: *const SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        r2: *mut u8,
        map_array: &'static BpfMap,
        landed: Option<u64>,
    ) -> u64 {
        let r6 = r2;
        let r3: u64 = 0;
        bpf_tail_call(r1.cast(), map_array, u64::from(low32(r3)));
        if let Some(r0) = landed {
            return r0;
        }
        store64(r6, 0, i64::from(-16_i32).cast_unsigned());
        0
    }

    #[inline(never)]
    fn caller_stack_write_tail_call(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
        landed: Option<u64>,
    ) -> u64 {
        let map_array = &MAP_ARRAY;
        let context = ptr::from_ref(context);
        let mut frame = [0_u8; 512];
        let r10 = frame.as_mut_ptr().wrapping_add(512);
        let r6 = context;
        store64(r10, -8, i64::from(-8_i32).cast_unsigned());
        let r0 = random;
        if r0 != 42 {
            store64(r10, -8, i64::from(-1024_i32).cast_unsigned());
        }
        let r1 = r6;
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        write_tail_call(r1, r2, map_array, landed);
        let r1 = load64(r10, -8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(r1.cast_signed() as isize);
        load64(r2, 0)
    }

    breaks!(caller_stack_write_tail_call => [LinuxSafe, XDP]);
};

/// `progs/verifier_live_stack.c:383` to `:492`,
/// `subprog_precise_stack_access` and `subprog_multilevel_conservative`: the
/// program stores 0 at `r10 - 8` to `r10 - 32` and hands `r10 - 32` to a
/// local function that loads 8 bytes at its argument and at `+ 8`, or to a
/// local function that forwards it to one that loads at its argument; each
/// answers 0. `__log_level(2)` with `__msg("6: (85) call pc+{{.*}}
/// ; use: fp0-24 fp0-32{{$}}")` and `__msg("6: (85) call pc+{{.*}}
///   ; use: fp0-32{{$}}")`, under the success the loader takes by default:
/// the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn precise_read_two(r1: *const u8) -> u64 {
        let _r0 = load64(r1, 0);
        let _r2 = load64(r1, 8);
        0
    }

    #[inline(never)]
    fn subprog_precise_stack_access(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -8, 0);
        store64(r10, -16, 0);
        store64(r10, -24, 0);
        store64(r10, -32, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-32);
        precise_read_two(r1);
        0
    }

    #[inline(never)]
    fn inner_callee(r1: *const u8) -> u64 {
        let _r0 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn forward_to_inner(r1: *const u8) -> u64 {
        inner_callee(r1);
        0
    }

    #[inline(never)]
    fn subprog_multilevel_conservative(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -8, 0);
        store64(r10, -16, 0);
        store64(r10, -24, 0);
        store64(r10, -32, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-32);
        forward_to_inner(r1);
        0
    }

    holds!(
        subprog_precise_stack_access,
        subprog_multilevel_conservative,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_live_stack.c:494`, `callee_consumed_caller_stack` with
/// `consume_and_call_inner` and `do_nothing2`: `r10 - 8` holds `map`, or 42
/// where `bpf_get_prandom_u32()` answers 42, and a local function loads it
/// through its argument, calls a local function of seven `r0 = 0` and
/// passes four checkpoints. `__flag(BPF_F_TEST_STATE_FREQ) __log_level(2)
/// __success` with `__msg(" 7: (85) call pc+{{.*}}                   ; use:
/// fp0-8")`: the kernel loads the program.
const _: () = {
    static MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 1, 0);

    #[inline(never)]
    fn do_nothing2() -> u64 {
        0
    }

    #[inline(never)]
    fn consume_and_call_inner(r1: *const u8) -> u64 {
        let _r0 = load64(r1, 0);
        do_nothing2();
        0
    }

    #[inline(never)]
    fn callee_consumed_caller_stack(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let map = &raw const MAP;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r0 = random;
        if r0 != 42 {
            r0 = address(map);
        }
        store64(r10, -8, r0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        consume_and_call_inner(r1);
        0
    }

    pending!(callee_consumed_caller_stack => [LinuxSafe, XDP]);
};

/// `progs/verifier_live_stack.c:571` and `:638`,
/// `stack_zero_to_misc_unsound_array_lookup` and
/// `subprog_stack_zero_to_misc_unsound` with `maybe_clobber_key`: the key 0
/// at `r10 - 4` has its low byte overwritten by `bpf_get_prandom_u32()` where
/// the number stands non-zero, in the program or in a local function that
/// receives `r10 - 4`, and the program loads 8 bytes through the answer of
/// the lookup of the key in `array_map_8b` (an array of one `__u64`) with no
/// null check. `__flag(BPF_F_TEST_STATE_FREQ) __failure __msg("R0 invalid
/// mem access 'map_value_or_null'")` (both): the kernel ends both loads, the
/// key unknown on the path of the overwrite.
const _: () = {
    static ARRAY_MAP_8B: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0);

    #[inline(never)]
    fn stack_zero_to_misc_unsound_array_lookup(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let array_map_8b = &raw const ARRAY_MAP_8B;
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store32(r10, -4, 0);
        let r0 = random;
        if r0 != 0 {
            store8(r10, -4, r0);
        }
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-4);
        let r0 = bpf_map_lookup_elem(array_map_8b, r2);
        load64(r0, 0)
    }

    #[inline(never)]
    fn maybe_clobber_key(r1: *mut u8) -> u64 {
        let r6 = r1;
        let r0 = bpf_get_prandom_u32();
        if r0 != 0 {
            store8(r6, 0, r0);
        }
        0
    }

    #[inline(never)]
    fn subprog_stack_zero_to_misc_unsound(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let array_map_8b = &raw const ARRAY_MAP_8B;
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store32(r10, -4, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-4);
        maybe_clobber_key(r1);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-4);
        let r0 = bpf_map_lookup_elem(array_map_8b, r2);
        load64(r0, 0)
    }

    breaks!(
        stack_zero_to_misc_unsound_array_lookup,
        subprog_stack_zero_to_misc_unsound,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_live_stack.c:703`, `spill_reload_inflates_stack_liveness`
/// with `modifier2` and `spill_reload_reader2`: the context pointer spilled
/// at `r10 - 24` and `r10 - 16` and 0 at `r10 - 8`; a local function stores
/// `bpf_get_prandom_u32()` through `r10 - 24 + 8` where it stands non-zero,
/// and a local function spills its argument `r10 - 24` at its own `r10 - 8`,
/// calls `bpf_get_prandom_u32`, reloads the argument and loads 8 bytes at
/// `+ 16`, the slot `r10 - 8` of the caller. `__flag(BPF_F_TEST_STATE_FREQ)
/// __log_level(2) __success __msg("6: safe")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn modifier2(r1: *mut u8) -> u64 {
        let r6 = r1;
        let r0 = bpf_get_prandom_u32();
        if r0 != 0 {
            store64(r6, 8, r0);
            return 0;
        }
        0
    }

    #[inline(never)]
    fn spill_reload_reader2(r1: *const u8) -> u64 {
        let spilled = r1;
        bpf_get_prandom_u32();
        let r1 = spilled;
        let _r0 = load64(r1, 16);
        0
    }

    #[inline(never)]
    fn spill_reload_inflates_stack_liveness(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 24];
        let r10 = frame.as_mut_ptr().wrapping_add(24);
        store64(r10, -24, address(context));
        store64(r10, -16, address(context));
        store64(r10, -8, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        modifier2(r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        spill_reload_reader2(r1);
        0
    }

    pending!(spill_reload_inflates_stack_liveness => [LinuxSafe, XDP]);
};

/// `progs/verifier_live_stack.c:807`, `kfunc_iter_stack_liveness`: 0 stored
/// at `r10 - 8` and `r10 - 16`, then a `bpf_iter_num` iterator at `r10 - 24`
/// over 0 to 10, stepped until `bpf_iter_num_next` answers null and
/// destroyed. `__success __log_level(2)` with `__msg(" 6: (85) call
/// bpf_iter_num_new{{.*}}          ; def: fp0-24{{$}}")`: the kernel loads
/// the program.
const _: () = {
    #[inline(never)]
    fn kfunc_iter_stack_liveness(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 24];
        let r10 = frame.as_mut_ptr().wrapping_add(24);
        store64(r10, -8, 0);
        store64(r10, -16, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        bpf_iter_num_new(r1, 0, 10);
        loop {
            let mut r1 = r10;
            r1 = r1.wrapping_offset(-24);
            let r0 = bpf_iter_num_next(r1);
            if r0.is_null() {
                break;
            }
        }
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        bpf_iter_num_destroy(r1);
        0
    }

    pending!(kfunc_iter_stack_liveness => [LinuxSafe, XDP]);
};

/// `progs/verifier_live_stack.c:862`, `spill_ptr_liveness_type_confusion`:
/// past the null check of a lookup of the key 0 of `r10 - 32` in `map`,
/// `r10 - 8` holds the value pointer, or the scalar 42 where
/// `bpf_get_prandom_u32()` answers non-zero; the program spills `r10 - 8`
/// at `r10 - 16`, passes three checkpoints, reloads the spilled pointer,
/// loads the slot through it and loads 8 bytes through the slot.
/// `__flag(BPF_F_TEST_STATE_FREQ) __failure __msg("R0 invalid mem access
/// 'scalar'")`: the kernel ends the load on the path of 42.
const _: () = {
    #[inline(never)]
    fn spill_ptr_liveness_type_confusion(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 8]>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store32(r10, -32, 0);
        let Some(r0) = value else {
            return 0;
        };
        let r6 = r0.as_ptr();
        let r0 = random;
        if r0 != 0 {
            let r1: u64 = 42;
            store64(r10, -8, r1);
        } else {
            store64(r10, -8, address(r6));
        }
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        store64(r10, -16, address(r1));
        let r1: *const u8 =
            ptr::with_exposed_provenance(offset(load64(r10, -16)));
        let r0 = load64(r1, 0);
        load64(ptr::with_exposed_provenance(offset(r0)), 0)
    }

    breaks!(spill_ptr_liveness_type_confusion => [LinuxSafe, XDP]);
};

/// `progs/verifier_live_stack.c:930` to `:1117`, the partial writes of a
/// slot: 0 stored at `r10 - 8` as 8 bytes, then as 4 bytes, and loaded as 8
/// (`four_byte_write_kills_slot`); 0 stored as 4 bytes at `r10 - 8` and
/// `r10 - 4` and `r10 - 4` loaded as 4 (`dead_half_spi_write`); 0 stored as
/// 8 bytes at `r10 - 8` and loaded as 4 (`four_byte_read_upper_half`); 0
/// stored as 8 bytes at `r10 - 8`, then 2 or 1 bytes at `r10 - 4`, and `r10
/// - 4` loaded as 4 (`two_byte_write_no_kill`, `one_byte_write_no_kill`); 0
/// stored and loaded at `r10 - 264` (`high_stack_second_bitmask_word`); and
/// 0 stored as 4 bytes at `r10 - 8` and `r10 - 4` and loaded as 8
/// (`two_four_byte_writes_kill_full_spi`); each program returns 0.
/// `__log_level(2)` with `__msg("1: (62) *(u32 *)(r10 -8) = 0         ;
/// def: fp0-8h")`, `__msg("2: (61) r0 = *(u32 *)(r10 -4)        ; use:
/// fp0-4h")`, `__msg("1: (61) r0 = *(u32 *)(r10 -8)        ; use: fp0-8h")`,
/// `__msg("1: (6a) *(u16 *)(r10 -4) = 0{{$}}")`, `__msg("1: (72) *(u8
/// *)(r10 -4) = 0")`, `__msg("1: (79) r0 = *(u64 *)(r10 -264)      ; use:
/// fp0-264")` and `__msg("1: (62) *(u32 *)(r10 -4) = 0         ; def:
/// fp0-4h")`, under the success the loader takes by default: the kernel
/// loads the seven programs.
const _: () = {
    #[inline(never)]
    fn four_byte_write_kills_slot(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        store32(r10, -8, 0);
        let _r0 = load64(r10, -8);
        0
    }

    #[inline(never)]
    fn dead_half_spi_write(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store32(r10, -8, 0);
        store32(r10, -4, 0);
        let _r0 = load32(r10, -4);
        0
    }

    #[inline(never)]
    fn four_byte_read_upper_half(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let _r0 = load32(r10, -8);
        0
    }

    #[inline(never)]
    fn two_byte_write_no_kill(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        store16(r10, -4, 0);
        let _r0 = load32(r10, -4);
        0
    }

    #[inline(never)]
    fn one_byte_write_no_kill(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        store8(r10, -4, 0);
        let _r0 = load32(r10, -4);
        0
    }

    #[inline(never)]
    fn high_stack_second_bitmask_word(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 264];
        let r10 = frame.as_mut_ptr().wrapping_add(264);
        store64(r10, -264, 0);
        let _r0 = load64(r10, -264);
        0
    }

    #[inline(never)]
    fn two_four_byte_writes_kill_full_spi(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store32(r10, -8, 0);
        store32(r10, -4, 0);
        let _r0 = load64(r10, -8);
        0
    }

    holds!(
        four_byte_write_kills_slot,
        dead_half_spi_write,
        four_byte_read_upper_half,
        two_byte_write_no_kill,
        one_byte_write_no_kill,
        high_stack_second_bitmask_word,
        two_four_byte_writes_kill_full_spi,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_live_stack.c:1119` to `:1247`, `both_branches_kill_slot`,
/// `half_spi_clean_preserves_stack_zero` and
/// `dead_spill_at_merge_enables_pruning`: 0 stored as 8 bytes at `r10 - 8`
/// where `bpf_get_prandom_u32()` answers 0 and as 4 bytes at `r10 - 4`
/// otherwise, then `r10 - 4` loaded as 4; the key 0 stored as 4 bytes at
/// `r10 - 4` and `r10 - 8`, its low byte overwritten by the random number
/// where it stands non-zero, and 8 bytes loaded through the answer of the
/// lookup of the key in `array_map_8b` with no null check; and `r6 = 7`
/// spilled at `r10 - 8` and reloaded across a call of
/// `bpf_get_prandom_u32` where the first number stands at 0, then returned.
/// `__log_level(2)` with `__msg("5: (61) r0 = *(u32 *)(r10 -4)        ;
/// use: fp0-4h")` under the success the loader takes by default,
/// `__flag(BPF_F_TEST_STATE_FREQ) __failure __msg("R0 invalid mem access
/// 'map_value_or_null'")`, and `__flag(BPF_F_TEST_STATE_FREQ) __success
/// __log_level(2) __msg("6: safe")`: the kernel loads the first and the
/// third program and ends the second.
const _: () = {
    static ARRAY_MAP_8B: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0);

    #[inline(never)]
    fn both_branches_kill_slot(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r0 = random;
        if r0 == 0 {
            store64(r10, -8, 0);
        } else {
            store32(r10, -4, 0);
        }
        let _r0 = load32(r10, -4);
        0
    }

    #[inline(never)]
    fn half_spi_clean_preserves_stack_zero(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let array_map_8b = &raw const ARRAY_MAP_8B;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store32(r10, -4, 0);
        store32(r10, -8, 0);
        let r0 = random;
        if r0 != 0 {
            store8(r10, -4, r0);
        }
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-4);
        let r0 = bpf_map_lookup_elem(array_map_8b, r2);
        load64(r0, 0)
    }

    #[inline(never)]
    fn dead_spill_at_merge_enables_pruning(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0 = random;
        let mut r6: u64 = 7;
        if r0 == 0 {
            store64(r10, -8, r6);
            bpf_get_prandom_u32();
            r6 = load64(r10, -8);
        }
        r6
    }

    holds!(
        both_branches_kill_slot,
        dead_spill_at_merge_enables_pruning,
        => [LinuxSafe, XDP]
    );
    breaks!(half_spi_clean_preserves_stack_zero => [LinuxSafe, XDP]);
};

/// `progs/verifier_live_stack.c:1249` and `:1305`,
/// `fp_add_loses_precision_kills_liveness` and
/// `fp_spill_loses_precision_kills_liveness`: `r10 - 8` holds 0 where
/// `bpf_get_prandom_u32()` answers 0 and 42 otherwise; the program stores 0
/// through `r6 = r10 - 24 + 8`, or through `r6 = r10 - 64` spilled at `r10 -
/// 160` and reloaded, then loads `r10 - 8` and, where it holds 42, loads 8
/// bytes through `r1 = 0`, returning 0 (or the unwritten `r10 - 56`)
/// otherwise. `__flag(BPF_F_TEST_STATE_FREQ) __failure __msg("R1 invalid
/// mem access 'scalar'")` (both): the kernel ends both loads on the path of
/// 42.
const _: () = {
    #[inline(never)]
    fn fp_add_loses_precision_kills_liveness(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 24];
        let r10 = frame.as_mut_ptr().wrapping_add(24);
        let r0 = random;
        if r0 == 0 {
            let r1: u64 = 0;
            store64(r10, -8, r1);
        } else {
            let r1: u64 = 42;
            store64(r10, -8, r1);
        }
        let mut r6 = r10;
        r6 = r6.wrapping_offset(-24);
        r6 = r6.wrapping_offset(8);
        let r7: u64 = 0;
        store64(r6, 0, r7);
        let r2 = load64(r10, -8);
        if r2 == 42 {
            let _r1: u64 = 0;
            return ended();
        }
        0
    }

    #[inline(never)]
    fn fp_spill_loses_precision_kills_liveness(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 160]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(160);
        let r0 = random;
        if r0 == 0 {
            let r1: u64 = 0;
            store64(r10, -8, r1);
        } else {
            let r1: u64 = 42;
            store64(r10, -8, r1);
        }
        let mut r6 = r10;
        r6 = r6.wrapping_offset(-64);
        let spilled = r6;
        let r6 = spilled;
        let r7: u64 = 0;
        store64(r6, 0, r7);
        let r2 = load64(r10, -8);
        if r2 == 42 {
            let _r1: u64 = 0;
            return ended();
        }
        load64(r10, -56)
    }

    breaks!(
        fp_add_loses_precision_kills_liveness,
        fp_spill_loses_precision_kills_liveness,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_live_stack.c:1358` to `:1521`, the uses and definitions a
/// local call carries: `r1 = 42` spilled at `r10 - 8`, a local function
/// that stores `bpf_get_prandom_u32()` through `r10 - 8` where it stands
/// non-zero, and a reload (`conditional_stx_in_subprog`); 0 at `r10 - 16`
/// and `r10 - 32` loaded by `read_first_param` through each
/// (`multiple_callsites_different_offsets`); 0 at `r10 - 8` to `r10 - 32`
/// and `r10 - 32` handed through a forwarding local function to one that
/// loads it (`nested_fp_passthrough`); a local function that stores 99
/// through the unwritten `r10 - 8` of the caller and loads it back
/// (`callee_must_write_before_read`); and 0 at `r10 - 8` loaded by
/// `read_first_param`, by the program and by `read_first_param` again
/// (`return_site_liveness_bleeding`). `__log_level(2)` with `__msg("5: (79)
/// r0 = *(u64 *)(r10 -8)        ; use: fp0-8")`, `__msg("7: (85) call
/// pc+{{.*}}                   ; use: fp0-32")`, `__msg("6: (85) call
/// pc+{{.*}}                   ; use: fp0-32")`, `__msg("2: .12345.... (85)
/// call pc+")` and `__msg("7: (85) call pc+{{.*}}                   ; use:
/// fp0-8")`, under the success the loader takes by default: the kernel
/// loads the five programs.
const _: () = {
    #[inline(never)]
    fn cond_writer(r1: *mut u8) -> u64 {
        let r6 = r1;
        let r0 = bpf_get_prandom_u32();
        if r0 != 0 {
            store64(r6, 0, r0);
        }
        0
    }

    #[inline(never)]
    fn conditional_stx_in_subprog(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 42;
        store64(r10, -8, r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        cond_writer(r1);
        load64(r10, -8)
    }

    #[inline(never)]
    fn read_first_param(r1: *const u8) -> u64 {
        load64(r1, 0)
    }

    #[inline(never)]
    fn multiple_callsites_different_offsets(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -16, 0);
        store64(r10, -32, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-16);
        read_first_param(r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-32);
        read_first_param(r1);
        0
    }

    #[inline(never)]
    fn inner_reader(r1: *const u8) -> u64 {
        let _r0 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn outer_forwarder(r1: *const u8) -> u64 {
        inner_reader(r1);
        0
    }

    #[inline(never)]
    fn nested_fp_passthrough(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -8, 0);
        store64(r10, -16, 0);
        store64(r10, -24, 0);
        store64(r10, -32, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-32);
        outer_forwarder(r1);
        0
    }

    #[inline(never)]
    fn write_then_read(r1: *mut u8) -> u64 {
        let r6 = r1;
        let r7: u64 = 99;
        store64(r6, 0, r7);
        let _r0 = load64(r6, 0);
        0
    }

    #[inline(never)]
    fn callee_must_write_before_read(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        write_then_read(r1);
        0
    }

    #[inline(never)]
    fn return_site_liveness_bleeding(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        read_first_param(r1);
        let _r0 = load64(r10, -8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        read_first_param(r1);
        0
    }

    holds!(
        conditional_stx_in_subprog,
        multiple_callsites_different_offsets,
        nested_fp_passthrough,
        callee_must_write_before_read,
        return_site_liveness_bleeding,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_live_stack.c:1523` to `:1698`, the frame of the caller a
/// `bpf_loop` callback reaches through its context `r10 - 8`: 42 at `r10 -
/// 8` and `r10 - 16`, and two calls of a callback that loads `ctx - 8`
/// where `bpf_get_prandom_u32()` stands non-zero (`cb_cond_read`), that
/// stores 99 at `ctx - 8` and loads it back (`cb_write_read`), or that
/// stores the random number at `ctx - 8` where it stands non-zero and loads
/// the slot (`cb_cond_write_read`); and 0 at `r10 - 8` and `r10 - 24`, each
/// the context of one call of a callback that loads its context
/// (`cb_read_ctx`). `__log_level(2)` with `__msg("9: (85) call bpf_loop#181
/// ; use: fp0-16")`, `__msg("15: (79) r0 = *(u64 *)(r6 -8)         ; use:
/// fp0-16")`, `__msg("9: (85) call bpf_loop#181            ; use:
/// fp0-16")` and `__msg("15: (85) call bpf_loop{{.*}}            ; use:
/// fp0-24")`, under the success the loader takes by default: the kernel
/// loads the four programs.
const _: () = {
    #[inline(never)]
    extern "C" fn cb_cond_read(_index: u64, r2: *mut u8) -> i64 {
        let r6 = r2;
        let r0 = bpf_get_prandom_u32();
        if r0 != 0 {
            let _r0 = load64(r6, -8);
        }
        bounded(0, 0, 1).cast_signed()
    }

    #[inline(never)]
    fn callback_conditional_read_beyond_ctx(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 42;
        store64(r10, -8, r1);
        store64(r10, -16, r1);
        let r1: u64 = 2;
        let mut r3 = r10;
        r3 = r3.wrapping_offset(-8);
        let r4: u64 = 0;
        bpf_loop(u64::from(low32(r1)), cb_cond_read, r3, r4);
        0
    }

    #[inline(never)]
    extern "C" fn cb_write_read(_index: u64, r2: *mut u8) -> i64 {
        let r6 = r2;
        let r7: u64 = 99;
        store64(r6, -8, r7);
        let _r0 = load64(r6, -8);
        bounded(0, 0, 1).cast_signed()
    }

    #[inline(never)]
    fn callback_write_before_read_kills(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 42;
        store64(r10, -8, r1);
        store64(r10, -16, r1);
        let r1: u64 = 2;
        let mut r3 = r10;
        r3 = r3.wrapping_offset(-8);
        let r4: u64 = 0;
        bpf_loop(u64::from(low32(r1)), cb_write_read, r3, r4);
        0
    }

    #[inline(never)]
    extern "C" fn cb_cond_write_read(_index: u64, r2: *mut u8) -> i64 {
        let r6 = r2;
        let r0 = bpf_get_prandom_u32();
        if r0 != 0 {
            store64(r6, -8, r0);
        }
        let _r0 = load64(r6, -8);
        bounded(0, 0, 1).cast_signed()
    }

    #[inline(never)]
    fn callback_conditional_write_preserves(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 42;
        store64(r10, -8, r1);
        store64(r10, -16, r1);
        let r1: u64 = 2;
        let mut r3 = r10;
        r3 = r3.wrapping_offset(-8);
        let r4: u64 = 0;
        bpf_loop(u64::from(low32(r1)), cb_cond_write_read, r3, r4);
        0
    }

    #[inline(never)]
    extern "C" fn cb_read_ctx(_index: u64, r2: *mut u8) -> i64 {
        let _r0 = load64(r2, 0);
        bounded(0, 0, 1).cast_signed()
    }

    #[inline(never)]
    fn callback_two_calls_different_ctx(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 24]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(24);
        store64(r10, -8, 0);
        store64(r10, -24, 0);
        let r1: u64 = 1;
        let mut r3 = r10;
        r3 = r3.wrapping_offset(-8);
        let r4: u64 = 0;
        bpf_loop(u64::from(low32(r1)), cb_read_ctx, r3, r4);
        let r1: u64 = 1;
        let mut r3 = r10;
        r3 = r3.wrapping_offset(-24);
        bpf_loop(u64::from(low32(r1)), cb_read_ctx, r3, r4);
        0
    }

    pending!(
        callback_conditional_read_beyond_ctx,
        callback_write_before_read_kills,
        callback_conditional_write_preserves,
        callback_two_calls_different_ctx,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_live_stack.c:1700` and `:2025`,
/// `transitive_parent_stack_read_unsound` with `mid_fwd` and
/// `grandchild_deref`, and `propagate_callee_ancestor_chain` with
/// `mid_seq_touch`, `nop_callee` and `deref_ancestor`: past the null check
/// of a lookup of the key 0 of `r10 - 32` in `map`, `r10 - 8` holds the
/// value pointer, or 42 where `bpf_get_prandom_u32()` answers non-zero, and
/// `r10 - 8` passes down two local calls to one that loads the slot and
/// loads 8 bytes through it (the second program also stores 99 at `r10 -
/// 16` and passes it to the middle function, which loads it and calls a
/// no-op local function first). `__flag(BPF_F_TEST_STATE_FREQ) __failure
/// __msg("R0 invalid mem access 'scalar'")` (both): the kernel ends both
/// loads on the path of 42.
const _: () = {
    #[inline(never)]
    fn grandchild_deref(r1: *const u8) -> u64 {
        let r0 = load64(r1, 0);
        let _r0 = load64(ptr::with_exposed_provenance(offset(r0)), 0);
        0
    }

    #[inline(never)]
    fn mid_fwd(r1: *const u8) -> u64 {
        grandchild_deref(r1);
        0
    }

    #[inline(never)]
    fn transitive_parent_stack_read_unsound(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 8]>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store32(r10, -32, 0);
        let Some(r0) = value else {
            return 0;
        };
        let r6 = r0.as_ptr();
        let r0 = random;
        if r0 != 0 {
            let r1: u64 = 42;
            store64(r10, -8, r1);
        } else {
            store64(r10, -8, address(r6));
        }
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        mid_fwd(r1);
        0
    }

    #[inline(never)]
    fn nop_callee() -> u64 {
        0
    }

    #[inline(never)]
    fn deref_ancestor(r1: *const u8) -> u64 {
        let r0 = load64(r1, 0);
        let _r0 = load64(ptr::with_exposed_provenance(offset(r0)), 0);
        0
    }

    #[inline(never)]
    fn mid_seq_touch(r1: *const u8, r2: *const u8) -> u64 {
        let r6 = r1;
        let _r0 = load64(r2, 0);
        nop_callee();
        let r1 = r6;
        deref_ancestor(r1);
        0
    }

    #[inline(never)]
    fn propagate_callee_ancestor_chain(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 8]>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store32(r10, -32, 0);
        let Some(r0) = value else {
            return 0;
        };
        let r6 = r0.as_ptr();
        let r0 = random;
        if r0 != 0 {
            let r1: u64 = 42;
            store64(r10, -8, r1);
        } else {
            store64(r10, -8, address(r6));
        }
        let r1: u64 = 99;
        store64(r10, -16, r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        mid_seq_touch(r1, r2);
        0
    }

    breaks!(
        transitive_parent_stack_read_unsound,
        propagate_callee_ancestor_chain,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_live_stack.c:1766` and `:1812`,
/// `two_fp_clear_stack_threshold` with `mid_two_fp_threshold`, and
/// `one_fp_clear_stack_threshold` with `mid_one_fp_threshold`, both with
/// `inner_nop_fptest`: the program hands its unwritten `r10 - 8` to a local
/// function that spills its own `r7 = r10 - 16` at its `r10 - 8` and the
/// argument at its `r10 - 16`, calls a no-op local function on `r1 = r10 -
/// 8` (and `r2` the argument), reloads `r10 - 8` and loads through it.
/// `__log_level(2) __success` with `__msg("15: (79) r0 = *(u64 *)(r1 +0)
/// // r1=fp1-16 r6=fp0-8 r7=fp1-16 fp-8=fp1-16 fp-16=fp0-8")` and
/// `__msg("14: (79) r0 = *(u64 *)(r1 +0)         ; use: fp1-16")`: the
/// kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn inner_nop_fptest() -> u64 {
        0
    }

    #[inline(never)]
    fn mid_two_fp_threshold(r1: *mut u8) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r6 = r1;
        let mut r7 = r10;
        r7 = r7.wrapping_offset(-16);
        store64(r10, -8, address(r7));
        store64(r10, -16, address(r6));
        let mut _r1 = r10;
        _r1 = _r1.wrapping_offset(-8);
        let _r2 = r6;
        inner_nop_fptest();
        let r1: *const u8 =
            ptr::with_exposed_provenance(offset(load64(r10, -8)));
        let _r0 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn two_fp_clear_stack_threshold(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        mid_two_fp_threshold(r1);
        0
    }

    #[inline(never)]
    fn mid_one_fp_threshold(r1: *mut u8) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r6 = r1;
        let mut r7 = r10;
        r7 = r7.wrapping_offset(-16);
        store64(r10, -8, address(r7));
        store64(r10, -16, address(r6));
        let mut _r1 = r10;
        _r1 = _r1.wrapping_offset(-8);
        inner_nop_fptest();
        let r1: *const u8 =
            ptr::with_exposed_provenance(offset(load64(r10, -8)));
        let _r0 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn one_fp_clear_stack_threshold(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        mid_one_fp_threshold(r1);
        0
    }

    pending!(
        two_fp_clear_stack_threshold,
        one_fp_clear_stack_threshold,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_live_stack.c:1892`, `helper_parent_stack_read_unsound`
/// with `fwd_parent_key_to_helper`: the key 0 at `r10 - 4` has its low byte
/// overwritten by `bpf_get_prandom_u32()` where it stands non-zero, and a
/// local function hands the key of its caller to a lookup in `array_map_8b`
/// past `goto +0` and loads 8 bytes through the answer with no null check.
/// `__flag(BPF_F_TEST_STATE_FREQ) __failure __msg("R0 invalid mem access
/// 'map_value_or_null'")`: the kernel ends the load.
const _: () = {
    static ARRAY_MAP_8B: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0);

    #[inline(never)]
    fn fwd_parent_key_to_helper(
        r1: *const u8,
        array_map_8b: &'static BpfMap,
    ) -> u64 {
        let r2 = r1;
        let r0 = bpf_map_lookup_elem(array_map_8b, r2);
        let _r0 = load64(r0, 0);
        0
    }

    #[inline(never)]
    fn helper_parent_stack_read_unsound(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let array_map_8b = &ARRAY_MAP_8B;
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store32(r10, -4, 0);
        let r0 = random;
        if r0 != 0 {
            store8(r10, -4, r0);
        }
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-4);
        fwd_parent_key_to_helper(r1, array_map_8b);
        0
    }

    breaks!(helper_parent_stack_read_unsound => [LinuxSafe, XDP]);
};

/// `progs/verifier_live_stack.c:1955`, `helper_arg_fallback_keeps_scanning`
/// with `helper_snprintf_parent_after_local_fallback`: 42 at `r10 - 8` of
/// the program, whose address a local function hands as `data` of
/// `bpf_snprintf(r10 - 16 + (bpf_get_prandom_u32() & 8), 8,
/// snprintf_u64_fmt, data, 8)`, the format `"%llu"` of a `const char[]`.
/// `__log_level(2) __success __msg("call bpf_snprintf{{.*}}        ; use:
/// fp1-8..-512 fp0-8")`: the kernel loads the program.
const _: () = {
    static SNPRINTF_U64_FMT: [u8; 5] = *b"%llu\0";

    #[inline(never)]
    fn helper_snprintf_parent_after_local_fallback(r1: *const u8) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let r6 = r1;
        let mut r0 = bpf_get_prandom_u32();
        r0 &= 8;
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-16);
        r1 = r1.wrapping_add(offset(r0));
        let r2: u64 = 8;
        let r3 = SNPRINTF_U64_FMT.as_ptr();
        let r4 = r6.cast::<u64>();
        let r5: u64 = 8;
        bpf_snprintf(r1, u64::from(low32(r2)), r3, r4, u64::from(low32(r5)));
        0
    }

    #[inline(never)]
    fn helper_arg_fallback_keeps_scanning(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 42;
        store64(r10, -8, r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        helper_snprintf_parent_after_local_fallback(r1);
        0
    }

    pending!(helper_arg_fallback_keeps_scanning => [LinuxSafe, XDP]);
};

/// `progs/verifier_live_stack.c:2136` to `:2351`,
/// `spilled_fp_cross_frame_deref` with `mid_fwd_spilled_ptr` and
/// `load_ptr_deref_grandchild`, `test_merge_nonlocal_live` with
/// `merge_wrapper_a`, `merge_wrapper_b`, `merge_shared_mid` and
/// `merge_leaf_read`, and `bpf_loop_two_callbacks` with `dyn_wrapper_a`,
/// `dyn_wrapper_b`, `mid_dynamic_cb`, `dyn_cb_a` and `dyn_cb_b`: the value
/// pointer of a lookup of the key 0 of `r10 - 32` in `map` spilled at `r10 -
/// 24`, `r10 - 24` spilled at `r10 - 8`, and `r10 - 8` handed down two local
/// calls to one that loads through the spilled pointers to the value; 0 at
/// `r10 - 8` and `r10 - 16`, each handed through its own wrapper to a
/// shared local function that calls one that loads it; and the same two
/// slots, each handed through its own wrapper to a local function that
/// picks `dyn_cb_a` or `dyn_cb_b` on `bpf_get_prandom_u32()` as the callback
/// of `bpf_loop(1, cb, slot, 0)`, which loads its context.
/// `__flag(BPF_F_TEST_STATE_FREQ) __success`, `__log_level(2) __success`
/// with `__msg("5: (85) call pc+{{.*}}                   ; use: fp0-8
/// fp0-16")`, and `__log_level(2) __success` with `__msg("call bpf_loop#181
/// ; use: fp2-8..-512 fp1-8..-512 fp0-8..-512")`: the kernel loads the three
/// programs.
const _: () = {
    #[inline(never)]
    fn load_ptr_deref_grandchild(r1: *const u8) -> u64 {
        let r2: *const u8 = ptr::with_exposed_provenance(offset(load64(r1, 0)));
        let r0 = load64(r2, 0);
        let _r0 = load64(ptr::with_exposed_provenance(offset(r0)), 0);
        0
    }

    #[inline(never)]
    fn mid_fwd_spilled_ptr(r1: *const u8) -> u64 {
        load_ptr_deref_grandchild(r1);
        0
    }

    #[inline(never)]
    fn spilled_fp_cross_frame_deref(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store32(r10, -32, 0);
        let Some(r0) = value else {
            return 0;
        };
        store64(r10, -24, address(r0.as_ptr()));
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        store64(r10, -8, address(r1));
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        mid_fwd_spilled_ptr(r1);
        0
    }

    #[inline(never)]
    fn merge_leaf_read(r1: *const u8) -> u64 {
        let _r0 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn merge_shared_mid(r1: *const u8) -> u64 {
        merge_leaf_read(r1);
        0
    }

    #[inline(never)]
    fn merge_wrapper_a(r1: *const u8) -> u64 {
        merge_shared_mid(r1);
        0
    }

    #[inline(never)]
    fn merge_wrapper_b(r1: *const u8) -> u64 {
        merge_shared_mid(r1);
        0
    }

    #[inline(never)]
    fn test_merge_nonlocal_live(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        store64(r10, -16, r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        merge_wrapper_a(r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-16);
        merge_wrapper_b(r1);
        0
    }

    #[inline(never)]
    extern "C" fn dyn_cb_a(_index: u64, r2: *mut u8) -> i64 {
        let _r0 = load64(r2, 0);
        bounded(0, 0, 1).cast_signed()
    }

    #[inline(never)]
    extern "C" fn dyn_cb_b(_index: u64, r2: *mut u8) -> i64 {
        let _r0 = load64(r2, 0);
        bounded(0, 0, 1).cast_signed()
    }

    #[inline(never)]
    fn mid_dynamic_cb(r1: *mut u8) -> u64 {
        let r6 = r1;
        let r0 = bpf_get_prandom_u32();
        let r2: extern "C" fn(u64, *mut u8) -> i64 =
            if r0 != 0 { dyn_cb_a } else { dyn_cb_b };
        let r1: u64 = 1;
        let r3 = r6;
        let r4: u64 = 0;
        bpf_loop(u64::from(low32(r1)), r2, r3, r4);
        0
    }

    #[inline(never)]
    fn dyn_wrapper_a(r1: *mut u8) -> u64 {
        mid_dynamic_cb(r1);
        0
    }

    #[inline(never)]
    fn dyn_wrapper_b(r1: *mut u8) -> u64 {
        mid_dynamic_cb(r1);
        0
    }

    #[inline(never)]
    fn bpf_loop_two_callbacks(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        store64(r10, -16, r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        dyn_wrapper_a(r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-16);
        dyn_wrapper_b(r1);
        0
    }

    holds!(test_merge_nonlocal_live => [LinuxSafe, XDP]);
    pending!(
        spilled_fp_cross_frame_deref,
        bpf_loop_two_callbacks,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_live_stack.c:2353` to `:2491`, `stack_or_non_stack_write`,
/// `shared_instance_must_write_overwrite` with `forwarding_rw` and
/// `write_first_read_second`, and `stale_must_write_cross_callsite` with
/// `fwd_to_stale_wr` and `stale_wr_leaf`: 7 stored through the answer of a
/// lookup in `map` of the key 0 of `r10 - 4`, or through `r10 - 8` where it
/// answers null, then `r10 - 8` loaded and returned; 1 at `r10 - 8` and `r10
/// - 16`, each in turn the first argument a forwarded local function stores
/// 42 through and the second one it loads through; and a local function
/// forwarded the value pointer of a lookup of the key 0 of `r10 - 16` and
/// `r10 - 8`, then `r10 - 8` twice, storing 42 through the first and loading
/// through the second. `__log_level(2)` with `__msg("10: (79) r0 = *(u64
/// *)(r10 -8) // r0=fp0-8|fp0+0")`, `__log_level(2)
/// __flag(BPF_F_TEST_STATE_FREQ)` with `__msg("18: (79) r0 = *(u64 *)(r2
/// +0)         ; use: fp0-8 fp0-16")`, both under the success the loader
/// takes by default, and `__success`: the kernel loads the three programs.
const _: () = {
    #[inline(never)]
    fn stack_or_non_stack_write(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let r0 = match value {
            Some(value) => value.as_mut_ptr(),
            None => r10.wrapping_offset(-8),
        };
        store64(r0, 0, 7);
        load64(r10, -8)
    }

    #[inline(never)]
    fn write_first_read_second(r1: *mut u8, r2: *const u8) -> u64 {
        store64(r1, 0, 42);
        load64(r2, 0)
    }

    #[inline(never)]
    fn forwarding_rw(r1: *mut u8, r2: *const u8) -> u64 {
        write_first_read_second(r1, r2)
    }

    #[inline(never)]
    fn shared_instance_must_write_overwrite(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store64(r10, -8, r1);
        store64(r10, -16, r1);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        forwarding_rw(r1, r2);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-16);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        forwarding_rw(r1, r2);
        0
    }

    #[inline(never)]
    fn stale_wr_leaf(r1: *mut u8, r2: *const u8) -> u64 {
        store64(r1, 0, 42);
        load64(r2, 0)
    }

    #[inline(never)]
    fn fwd_to_stale_wr(r1: *mut u8, r2: *const u8) -> u64 {
        stale_wr_leaf(r1, r2)
    }

    #[inline(never)]
    fn stale_must_write_cross_callsite(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        store64(r10, -8, 0);
        store32(r10, -16, 0);
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        fwd_to_stale_wr(r1, r2);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let r2 = r1;
        fwd_to_stale_wr(r1, r2);
        0
    }

    holds!(
        shared_instance_must_write_overwrite,
        stale_must_write_cross_callsite,
        => [LinuxSafe, XDP]
    );
    pending!(stack_or_non_stack_write => [LinuxSafe, XDP]);
};

/// `progs/verifier_live_stack.c:2493` and `:2516`,
/// `load_acquire_dont_clear_dst` and `imprecise_fill_loses_cross_frame` with
/// `imprecise_fill_cross_frame`: `r0 = r10 - 16` stored at `r10 - 16`, `r0 =
/// load_acquire((u64 *)(r0 + 0))`, the slot reloaded into `r0` and 42 stored
/// through it; and 0 at `r10 - 8` handed to a local function that spills it
/// at its own `r10 - 8`, reloads it through `r10 + r2` with `r2 = -8` and
/// loads through it. `__log_level(2) __success __msg("*(u64 *)(r0 +0) = 42
/// ; def: fp0-16")` and `__success`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn load_acquire_dont_clear_dst(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r0 = slot.as_ptr().cast::<u8>();
        store64(r0, 0, address(r0));
        let r0: *mut u8 =
            ptr::with_exposed_provenance_mut(offset(slot.load(Acquire)));
        let _ = r0;
        let r0: *mut u8 =
            ptr::with_exposed_provenance_mut(offset(slot.load(Relaxed)));
        store64(r0, 0, 42);
        0
    }

    #[inline(never)]
    fn imprecise_fill_cross_frame(r1: *const u8) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(r1));
        let mut r1 = r10;
        let r2 = i64::from(-8_i32).cast_unsigned();
        r1 = r1.wrapping_offset(r2.cast_signed() as isize);
        let r1: *const u8 = ptr::with_exposed_provenance(offset(load64(r1, 0)));
        let _r0 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn imprecise_fill_loses_cross_frame(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        imprecise_fill_cross_frame(r1)
    }

    pending!(
        load_acquire_dont_clear_dst,
        imprecise_fill_loses_cross_frame,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_live_stack.c:2562` to `:2780`, the spills of frame
/// pointers through a register whose offset the kernel joins or loses: 0 at
/// `r10 - 24` and `r10 - 32`, `r10 - 24` spilled at `r10 - 8` and `r10 - 32`
/// at `r10 - 16`; then `r10 - 24` stored through `r10 - 8` or `r10 - 16`
/// (picked by `bpf_get_prandom_u32()`) and both spills loaded through
/// (`spill_join_with_multi_off`); `r10 - 24` stored through `r10 + r2` with
/// `r2 = -8` and `r10 - 16` loaded through (`spill_join_with_imprecise_off`);
/// the immediate 0 stored through `r10 - 8` or `r10 - 16` and `r10 - 16`
/// loaded through (`st_imm_join_with_multi_off`); `r10 - 16` spilled at `r10
/// - 8` and the immediate 0 stored through `r10 - 8`
/// (`st_imm_join_with_single_off`); and the immediate 0 stored through `r10
/// + r2` with `r2 = -8` and `r10 - 16` loaded through
/// (`st_imm_join_with_imprecise_off`). `__log_level(2) __success` with
/// `__msg("21: (79) r0 = *(u64 *)(r0 +0)         ; use: fp0-24 fp0-32")` and
/// `__msg("15: (79) r0 = *(u64 *)(r0 +0)         ; use: fp0-24 fp0-32")`,
/// `__log_level(2) __failure` with `__msg("17: (79) r0 = *(u64 *)(r0 +0)
/// ; use: fp0-32")`, and `__log_level(2) __success` with `__msg("5: (7a)
/// *(u64 *)(r1 +0) = 0	fp-8: fp0-16 -> _{{$}}")` and `__msg("13: (79) r0 =
/// *(u64 *)(r0 +0)         ; use: fp0-32")`: the kernel loads four programs
/// and ends the third, whose load reads through the 0 on one path.
const _: () = {
    #[inline(never)]
    fn spill_join_with_multi_off(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -24, 0);
        store64(r10, -32, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        store64(r10, -8, address(r1));
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-32);
        store64(r10, -16, address(r1));
        let r0 = random;
        let r1 = if r0 != 0 {
            r10.wrapping_offset(-8)
        } else {
            r10.wrapping_offset(-16)
        };
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-24);
        store64(r1, 0, address(r2));
        let r0 = load64(r10, -8);
        let _r0 = load64(ptr::with_exposed_provenance(offset(r0)), 0);
        let r0 = load64(r10, -16);
        load64(ptr::with_exposed_provenance(offset(r0)), 0)
    }

    #[inline(never)]
    fn spill_join_with_imprecise_off(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -24, 0);
        store64(r10, -32, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        store64(r10, -8, address(r1));
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-32);
        store64(r10, -16, address(r1));
        let mut r1 = r10;
        let r2 = i64::from(-8_i32).cast_unsigned();
        r1 = r1.wrapping_offset(r2.cast_signed() as isize);
        let mut r3 = r10;
        r3 = r3.wrapping_offset(-24);
        store64(r1, 0, address(r3));
        let r0 = load64(r10, -16);
        let _r0 = load64(ptr::with_exposed_provenance(offset(r0)), 0);
        0
    }

    #[inline(never)]
    fn st_imm_join_with_multi_off(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -24, 0);
        store64(r10, -32, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        store64(r10, -8, address(r1));
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-32);
        store64(r10, -16, address(r1));
        let r0 = random;
        let r1 = if r0 != 0 {
            r10.wrapping_offset(-8)
        } else {
            r10.wrapping_offset(-16)
        };
        store64(r1, 0, 0);
        let r0 = load64(r10, -16);
        let _r0 = load64(ptr::with_exposed_provenance(offset(r0)), 0);
        0
    }

    #[inline(never)]
    fn st_imm_join_with_single_off(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        store64(r10, -8, address(r2));
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        store64(r1, 0, 0);
        0
    }

    #[inline(never)]
    fn st_imm_join_with_imprecise_off(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -24, 0);
        store64(r10, -32, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        store64(r10, -8, address(r1));
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-32);
        store64(r10, -16, address(r1));
        let mut r1 = r10;
        let r2 = i64::from(-8_i32).cast_unsigned();
        r1 = r1.wrapping_offset(r2.cast_signed() as isize);
        store64(r1, 0, 0);
        let r0 = load64(r10, -16);
        let _r0 = load64(ptr::with_exposed_provenance(offset(r0)), 0);
        0
    }

    pending!(
        spill_join_with_multi_off,
        spill_join_with_imprecise_off,
        st_imm_join_with_single_off,
        st_imm_join_with_imprecise_off,
        => [LinuxSafe, XDP]
    );
    breaks!(st_imm_join_with_multi_off => [LinuxSafe, XDP]);
};

/// `progs/verifier_live_stack.c:2782`, `imprecise_dst_spill_join` with
/// `imprecise_dst_spill_join_sub`: 0 at `r10 - 24` and the value pointer of
/// a lookup of the key 0 of `r10 - 32` in `map` handed with `r10 - 24` to a
/// local function, which spills its own `r7 = r10 - 16` at its `r10 - 8`,
/// stores the value pointer through `r10 - 24` of the caller or through its
/// own `r10 - 8` (picked by `bpf_get_prandom_u32()`), reloads its `r10 - 8`
/// and stores 42 through it. `__log_level(2) __success __msg("26: (79) r0
/// = *(u64 *)(r10 -8) // r1=IMP3 r6=fp0-24 r7=fp1-16 fp-8=fp1-16|fp1+0")`:
/// the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn imprecise_dst_spill_join_sub(r1: *mut u8, r2: *mut u8) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r6 = r1;
        let r8 = r2;
        store64(r10, -16, 0);
        let mut r7 = r10;
        r7 = r7.wrapping_offset(-16);
        store64(r10, -8, address(r7));
        let r0 = bpf_get_prandom_u32();
        let mut r1 = r6;
        if r0 != 0 {
            r1 = r10;
            r1 = r1.wrapping_offset(-8);
        }
        store64(r1, 0, address(r8));
        let r0: *mut u8 =
            ptr::with_exposed_provenance_mut(offset(load64(r10, -8)));
        store64(r0, 0, 42);
        0
    }

    #[inline(never)]
    fn imprecise_dst_spill_join(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store64(r10, -24, 0);
        store32(r10, -32, 0);
        let Some(r0) = value else {
            return 0;
        };
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        let r2 = r0.as_mut_ptr();
        imprecise_dst_spill_join_sub(r1, r2);
        0
    }

    pending!(imprecise_dst_spill_join => [LinuxSafe, XDP]);
};

/// `progs/verifier_liveness_exp.c:129`, `liveness_exponential_complexity`
/// with `exp_sub1` to `exp_sub7`: the program and the local functions
/// `exp_sub1` to `exp_sub6` each call the next function 50 times, the call
/// `C(fn, off)` handing `r1 = r10 - off` for `off` from 8 to 400 by 8, and
/// `exp_sub7` returns 0, so the call tree holds `50^7` calls of `exp_sub7`.
/// `SEC("?raw_tp") __failure __log_level(2) __msg("liveness analysis
/// exceeded complexity limit")`: the kernel ends the load.
const _: () = {
    macro calls_50 {
        ($r10:ident, $callee:ident) => {
            calls_50!(
                @ $r10, $callee,
                8 16 24 32 40 48 56 64 72 80 88 96 104 112 120 128 136 144
                152 160 168 176 184 192 200 208 216 224 232 240 248 256 264
                272 280 288 296 304 312 320 328 336 344 352 360 368 376 384
                392 400
            )
        },
        (@ $r10:ident, $callee:ident, $($off:literal)*) => {
            $(
                let mut r1 = $r10;
                r1 = r1.wrapping_offset(-$off);
                $callee(r1);
            )*
        },
    }

    #[inline(never)]
    fn exp_sub7(_r1: *const u8) -> u64 {
        0
    }

    #[inline(never)]
    fn exp_sub6(_r1: *const u8) -> u64 {
        let frame = [0_u8; 400];
        let r10 = frame.as_ptr().wrapping_add(400);
        calls_50!(r10, exp_sub7);
        0
    }

    #[inline(never)]
    fn exp_sub5(_r1: *const u8) -> u64 {
        let frame = [0_u8; 400];
        let r10 = frame.as_ptr().wrapping_add(400);
        calls_50!(r10, exp_sub6);
        0
    }

    #[inline(never)]
    fn exp_sub4(_r1: *const u8) -> u64 {
        let frame = [0_u8; 400];
        let r10 = frame.as_ptr().wrapping_add(400);
        calls_50!(r10, exp_sub5);
        0
    }

    #[inline(never)]
    fn exp_sub3(_r1: *const u8) -> u64 {
        let frame = [0_u8; 400];
        let r10 = frame.as_ptr().wrapping_add(400);
        calls_50!(r10, exp_sub4);
        0
    }

    #[inline(never)]
    fn exp_sub2(_r1: *const u8) -> u64 {
        let frame = [0_u8; 400];
        let r10 = frame.as_ptr().wrapping_add(400);
        calls_50!(r10, exp_sub3);
        0
    }

    #[inline(never)]
    fn exp_sub1(_r1: *const u8) -> u64 {
        let frame = [0_u8; 400];
        let r10 = frame.as_ptr().wrapping_add(400);
        calls_50!(r10, exp_sub2);
        0
    }

    #[inline(never)]
    fn liveness_exponential_complexity(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let frame = [0_u8; 400];
        let r10 = frame.as_ptr().wrapping_add(400);
        calls_50!(r10, exp_sub1);
        0
    }

    breaks!(liveness_exponential_complexity => [LinuxSafe, XDP]);
};

/// `progs/verifier_search_pruning.c:30` and `:55`, "pointer/scalar
/// confusion in state equality check (way 1)" and "... (way 2)": past a
/// lookup of the key 0 of `r10 - 8` in `map_hash_8b` (a hash of `long long`
/// values), the program returns the 8 bytes of the value, or the frame
/// pointer `r10` where the lookup answers null. `__success
/// __failure_unpriv __msg_unpriv("R0 leaks addr as return value")
/// __retval(POINTER_VALUE)` (both): the kernel loads both programs for the
/// privileged loader and ends both for the unprivileged loader.
///
/// The unprivileged loader reads as `state_equality_check_way_1_unprivileged`
/// and `state_equality_check_way_2_unprivileged`: the kernel ends both loads
/// for it.
const _: () = {
    #[inline(never)]
    fn state_equality_check_way_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let r0 = match value {
            Some(value) => load64(value.as_ptr(), 0),
            None => address(r10),
        };
        r0
    }

    #[inline(never)]
    fn state_equality_check_way_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 8]>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let r0 = match value {
            Some(value) => load64(value.as_ptr(), 0),
            None => address(r10),
        };
        r0
    }

    #[inline(never)]
    fn state_equality_check_way_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let Some(r0) = value else {
            return address(r10);
        };
        load64(r0.as_ptr(), 0)
    }

    #[inline(never)]
    fn state_equality_check_way_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 8]>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let Some(r0) = value else {
            return address(r10);
        };
        load64(r0.as_ptr(), 0)
    }

    pending!(
        state_equality_check_way_1,
        state_equality_check_way_2,
        => [LinuxSafe, XDP]
    );
    breaks!(
        state_equality_check_way_1_unprivileged,
        state_equality_check_way_2_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_search_pruning.c:79`, "liveness pruning and write
/// screening": an `lwt_in` program compares the 4-byte `len` of `struct
/// __sk_buff` (offset 0) twice with `>= 0`, writing `r0 = 0` on the side
/// neither comparison takes, and exits. `__failure __msg("R0 !read_ok")`:
/// the kernel ends the load.
const _: () = {
    #[allow(unused_comparisons)]
    #[inline(never)]
    fn liveness_pruning_and_write_screening(
        _context: &SkBuff<BPF_PROG_TYPE_LWT_IN>,
        len: u32,
    ) -> u64 {
        let r2 = u64::from(len);
        let mut r0: Option<u64> = None;
        if r2 < 0 {
            r0 = Some(0);
        }
        if r2 < 0 {
            r0 = Some(0);
        }
        match r0 {
            Some(r0) => r0,
            None => ended(),
        }
    }

    breaks!(liveness_pruning_and_write_screening => [LinuxSafe, XDP]);
};

/// `progs/verifier_search_pruning.c:96`, "varlen_map_value_access pruning":
/// past a lookup of the key 0 of `r10 - 8` in `map_hash_48b` (a hash of
/// 48-byte `struct test_val`: `index` 0, `foo[11]` 4), the program loads
/// the first 8 bytes of the value into `r1`, keeps it where `w2 =
/// MAX_ENTRIES` (11) lies above it (signed) and writes `w1 = 0` otherwise,
/// shifts `w1 <<= 2`, moves the value pointer by it and stores
/// `offsetof(struct test_val, foo)` (4) there, returning the pointer.
/// `__failure __msg("R0 unbounded memory access") __failure_unpriv
/// __msg_unpriv("R0 leaks addr") __flag(BPF_F_ANY_ALIGNMENT)`: the kernel
/// ends the load for both loaders.
///
/// The unprivileged loader reads as
/// `varlen_map_value_access_pruning_unprivileged`: the kernel ends the load for
/// it.
const _: () = {
    #[inline(never)]
    fn varlen_map_value_access_pruning(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let Some(r0) = value else {
            return 0;
        };
        let mut r1 = load64(r0.as_ptr(), 0);
        let r2 = u64::from(11_u32);
        if r2.cast_signed() <= r1.cast_signed() {
            r1 = u64::from(0_u32);
        }
        r1 = u64::from(low32(r1) << 2);
        let mut r0 = r0.as_mut_ptr();
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn varlen_map_value_access_pruning_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let Some(r0) = value else {
            return 0;
        };
        let mut r1 = load64(r0.as_ptr(), 0);
        let r2 = u64::from(11_u32);
        if r2.cast_signed() <= r1.cast_signed() {
            r1 = u64::from(0_u32);
        }
        r1 = u64::from(low32(r1) << 2);
        let mut r0 = r0.as_mut_ptr();
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    breaks!(
        varlen_map_value_access_pruning,
        varlen_map_value_access_pruning_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_search_pruning.c:129` and `:162`, "search pruning: all
/// branches should be verified (nop operation)" and "... (invalid stack
/// access)": past a lookup of the key 0 of `r10 - 8` in `map_hash_8b`, a
/// `tracepoint` program spills `r4 = 1` where the value holds `0xbeef` and
/// `r4 = 0` otherwise at `r10 - 16`, reloads it past `bpf_ktime_get_ns` and
/// stores `0xdead` through `r6 = 0` where it reads non-zero; and a `socket`
/// program stores `r4 = 0` at `r10 - 24` where the value holds `0xbeef` and
/// at `r10 - 16` otherwise, then loads `r10 - 16` past `bpf_ktime_get_ns`.
/// `__failure __msg("R6 invalid mem access 'scalar'")`, and `__success
/// __failure_unpriv __msg_unpriv("invalid read from stack off -16+0 size
/// 8") __retval(0)`: the kernel ends the first load, and the second for the
/// unprivileged loader.
///
/// The unprivileged loader reads as
/// `be_verified_invalid_stack_access_unprivileged`: the kernel ends the load
/// for it.
const _: () = {
    #[inline(never)]
    fn should_be_verified_nop_operation(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        value: Option<&[u8; 8]>,
        ktime: u64,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        let r1: u64 = 0;
        store64(r2, 0, r1);
        let Some(r0) = value else {
            return 0;
        };
        let r3 = load64(r0.as_ptr(), 0);
        let r4: u64 = if r3 == 0xbeef { 1 } else { 0 };
        store64(r10, -16, r4);
        let r0 = ktime;
        let r5 = load64(r10, -16);
        if r5 == 0 {
            return r0;
        }
        let _r6: u64 = 0;
        let _r1: u64 = 0xdead;
        ended()
    }

    #[inline(never)]
    fn be_verified_invalid_stack_access(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 8]>,
        ktime: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 24]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(24);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        let r1: u64 = 0;
        store64(r2, 0, r1);
        let Some(r0) = value else {
            return 0;
        };
        let r3 = load64(r0.as_ptr(), 0);
        let r4: u64 = 0;
        if r3 == 0xbeef {
            store64(r10, -24, r4);
        } else {
            store64(r10, -16, r4);
        }
        let r0 = ktime;
        let _r5 = load64(r10, -16);
        r0
    }

    #[inline(never)]
    fn be_verified_invalid_stack_access_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 8]>,
        ktime: u64,
    ) -> u64 {
        unprivileged();
        let mut frame = MaybeUninit::<[u8; 24]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(24);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        let r1: u64 = 0;
        store64(r2, 0, r1);
        let Some(r0) = value else {
            return 0;
        };
        let r3 = load64(r0.as_ptr(), 0);
        let r4: u64 = 0;
        if r3 == 0xbeef {
            store64(r10, -24, r4);
        } else {
            store64(r10, -16, r4);
        }
        let r0 = ktime;
        let _r5 = load64(r10, -16);
        r0
    }

    holds!(be_verified_invalid_stack_access => [LinuxSafe, XDP]);
    breaks!(
        should_be_verified_nop_operation,
        be_verified_invalid_stack_access_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_search_pruning.c:194` and `:233`, "precision tracking for
/// u32 spill/fill" and "precision tracking for u32 spills, u64 fill": a
/// `tracepoint` program spills `w6 = 32`, or `w6 = 4` where
/// `bpf_get_prandom_u32()` answers non-zero, as 4 bytes at `r10 - 8`, fills
/// it into `r8` and loads 4 bytes at offset `r8` of the value of a lookup of
/// the key 0 of `r10 - 16` in `map_hash_8b`; and a program reaches `w3 /=
/// 0`, the division by the immediate zero, before its 4-byte spills of a
/// random number and `w7 = 0xffffffff` at `r10 - 4` and `r10 - 8`.
/// `__failure __msg("R0 min value is outside of the allowed memory
/// range")` and `__failure __msg("div by zero")`: the kernel ends both
/// loads.
const _: () = {
    #[inline(never)]
    fn tracking_for_u32_spill_fill(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        first: u64,
        second: u64,
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r0 = first;
        let mut r6 = u64::from(32_u32);
        if r0 != 0 {
            r6 = u64::from(4_u32);
        }
        let r0 = second;
        let mut _r3: u64 = 0;
        if r0 != 0 {
            _r3 = 0;
        }
        store32(r10, -8, r6);
        let r8 = load32(r10, -8);
        let r1: u64 = 0;
        store64(r10, -16, r1);
        let Some(r0) = value else {
            return 0;
        };
        let mut r0 = r0.as_ptr();
        r0 = r0.wrapping_add(offset(r8));
        let _r1 = load32(r0, 0);
        0
    }

    #[inline(never)]
    fn for_u32_spills_u64_fill(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        first: u64,
        second: u64,
    ) -> u64 {
        let _r6 = first;
        let _r7 = u64::from(0xffffffff_u32);
        let r0 = second;
        let mut _r3: u64 = 1;
        if r0 != 0 {
            _r3 = 1;
        }
        ended()
    }

    breaks!(
        tracking_for_u32_spill_fill,
        for_u32_spills_u64_fill,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_search_pruning.c:273` and `:310`, "allocated_stack" and
/// "write tracking and register parent chain bug": where
/// `bpf_get_prandom_u32()` answers non-zero, the program spills the context
/// pointer at `r10 - 8` and the random number as 1 byte at `r10 - 9` and
/// fills both, then passes four `if r0 != 0` jumps onto the next
/// instruction and returns 0; and `r10 - 8` takes `0xdeadbeef` where the
/// second `bpf_ktime_get_ns()` lies at or below the first, then 1 byte of 42
/// at `r10 - 8`, and an 8-byte load of the slot. `__success __msg("processed
/// 15 insns") __success_unpriv __retval(0)`, and `__success __failure_unpriv
/// __msg_unpriv("invalid read from stack off -8+1 size 8") __retval(0)
/// __flag(BPF_F_TEST_STATE_FREQ)`: the kernel loads the first program for
/// both loaders and ends the second for the unprivileged loader.
///
/// The unprivileged loader reads as `allocated_stack_unprivileged` and
/// `and_register_parent_chain_bug_unprivileged`: the kernel loads
/// `allocated_stack` and ends `and_register_parent_chain_bug` for it.
const _: () = {
    #[inline(never)]
    fn allocated_stack(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 9];
        let r10 = frame.as_mut_ptr().wrapping_add(9);
        let mut r6 = context;
        let mut r0 = random;
        let mut r7 = r0;
        if r0 != 0 {
            r0 = 0;
            let spilled = r6;
            r6 = spilled;
            store8(r10, -9, r7);
            r7 = load8(r10, -9);
        }
        let _ = (r6, r7);
        'l1: {
            if r0 != 0 {
                break 'l1;
            }
        }
        'l2: {
            if r0 != 0 {
                break 'l2;
            }
        }
        'l3: {
            if r0 != 0 {
                break 'l3;
            }
        }
        'l4: {
            if r0 != 0 {
                break 'l4;
            }
        }
        r0
    }

    #[inline(never)]
    fn allocated_stack_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let context = ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 9];
        let r10 = frame.as_mut_ptr().wrapping_add(9);
        let mut r6 = context;
        let mut r0 = random;
        let mut r7 = r0;
        if r0 != 0 {
            r0 = 0;
            let spilled = r6;
            r6 = spilled;
            store8(r10, -9, r7);
            r7 = load8(r10, -9);
        }
        let _ = (r6, r7);
        'l1: {
            if r0 != 0 {
                break 'l1;
            }
        }
        'l2: {
            if r0 != 0 {
                break 'l2;
            }
        }
        'l3: {
            if r0 != 0 {
                break 'l3;
            }
        }
        'l4: {
            if r0 != 0 {
                break 'l4;
            }
        }
        r0
    }

    #[inline(never)]
    fn and_register_parent_chain_bug(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        first: u64,
        second: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r6 = first;
        let r0 = second;
        if r0 <= r6 {
            let r0 = i64::from(0xdeadbeef_u32.cast_signed()).cast_unsigned();
            store64(r10, -8, r0);
        }
        let r1: u64 = 42;
        store8(r10, -8, r1);
        let _r2 = load64(r10, -8);
        0
    }

    #[inline(never)]
    fn and_register_parent_chain_bug_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        first: u64,
        second: u64,
    ) -> u64 {
        unprivileged();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r6 = first;
        let r0 = second;
        if r0 <= r6 {
            let r0 = i64::from(0xdeadbeef_u32.cast_signed()).cast_unsigned();
            store64(r10, -8, r0);
        }
        let r1: u64 = 42;
        store8(r10, -8, r1);
        let _r2 = load64(r10, -8);
        0
    }

    holds!(
        allocated_stack,
        allocated_stack_unprivileged,
        and_register_parent_chain_bug,
        => [LinuxSafe, XDP]
    );
    breaks!(and_register_parent_chain_bug_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_search_pruning.c:343`, `short_loop1`: a `kprobe` program
/// loads 2 bytes of its context (`struct pt_regs`, 168 bytes) into `r7`,
/// adds `0x1ab064b9` until `r7 & 0x702000` reads zero (`BPF_JSET` back by
/// 2), masks `r7 &= 0x1ee60e`, moves the context pointer by it and compares
/// the pointer with `0x37d2` (signed). `__failure __log_level(4)
/// __msg("BPF program is too large.")`: the kernel ends the load, the loop
/// walking past the instruction limit.
const _: () = {
    #[inline(never)]
    fn short_loop1(context: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let mut r7 = load16(r1, 0);
        loop {
            r7 = r7.wrapping_add(0x1ab064b9);
            if r7 & 0x702000 == 0 {
                break;
            }
        }
        r7 &= 0x1ee60e;
        let r7 = r1.wrapping_add(offset(r7));
        'l5: {
            if address(r7).cast_signed() > 0x37d2 {
                break 'l5;
            }
        }
        0
    }

    breaks!(short_loop1 => [LinuxSafe, XDP]);
};

/// `progs/compute_live_registers.c:22` to `:130`, `assign_chain`,
/// `arithmetics`, `store`, `load` and `endian`: `r0 = 42` moved through `r1`
/// to `r9` and back; `r1 = 7 + 7` and `r2 = 7 + 42` with `r0 = 0`; 7, then
/// `r2 = 42` twice, stored through `r1 = r10 - 8`; a load of the unwritten
/// `r10 - 8` through `r4`, returned; and `le64` of the 4-byte `len` of the
/// context, returned. `SEC("socket") __log_level(2)` with the live register
/// sets of each instruction (`__msg("0: .......... (b7) r0 = 42")` and the
/// rest), under the success the loader takes by default: the kernel loads
/// the five programs.
const _: () = {
    #[inline(never)]
    fn assign_chain(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 42;
        let r1 = r0;
        let r2 = r1;
        let r3 = r2;
        let r4 = r3;
        let r5 = r4;
        let r6 = r5;
        let r7 = r6;
        let r8 = r7;
        let r9 = r8;
        r9
    }

    #[inline(never)]
    fn arithmetics(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r1: u64 = 7;
        r1 = r1.wrapping_add(7);
        let mut r2: u64 = 7;
        let r3: u64 = 42;
        r2 = r2.wrapping_add(r3);
        let _ = (r1, r2);
        0
    }

    #[inline(never)]
    fn store(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        store64(r1, 0, 7);
        let r2: u64 = 42;
        store64(r1, 0, r2);
        store64(r1, 0, r2);
        0
    }

    #[inline(never)]
    fn load(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_ptr().cast::<u8>().wrapping_add(16);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        let r5 = load64(r4, 0);
        r4 = r4.wrapping_offset(-8);
        let _ = r4;
        r5
    }

    #[inline(never)]
    fn endian(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>, len: u32) -> u64 {
        let mut r2 = u64::from(len);
        r2 = identity(r2);
        r2
    }

    holds!(assign_chain, arithmetics, store, load, endian => [LinuxSafe, XDP]);
};

/// `progs/compute_live_registers.c:132` and `:168`, `atomic` and
/// `atomic_load_acq_store_rel`: past a lookup of the key 0 of `r10 - 8` in
/// `test_map` (an array of one `__u64`), `r1 = atomic_fetch_add((u64 *)(r0 +
/// 0), r1)` on `r1 = 1`, `lock *(u32 *)(r0 + 0) += r1`, `r1 = xchg_64(r0 +
/// 0, r1)` and `r0 = cmpxchg_64(r2 + 0, r0, r1)` on `r2 = r0; r0 = r1`, the
/// answer returned; and `store_release((u64 *)(r2 - 8), r1)` of 42 through
/// `r2 = r10`, then `r4 = load_acquire((u64 *)(r3 - 8))` through `r3 = r10`,
/// returned. `SEC("socket") __log_level(2)` with `__msg("9: .1........ (db)
/// r1 = atomic64_fetch_add((u64 *)(r0 +0), r1)")` and the live sets of the
/// second program, under the success the loader takes by default: the
/// kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn atomic(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let mut r2 = frame.as_mut_ptr().wrapping_add(8);
        r2 = r2.wrapping_offset(-8);
        let r1: u64 = 0;
        store64(r2, 0, r1);
        let Some(r0) = value else {
            return 0;
        };
        let r0 = r0.as_mut_ptr();
        let mut r1: u64 = 1;
        // SAFETY: `r0` names the 8 bytes of the `__u64` value the lookup
        // answers.
        let word = unsafe { AtomicU64::from_ptr(r0.cast::<u64>()) };
        r1 = word.fetch_add(r1, SeqCst);
        // SAFETY: `r0` names the first 4 bytes of the value.
        unsafe { AtomicU32::from_ptr(r0.cast::<u32>()) }
            .fetch_add(low32(r1), Relaxed);
        r1 = word.swap(r1, SeqCst);
        let r2 = r0;
        let mut r0 = r1;
        // SAFETY: `r2` names the 8 bytes of the value.
        r0 = unsafe { AtomicU64::from_ptr(r2.cast::<u64>()) }
            .compare_exchange(r0, r1, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        r0
    }

    #[inline(never)]
    fn atomic_load_acq_store_rel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r1: u64 = 42;
        slot.store(r1, Release);
        slot.load(Acquire)
    }

    holds!(atomic_load_acq_store_rel => [LinuxSafe, XDP]);
    pending!(atomic => [LinuxSafe, XDP]);
};

/// `progs/compute_live_registers.c:193` to `:257`, `regular_call`, `if1`,
/// `if2` and `if3_jset_bug`: `bpf_trace_printk(r10 - 8, 1)` on the unwritten
/// byte at `r10 - 8`, its answer plus `r7 = 1` returned; and `r0 = 1`,
/// replaced by `r2 = 2` unless the context pointer `r1` lies above 7 (`if r1
/// > 0x7`, `if r1 > r3` on `r3 = 7`), or returned at once unless `r1 & 0x7`
/// reads non-zero, where `r0 = r2` follows. `SEC("socket")
/// __log_level(2)` with the live register sets of each instruction, under
/// the success the loader takes by default: the kernel loads the four
/// programs for the privileged loader, which compares pointers.
const _: () = {
    #[inline(never)]
    fn regular_call(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_ptr().cast::<u8>().wrapping_add(8);
        let r7: u64 = 1;
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let r2: u64 = 1;
        let mut r0 = bpf_trace_printk(r1, u64::from(low32(r2)));
        r0 = r0.wrapping_add(r7);
        r0
    }

    #[inline(never)]
    fn if1(context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r1 = address(context);
        let mut r0: u64 = 1;
        let r2: u64 = 2;
        if r1 <= 0x7 {
            r0 = r2;
        }
        r0
    }

    #[inline(never)]
    fn if2(context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r1 = address(context);
        let mut r0: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 7;
        if r1 <= r3 {
            r0 = r2;
        }
        r0
    }

    #[inline(never)]
    fn if3_jset_bug(context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r1 = address(context);
        let mut r0: u64 = 1;
        let r2: u64 = 2;
        if r1 & 0x7 == 0 {
            return r0;
        }
        r0 = r2;
        r0
    }

    holds!(regular_call => [LinuxSafe, XDP]);
    pending!(if1, if2, if3_jset_bug => [LinuxSafe, XDP]);
};

/// `progs/compute_live_registers.c:259` to `:346`, `loop`, `gotol`,
/// `may_goto` and `ldimm64`: `r1` climbs by 1 from 0 and `r2 *= 2` from 7
/// until `if r1 > 0x7` leaves the loop to `r0 = 0`; `r0 = r2` (42) or, past
/// `if r1 > 0x7 goto +2` on the context pointer, `r0 = r3` (24), the first
/// path leaving through `gotol +1`; `r1 = 1` repeated until `may_goto +1`
/// leaves the loop to `r0 = r1`; and `r0 = 0 + (r2 = 0x7 ll)`.
/// `SEC("socket") __log_level(2)` with the live register sets of each
/// instruction, under the success the loader takes by default: the kernel
/// loads the four programs.
const _: () = {
    #[inline(never)]
    fn r#loop() -> u64 {
        let mut r1: u64 = 0;
        let mut r2: u64 = 7;
        while r1 <= 0x7 {
            r1 = r1.wrapping_add(1);
            r2 = r2.wrapping_mul(2);
        }
        let _ = r2;
        0
    }

    #[inline(never)]
    fn gotol(context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r1 = address(context);
        let r2: u64 = 42;
        let r3: u64 = 24;
        if r1 > 0x7 {
            return r3;
        }
        r2
    }

    #[inline(never)]
    fn may_goto(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        mut count: u64,
    ) -> u64 {
        loop {
            let r1: u64 = 1;
            if super::may_goto(&mut count) {
                return r1;
            }
        }
    }

    #[inline(never)]
    fn ldimm64(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 0;
        let r2: u64 = 0x7;
        r0 = r0.wrapping_add(r2);
        r0
    }

    holds!(r#loop, ldimm64 => [LinuxSafe, XDP]);
    pending!(gotol, may_goto => [LinuxSafe, XDP]);
};

/// `progs/compute_live_registers.c:348` and `:408`, `ldabs` and `subprog1`
/// with `aux1`: `r7` sums the byte at offset 42 of the packet (`r0 = *(u8
/// *)skb[42]`) and the byte at `r3 = 42` (`r0 = *(u8 *)skb[r3]`) and is
/// returned; and a local function answers `r1 + r2`, called on `r1 = 1, r2
/// = 2, r3 = 3`, the program returning 0. `SEC("socket") __log_level(2)` with
/// the live register sets of each instruction, under the success the loader
/// takes by default: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn ldabs(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let mut r7: u64 = 0;
        let Some(r0) = legacy_load::<1>(packet, 42) else {
            return 0;
        };
        r7 = r7.wrapping_add(r0);
        let r3: u64 = 42;
        let Some(r0) = legacy_load::<1>(packet, low32(r3).cast_signed()) else {
            return 0;
        };
        r7 = r7.wrapping_add(r0);
        r7
    }

    #[inline(never)]
    fn aux1(r1: u64, r2: u64) -> u64 {
        let mut r0 = r1;
        r0 = r0.wrapping_add(r2);
        r0
    }

    #[inline(never)]
    fn subprog1(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r1: u64 = 1;
        let r2: u64 = 2;
        let _r3: u64 = 3;
        aux1(r1, r2);
        0
    }

    holds!(subprog1 => [LinuxSafe, XDP]);
    pending!(ldabs => [LinuxSafe, XDP]);
};
