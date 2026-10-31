//! The unprivileged loader: the pointer leaks it ends (a pointer returned,
//! stored into a map value or the context, handed to a helper as a scalar,
//! copied in part), the pointer arithmetic and comparisons it ends, the
//! spilled pointers it keeps whole, the frame pointer every loader keeps
//! read-only, the instruction that addresses two pointer types on two paths,
//! and the Spectre v1 and v4 paths both loaders admit.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_unpriv.c`: `pseudo_btf_id_log_masks_address`,
//!   `unpriv_pseudo_func_policy`, `unpriv_return_pointer`,
//!   `unpriv_add_const_to_pointer`, `unpriv_add_pointer_to_pointer`,
//!   `unpriv_neg_pointer`, `unpriv_cmp_pointer_with_const`,
//!   `unpriv_cmp_pointer_with_pointer`, `check_that_printk_is_disallowed`,
//!   `pass_pointer_to_helper_function`, `on_stack_to_helper_function`,
//!   `mangle_pointer_on_stack_1`, `mangle_pointer_on_stack_2`,
//!   `from_stack_in_small_chunks`, `unpriv_write_pointer_into_ctx`,
//!   `unpriv_spill_fill_of_ctx`, `spill_fill_of_ctx_2`, `spill_fill_of_ctx_3`,
//!   `spill_fill_of_ctx_4`, `fill_of_different_pointers_stx`,
//!   `fill_of_different_pointers_st`, `pointers_stx_ctx_and_sock`,
//!   `different_pointers_stx_leak_sock`, `stx_sock_and_ctx_read`,
//!   `stx_sock_and_ctx_write`, `pointer_into_map_elem_value`,
//!   `alu32_mov_u32_const`, `unpriv_partial_copy_of_pointer`,
//!   `pass_pointer_to_tail_call`, `cmp_map_pointer_with_zero`,
//!   `cmp_map_pointer_with_const`, `unpriv_write_into_frame_pointer`,
//!   `unpriv_spill_fill_frame_pointer`, `unpriv_cmp_of_frame_pointer`,
//!   `unpriv_adding_of_fp_reg`, `unpriv_adding_of_fp_imm`,
//!   `unpriv_cmp_of_stack_pointer`, `unpriv_spec_v1_type_confusion`,
//!   `unpriv_ldimm64_spectre_v4`, `unpriv_spectre_v1_and_v4`,
//!   `unpriv_spectre_v1_and_v4_simple`,
//!   `unpriv_ldimm64_spectre_v1_and_v4_simple`,
//!   `unpriv_dead_helper_stack_write_nospec_result`,
//!   `stack_write_nospec_slot_index`; the tail call targets
//!   `dummy_prog_42_socket`, `dummy_prog_24_socket` and
//!   `dummy_prog_loop1_socket` (`__auxiliary`) stand in the slots of
//!   `map_prog1_socket`.
//!
//! `map_hash_8b` is a `BPF_MAP_TYPE_HASH` map of 8-byte keys and 8-byte values,
//! and `map_prog1_socket` a program array of 4 slots. The context of a `socket`
//! or `tc` program is the 192 bytes of `struct __sk_buff` (`mark` 8), and
//! the socket `bpf_sk_lookup_tcp` answers the 80 bytes of `struct bpf_sock`
//! (`mark` 16).

use core::{
    ptr,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

use super::*;

/// `BPF_SK_LOOKUP(bpf_sk_lookup_tcp)` of `progs/verifier_unpriv.c`: `struct
/// bpf_sock_tuple tuple = {}` writes `r2 = 0` as 4 bytes at `r10 - 8` and as
/// 8 bytes at `r10 - 16` to `r10 - 48`, and `sk = bpf_sk_lookup_tcp(ctx,
/// &tuple, sizeof tuple, 0, 0)` takes the 36 bytes of the tuple at `r10 -
/// 48`.
#[inline(always)]
fn sk_lookup_tcp(
    context: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    r10: *mut u8,
) -> *const u8 {
    let context = context.cast::<u8>();
    let r2: u64 = 0;
    store32(r10, -8, r2);
    store64(r10, -16, r2);
    store64(r10, -24, r2);
    store64(r10, -32, r2);
    store64(r10, -40, r2);
    store64(r10, -48, r2);
    let r2 = r10.wrapping_offset(-48);
    let r3: u32 = 36;
    let r4: u64 = 0;
    let r5: u64 = 0;
    (bpf_sk_lookup_tcp(context, r2, u64::from(r3), r4, r5)).cast()
}

/// `progs/verifier_unpriv.c:82`, `pseudo_btf_id_log_masks_address` ("unpriv:
/// pseudo btf id log masks address"): `r1 = bpf_prog_active ll` loads the
/// address of the kernel variable `bpf_prog_active`, and the program
/// returns 0. `__success_unpriv __msg_unpriv("0: (18) r1 = 0x0")
/// __not_msg_unpriv("0: (18) r1 = 0x{{[1-9a-f][0-9a-f]*}}")
/// __retval_unpriv(0) __log_level(2)`: the kernel loads the program for the
/// unprivileged loader, the one the program states.
///
/// The unprivileged loader reads as
/// `pseudo_btf_id_log_masks_address_unprivileged`: the kernel loads the program
/// for it.
const _: () = {
    #[inline(never)]
    fn pseudo_btf_id_log_masks_address(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        bpf_prog_active: &i32,
    ) -> u64 {
        let _r1 = ptr::from_ref(bpf_prog_active);
        0
    }

    #[inline(never)]
    fn pseudo_btf_id_log_masks_address_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        bpf_prog_active: &i32,
    ) -> u64 {
        unprivileged();
        let _r1 = ptr::from_ref(bpf_prog_active);
        0
    }

    holds!(
        pseudo_btf_id_log_masks_address,
        pseudo_btf_id_log_masks_address_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_unpriv.c:104`, `unpriv_pseudo_func_policy` ("unpriv:
/// pseudo function policy diagnostic"): `bpf_loop(1, pseudo_func_callback,
/// NULL, 0)` hands the local function `pseudo_func_callback`, which returns
/// 0, to the helper through the `ld_imm64` of `BPF_PSEUDO_FUNC`, and the
/// program returns 0. `__success __failure_unpriv __msg_unpriv("loading/
/// calling other bpf or kernel functions") __not_msg_unpriv("BPF-to-BPF
/// function call") __msg_unpriv("policy check failed for BPF function
/// reference") __msg_unpriv("avoid BPF function references in
/// unprivileged")`: the kernel ends the load for the unprivileged loader.
///
/// The unprivileged loader reads as `unpriv_pseudo_func_policy_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    #[inline(never)]
    extern "C" fn pseudo_func_callback(_index: u64, _ctx: *mut u8) -> i64 {
        0
    }

    #[inline(never)]
    fn unpriv_pseudo_func_policy(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        bpf_loop(1, pseudo_func_callback, ptr::null_mut(), 0);
        0
    }

    #[inline(never)]
    fn unpriv_pseudo_func_policy_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        bpf_loop(1, pseudo_func_callback, ptr::null_mut(), 0);
        0
    }

    pending!(unpriv_pseudo_func_policy => [LinuxSafe, XDP]);
    breaks!(unpriv_pseudo_func_policy_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_unpriv.c:117`, `unpriv_return_pointer` ("unpriv: return
/// pointer"): `r0 = r10; exit` returns the frame pointer. `__success
/// __failure_unpriv __msg_unpriv("R0 leaks addr") __retval(POINTER_VALUE)`:
/// the kernel ends the load for the unprivileged loader.
///
/// The unprivileged loader reads as `unpriv_return_pointer_unprivileged`: the
/// kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn unpriv_return_pointer(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let frame = [0_u8; 0];
        let r10 = frame.as_ptr();
        let r0 = r10;
        address(r0)
    }

    #[inline(never)]
    fn unpriv_return_pointer_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let frame = [0_u8; 0];
        let r10 = frame.as_ptr();
        let r0 = r10;
        address(r0)
    }

    pending!(unpriv_return_pointer => [LinuxSafe, XDP]);
    breaks!(unpriv_return_pointer_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_unpriv.c:129`, `unpriv_add_const_to_pointer` ("unpriv:
/// add const to pointer"): `r1 += 8` moves the context pointer, and the
/// program returns 0. `__success __success_unpriv __retval(0)`: the kernel
/// loads the program for both loaders.
///
/// The unprivileged loader reads as `unpriv_add_const_to_pointer_unprivileged`:
/// the kernel loads the program for it.
const _: () = {
    #[inline(never)]
    fn unpriv_add_const_to_pointer(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let _r1 = context.wrapping_add(8);
        0
    }

    #[inline(never)]
    fn unpriv_add_const_to_pointer_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = ptr::from_ref(context).cast::<u8>();
        let _r1 = context.wrapping_add(8);
        0
    }

    holds!(
        unpriv_add_const_to_pointer,
        unpriv_add_const_to_pointer_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_unpriv.c:141`, `unpriv_add_pointer_to_pointer` ("unpriv:
/// add pointer to pointer"): `r1 += r10` adds the frame pointer to the
/// context pointer. `__failure __msg("R1 pointer += pointer")
/// __failure_unpriv`: the kernel ends the load for both loaders.
///
/// The unprivileged loader reads as
/// `unpriv_add_pointer_to_pointer_unprivileged`: the kernel ends the load for
/// it.
const _: () = {
    #[inline(never)]
    fn unpriv_add_pointer_to_pointer(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let frame = [0_u8; 0];
        let r10 = frame.as_ptr();
        let _r1 = context.wrapping_add(offset(address(r10)));
        0
    }

    #[inline(never)]
    fn unpriv_add_pointer_to_pointer_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = ptr::from_ref(context).cast::<u8>();
        let frame = [0_u8; 0];
        let r10 = frame.as_ptr();
        let _r1 = context.wrapping_add(offset(address(r10)));
        0
    }

    breaks!(
        unpriv_add_pointer_to_pointer,
        unpriv_add_pointer_to_pointer_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_unpriv.c:154`, `unpriv_neg_pointer` ("unpriv: neg
/// pointer"): `r1 = -r1` negates the context pointer. `__success
/// __failure_unpriv __msg_unpriv("R1 pointer arithmetic") __retval(0)`: the
/// kernel ends the load for the unprivileged loader.
///
/// The unprivileged loader reads as `unpriv_neg_pointer_unprivileged`: the
/// kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn unpriv_neg_pointer(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let _r1 = address(context).wrapping_neg();
        0
    }

    #[inline(never)]
    fn unpriv_neg_pointer_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = ptr::from_ref(context).cast::<u8>();
        let _r1 = address(context).wrapping_neg();
        0
    }

    pending!(unpriv_neg_pointer => [LinuxSafe, XDP]);
    breaks!(unpriv_neg_pointer_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_unpriv.c:167` and `:180`, `unpriv_cmp_pointer_with_const`
/// ("unpriv: cmp pointer with const") and `unpriv_cmp_pointer_with_pointer`
/// ("unpriv: cmp pointer with pointer"): `if r1 == 0 goto l0` and `if r1 ==
/// r10 goto l0` compare the context pointer, each jump landing on the next
/// instruction. `__success __failure_unpriv __msg_unpriv("R1 pointer
/// comparison") __retval(0)` and `__success __failure_unpriv
/// __msg_unpriv("R10 pointer comparison") __retval(0)`: the kernel ends both
/// loads for the unprivileged loader.
///
/// The unprivileged loader reads as
/// `unpriv_cmp_pointer_with_const_unprivileged` and
/// `unpriv_cmp_pointer_with_pointer_unprivileged`: the kernel ends both loads
/// for it.
const _: () = {
    #[inline(never)]
    fn unpriv_cmp_pointer_with_const(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r1 = address(context);
        'l0: {
            if r1 == 0 {
                break 'l0;
            }
        }
        0
    }

    #[inline(never)]
    fn unpriv_cmp_pointer_with_const_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = ptr::from_ref(context).cast::<u8>();
        let r1 = address(context);
        'l0: {
            if r1 == 0 {
                break 'l0;
            }
        }
        0
    }

    #[inline(never)]
    fn unpriv_cmp_pointer_with_pointer(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let frame = [0_u8; 0];
        let r10 = address(frame.as_ptr());
        let r1 = address(context);
        'l0: {
            if r1 == r10 {
                break 'l0;
            }
        }
        0
    }

    #[inline(never)]
    fn unpriv_cmp_pointer_with_pointer_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = ptr::from_ref(context).cast::<u8>();
        let frame = [0_u8; 0];
        let r10 = address(frame.as_ptr());
        let r1 = address(context);
        'l0: {
            if r1 == r10 {
                break 'l0;
            }
        }
        0
    }

    pending!(
        unpriv_cmp_pointer_with_const,
        unpriv_cmp_pointer_with_pointer,
        => [LinuxSafe, XDP]
    );
    breaks!(
        unpriv_cmp_pointer_with_const_unprivileged,
        unpriv_cmp_pointer_with_pointer_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_unpriv.c:193`, `check_that_printk_is_disallowed`
/// ("unpriv: check that printk is disallowed"): a `tracepoint` program
/// writes 8 zero bytes at `r10 - 8` and hands them to `bpf_trace_printk` as
/// an 8-byte format, `r3` holding the same pointer. `SEC("tracepoint")
/// __success`: the kernel loads the program for the privileged loader, the
/// one the program type admits.
const _: () = {
    #[inline(never)]
    fn check_that_printk_is_disallowed(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let r1 = r10.wrapping_offset(-8);
        let r2: u64 = 8;
        let _r3 = r1;
        bpf_trace_printk(r1, u64::from(low32(r2)));
        0
    }

    holds!(check_that_printk_is_disallowed => [LinuxSafe, XDP]);
};

/// `progs/verifier_unpriv.c:213`, `pass_pointer_to_helper_function`
/// ("unpriv: pass pointer to helper function"): the 8-byte zero key at `r10
/// - 8` goes to `bpf_map_update_elem` on `map_hash_8b` as key and value,
/// and the frame pointer `r4` as `flags`. `__success __failure_unpriv
/// __msg_unpriv("R4 leaks addr") __retval(0)`: the kernel ends the load for
/// the unprivileged loader.
///
/// The unprivileged loader reads as
/// `pass_pointer_to_helper_function_unprivileged`: the kernel ends the load for
/// it.
const _: () = {
    static MAP_HASH_8B: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 1, 0);

    #[inline(never)]
    fn pass_pointer_to_helper_function(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let r2 = r10.wrapping_offset(-8);
        let r3 = r2;
        let r4 = r2;
        bpf_map_update_elem(map_hash_8b, r2, r3, address(r4));
        0
    }

    #[inline(never)]
    fn pass_pointer_to_helper_function_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_hash_8b = &raw const MAP_HASH_8B;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let r2 = r10.wrapping_offset(-8);
        let r3 = r2;
        let r4 = r2;
        bpf_map_update_elem(map_hash_8b, r2, r3, address(r4));
        0
    }

    pending!(pass_pointer_to_helper_function => [LinuxSafe, XDP]);
    breaks!(pass_pointer_to_helper_function_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_unpriv.c:236`, `on_stack_to_helper_function` ("unpriv:
/// indirectly pass pointer on stack to helper function"): the frame pointer
/// spilled at `r10 - 8` goes to `bpf_map_lookup_elem` on `map_hash_8b` as
/// the key. `__success __failure_unpriv __msg_unpriv("invalid read from
/// stack R2 off -8+0 size 8") __retval(0)`: the kernel ends the load for
/// the unprivileged loader.
///
/// The unprivileged loader reads as `on_stack_to_helper_function_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    static MAP_HASH_8B: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 1, 0);

    #[inline(never)]
    fn on_stack_to_helper_function(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(r10));
        let r2 = r10.wrapping_offset(-8);
        let _r0 = bpf_map_lookup_elem(map_hash_8b, r2);
        0
    }

    #[inline(never)]
    fn on_stack_to_helper_function_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_hash_8b = &raw const MAP_HASH_8B;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(r10));
        let r2 = r10.wrapping_offset(-8);
        let _r0 = bpf_map_lookup_elem(map_hash_8b, r2);
        0
    }

    pending!(on_stack_to_helper_function => [LinuxSafe, XDP]);
    breaks!(on_stack_to_helper_function_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_unpriv.c:257`, `:272` and `:287`,
/// `mangle_pointer_on_stack_1` ("unpriv: mangle pointer on stack 1"),
/// `mangle_pointer_on_stack_2` ("... 2") and `from_stack_in_small_chunks`
/// ("unpriv: read pointer from stack in small chunks"): the frame pointer
/// spilled at `r10 - 8`, then a 4-byte store of 0 at `r10 - 8`, a 1-byte
/// store of 0 at `r10 - 1`, or a 4-byte load at `r10 - 8`. `__success
/// __failure_unpriv __msg_unpriv("attempt to corrupt spilled") __retval(0)`
/// (twice) and `__failure __msg("invalid size") __failure_unpriv`: the
/// kernel ends the first two loads for the unprivileged loader and the
/// third for both loaders.
///
/// The unprivileged loader reads as `mangle_pointer_on_stack_1_unprivileged`,
/// `mangle_pointer_on_stack_2_unprivileged` and
/// `from_stack_in_small_chunks_unprivileged`: the kernel ends the loads for it.
const _: () = {
    #[inline(never)]
    fn mangle_pointer_on_stack_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(r10));
        let r0: u64 = 0;
        store32(r10, -8, r0);
        0
    }

    #[inline(never)]
    fn mangle_pointer_on_stack_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(r10));
        let r0: u64 = 0;
        store32(r10, -8, r0);
        0
    }

    #[inline(never)]
    fn mangle_pointer_on_stack_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(r10));
        let r0: u64 = 0;
        store8(r10, -1, r0);
        0
    }

    #[inline(never)]
    fn mangle_pointer_on_stack_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(r10));
        let r0: u64 = 0;
        store8(r10, -1, r0);
        0
    }

    #[inline(never)]
    fn from_stack_in_small_chunks(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(r10));
        let _r0 = load32(r10, -8);
        0
    }

    #[inline(never)]
    fn from_stack_in_small_chunks_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, address(r10));
        let _r0 = load32(r10, -8);
        0
    }

    pending!(
        mangle_pointer_on_stack_1,
        mangle_pointer_on_stack_2,
        => [LinuxSafe, XDP]
    );
    breaks!(
        mangle_pointer_on_stack_1_unprivileged,
        mangle_pointer_on_stack_2_unprivileged,
        from_stack_in_small_chunks,
        from_stack_in_small_chunks_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_unpriv.c:301`, `unpriv_write_pointer_into_ctx` ("unpriv:
/// write pointer into ctx"): `*(u64 *)(r1 + 0) = r1` stores the context
/// pointer as 8 bytes into `len` (0), a 4-byte field the `socket` program
/// keeps read-only. `__failure __msg("invalid bpf_context access")
/// __failure_unpriv __msg_unpriv("R1 leaks addr")`: the kernel ends the
/// load for both loaders.
///
/// The unprivileged loader reads as
/// `unpriv_write_pointer_into_ctx_unprivileged`: the kernel ends the load for
/// it.
const _: () = {
    #[inline(never)]
    fn unpriv_write_pointer_into_ctx(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn unpriv_write_pointer_into_ctx_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        ended()
    }

    breaks!(
        unpriv_write_pointer_into_ctx,
        unpriv_write_pointer_into_ctx_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_unpriv.c:314`, `unpriv_spill_fill_of_ctx` ("unpriv:
/// spill/fill of ctx"): `r6 = r10 - 8` spills the context pointer through
/// `r6` and fills it back into `r1`, and the program returns 0. `__success
/// __success_unpriv __retval(0)`: the kernel loads the program for both
/// loaders.
///
/// The unprivileged loader reads as `unpriv_spill_fill_of_ctx_unprivileged`:
/// the kernel loads the program for it.
const _: () = {
    #[inline(never)]
    fn unpriv_spill_fill_of_ctx(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let slot = context;
        let _r1 = slot;
        0
    }

    #[inline(never)]
    fn unpriv_spill_fill_of_ctx_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = ptr::from_ref(context).cast::<u8>();
        let slot = context;
        let _r1 = slot;
        0
    }

    holds!(
        unpriv_spill_fill_of_ctx,
        unpriv_spill_fill_of_ctx_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_unpriv.c:329`, `:347` and `:365`, `spill_fill_of_ctx_2`
/// to `spill_fill_of_ctx_4` ("unpriv: spill/fill of ctx 2" to "... 4"): a
/// `tc` program spills the context pointer at `r10 - 8` through `r6`, fills
/// it back into `r1` and calls `bpf_get_hash_recalc`; the third program
/// spills the frame pointer over the slot before the fill, and the fourth
/// adds 1 to the slot (`lock *(u64 *)(r10 - 8) += r0`) before the fill.
/// `__success __retval(0)`, `__failure __msg("R1 type=fp expected=ctx")`
/// and `__failure __msg("R1 type=scalar expected=ctx")`: the kernel loads
/// the first program and ends the load of the other two.
const _: () = {
    #[inline(never)]
    fn spill_fill_of_ctx_2(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let slot = context;
        let r1 = slot;
        bpf_get_hash_recalc(r1);
        0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn spill_fill_of_ctx_3(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let frame = [0_u8; 8];
        let r10 = frame.as_ptr().wrapping_add(8);
        let mut slot = context;
        slot = r10;
        let r1 = slot;
        bpf_get_hash_recalc(r1)
    }

    #[inline(never)]
    fn spill_fill_of_ctx_4(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let slot = AtomicU64::new(address(context));
        let r0: u64 = 1;
        slot.fetch_add(r0, Relaxed);
        let r1 = slot.load(Relaxed);
        bpf_get_hash_recalc(ptr::with_exposed_provenance(offset(r1)))
    }

    holds!(spill_fill_of_ctx_2 => [LinuxSafe, XDP]);
    breaks!(spill_fill_of_ctx_3, spill_fill_of_ctx_4 => [LinuxSafe, XDP]);
};

/// `progs/verifier_unpriv.c:384` and `:411`, `fill_of_different_pointers_stx`
/// ("unpriv: spill/fill of different pointers stx") and
/// `fill_of_different_pointers_st` ("... st"): a `tc` program spills the
/// frame pointer `r10 - 16` at `r10 - 8` where the context pointer `r1`
/// stands non-null and the context pointer where it stands null, fills the
/// slot back into `r1` and stores 42 as 4 bytes at `mark` (8) through it,
/// from `r3` (`BPF_STX_MEM`) or as an immediate (`BPF_ST_MEM(BPF_W,
/// BPF_REG_1, offsetof(struct __sk_buff, mark), 42)`). `__failure
/// __msg("same insn cannot be used with different pointers")` (twice): the
/// kernel ends both loads.
const _: () = {
    #[inline(never)]
    #[allow(unused_assignments)]
    fn fill_of_different_pointers_stx(
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r3: u64 = 42;
        let r1 = ptr::from_mut(context).cast::<u8>();
        let mut slot = ptr::null_mut();
        'l0: {
            if r1.is_null() {
                break 'l0;
            }
            let r2 = r10.wrapping_offset(-16);
            slot = r2;
        }
        'l1: {
            if !r1.is_null() {
                break 'l1;
            }
            slot = r1;
        }
        let r1 = slot;
        store32(r1, 8, r3);
        0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn fill_of_different_pointers_st(
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1 = ptr::from_mut(context).cast::<u8>();
        let mut slot = ptr::null_mut();
        'l0: {
            if r1.is_null() {
                break 'l0;
            }
            let r2 = r10.wrapping_offset(-16);
            slot = r2;
        }
        'l1: {
            if !r1.is_null() {
                break 'l1;
            }
            slot = r1;
        }
        let r1 = slot;
        store32(r1, 8, 42);
        0
    }

    breaks!(
        fill_of_different_pointers_stx,
        fill_of_different_pointers_st,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_unpriv.c:436`, `:475`, `:511` and `:548`,
/// `pointers_stx_ctx_and_sock` ("unpriv: spill/fill of different pointers
/// stx - ctx and sock"), `different_pointers_stx_leak_sock` ("... - leak
/// sock"), `stx_sock_and_ctx_read` ("... - sock and ctx (read)") and
/// `stx_sock_and_ctx_write` ("... - sock and ctx (write)"): a `tc` program
/// takes the socket of `bpf_sk_lookup_tcp` into `r2` and spills at `r10 -
/// 8` the socket where the context pointer `r1` stands non-null and the
/// context pointer where it stands null (the first two programs), or the
/// context pointer where it stands non-null and the socket where it stands
/// null (the last two), then fills the slot back into `r1`. The first
/// program stores 42 at `mark` of `struct __sk_buff` (8) through it and
/// releases it where it stands non-null; the second stores the same and
/// returns the socket unreleased; the third loads `mark` of `struct
/// bpf_sock` (16) where it stands non-null and releases it, and the fourth
/// stores 42 there and releases it. `__failure __msg("type=ctx
/// expected=sock")`, `__failure __msg("Unreleased reference")`, `__failure
/// __msg("same insn cannot be used with different pointers")` and
/// `__failure __msg("cannot write into sock")`: the kernel ends the four
/// loads.
const _: () = {
    #[inline(never)]
    #[allow(unused_assignments)]
    fn pointers_stx_ctx_and_sock(
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r8 = ptr::from_mut(context).cast::<u8>();
        let r0 = sk_lookup_tcp(r8.cast(), r10);
        let r2 = r0.cast_mut();
        let r1 = r8;
        let mut slot = ptr::null_mut();
        'l0: {
            if r1.is_null() {
                break 'l0;
            }
            slot = r2;
        }
        'l1: {
            if !r1.is_null() {
                break 'l1;
            }
            slot = r1;
        }
        let r1 = slot;
        let r3: u64 = 42;
        store32(r1, 8, r3);
        'l2: {
            if r1.is_null() {
                break 'l2;
            }
            bpf_sk_release(r1.cast());
        }
        0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn different_pointers_stx_leak_sock(
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r8 = ptr::from_mut(context).cast::<u8>();
        let r0 = sk_lookup_tcp(r8.cast(), r10);
        let r2 = r0.cast_mut();
        let r1 = r8;
        let mut slot = ptr::null_mut();
        'l0: {
            if r1.is_null() {
                break 'l0;
            }
            slot = r2;
        }
        'l1: {
            if !r1.is_null() {
                break 'l1;
            }
            slot = r1;
        }
        let r1 = slot;
        let r3: u64 = 42;
        store32(r1, 8, r3);
        address(r0)
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn stx_sock_and_ctx_read(
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r8 = ptr::from_mut(context).cast::<u8>();
        let r0 = sk_lookup_tcp(r8.cast(), r10);
        let r2 = r0.cast_mut();
        let r1 = r8;
        let mut slot = ptr::null_mut();
        'l0: {
            if r1.is_null() {
                break 'l0;
            }
            slot = r1;
        }
        'l1: {
            if !r1.is_null() {
                break 'l1;
            }
            slot = r2;
        }
        let r1 = slot;
        'l2: {
            if r1.is_null() {
                break 'l2;
            }
            let _r3 = load32(r1, 16);
            bpf_sk_release(r1.cast());
        }
        0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn stx_sock_and_ctx_write(
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r8 = ptr::from_mut(context).cast::<u8>();
        let r0 = sk_lookup_tcp(r8.cast(), r10);
        let r2 = r0.cast_mut();
        let r1 = r8;
        let mut slot = ptr::null_mut();
        'l0: {
            if r1.is_null() {
                break 'l0;
            }
            slot = r1;
        }
        'l1: {
            if !r1.is_null() {
                break 'l1;
            }
            slot = r2;
        }
        let r1 = slot;
        'l2: {
            if r1.is_null() {
                break 'l2;
            }
            let r3: u64 = 42;
            store32(r1, 16, r3);
            bpf_sk_release(r1.cast());
        }
        0
    }

    breaks!(
        pointers_stx_ctx_and_sock,
        different_pointers_stx_leak_sock,
        stx_sock_and_ctx_read,
        stx_sock_and_ctx_write,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_unpriv.c:588`, `pointer_into_map_elem_value` ("unpriv:
/// write pointer into map elem value"): the value `bpf_map_lookup_elem`
/// answers for the zero key of `map_hash_8b` takes its own address as 8
/// bytes past the null check, and `exit` returns `r0`. `__success
/// __failure_unpriv __msg_unpriv("R0 leaks addr") __retval(0)`: the kernel
/// ends the load for the unprivileged loader.
///
/// The unprivileged loader reads as `pointer_into_map_elem_value_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn pointer_into_map_elem_value(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr();
        store64(r0, 0, address(r0));
        address(r0)
    }

    #[inline(never)]
    fn pointer_into_map_elem_value_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr();
        store64(r0, 0, address(r0));
        address(r0)
    }

    pending!(pointer_into_map_elem_value => [LinuxSafe, XDP]);
    breaks!(pointer_into_map_elem_value_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_unpriv.c:610`, `alu32_mov_u32_const` ("alu32: mov u32
/// const"): `w7 = 0; w7 ^= w7; w0 = w7` leaves `r0` at 0, so the 8-byte load
/// through the scalar `r7` past `if r0 == 0 goto l0` stands dead.
/// `__success __success_unpriv __retval(0)`, with the unprivileged
/// translation `nospec` and `goto pc-1` in place of the dead load: the
/// kernel loads the program for both loaders.
///
/// The unprivileged loader reads as `alu32_mov_u32_const_unprivileged`: the
/// kernel loads the program for it.
const _: () = {
    #[inline(never)]
    fn alu32_mov_u32_const(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut w7: u32 = 0;
        w7 ^= w7;
        let r0 = u64::from(w7);
        if r0 != 0 {
            return ended();
        }
        r0
    }

    #[inline(never)]
    fn alu32_mov_u32_const_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut w7: u32 = 0;
        w7 ^= w7;
        let r0 = u64::from(w7);
        if r0 != 0 {
            return ended();
        }
        r0
    }

    holds!(
        alu32_mov_u32_const,
        alu32_mov_u32_const_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_unpriv.c:632`, `unpriv_partial_copy_of_pointer`
/// ("unpriv: partial copy of pointer"): `w1 = w10` copies the low 32 bits of
/// the frame pointer. `__success __failure_unpriv __msg_unpriv("R10 partial
/// copy") __retval(0)`: the kernel ends the load for the unprivileged
/// loader.
///
/// The unprivileged loader reads as
/// `unpriv_partial_copy_of_pointer_unprivileged`: the kernel ends the load for
/// it.
const _: () = {
    #[inline(never)]
    fn unpriv_partial_copy_of_pointer(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let frame = [0_u8; 0];
        let r10 = frame.as_ptr();
        let _w1 = low32(address(r10));
        0
    }

    #[inline(never)]
    fn unpriv_partial_copy_of_pointer_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let frame = [0_u8; 0];
        let r10 = frame.as_ptr();
        let _w1 = low32(address(r10));
        0
    }

    pending!(unpriv_partial_copy_of_pointer => [LinuxSafe, XDP]);
    breaks!(unpriv_partial_copy_of_pointer_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_unpriv.c:645`, `pass_pointer_to_tail_call` ("unpriv: pass
/// pointer to tail_call"): `bpf_tail_call` on `map_prog1_socket` takes the
/// context pointer `r3 = r1` as its index. `__success __failure_unpriv
/// __msg_unpriv("R3 leaks addr into helper") __retval(0)`: the kernel ends
/// the load for the unprivileged loader.
///
/// The unprivileged loader reads as `pass_pointer_to_tail_call_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    static MAP_PROG1_SOCKET: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 4, 0);

    #[inline(never)]
    fn pass_pointer_to_tail_call(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_prog1_socket = &raw const MAP_PROG1_SOCKET;
        let context = ptr::from_ref(context).cast::<u8>();
        let r3 = context;
        bpf_tail_call(context, map_prog1_socket, u64::from(low32(address(r3))));
        0
    }

    #[inline(never)]
    fn pass_pointer_to_tail_call_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_prog1_socket = &raw const MAP_PROG1_SOCKET;
        let context = ptr::from_ref(context).cast::<u8>();
        let r3 = context;
        bpf_tail_call(context, map_prog1_socket, u64::from(low32(address(r3))));
        0
    }

    pending!(pass_pointer_to_tail_call => [LinuxSafe, XDP]);
    breaks!(pass_pointer_to_tail_call_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_unpriv.c:663` and `:679`, `cmp_map_pointer_with_zero`
/// ("unpriv: cmp map pointer with zero") and `cmp_map_pointer_with_const`
/// ("unpriv: cmp map pointer with const"): `r1 = map_hash_8b ll`, then `if
/// r1 == 0 goto l0` or `if r1 == 0x0000beef goto l0`, each jump landing on
/// the next instruction. `__success __success_unpriv __retval(0)` and
/// `__success __failure_unpriv __msg_unpriv("R1 pointer comparison
/// prohibited") __retval(0)`: the kernel loads the first program for both
/// loaders and ends the second for the unprivileged loader.
///
/// The unprivileged loader reads as `cmp_map_pointer_with_zero_unprivileged`
/// and `cmp_map_pointer_with_const_unprivileged`: the kernel loads
/// `cmp_map_pointer_with_zero` and ends `cmp_map_pointer_with_const` for it.
const _: () = {
    static MAP_HASH_8B: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 1, 0);

    #[inline(never)]
    fn cmp_map_pointer_with_zero(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = &raw const MAP_HASH_8B;
        'l0: {
            if r1.is_null() {
                break 'l0;
            }
        }
        0
    }

    #[inline(never)]
    fn cmp_map_pointer_with_zero_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let r1 = &raw const MAP_HASH_8B;
        'l0: {
            if r1.is_null() {
                break 'l0;
            }
        }
        0
    }

    #[inline(never)]
    fn cmp_map_pointer_with_const(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let r1 = address(map_hash_8b);
        'l0: {
            if r1 == 0x0000beef {
                break 'l0;
            }
        }
        0
    }

    #[inline(never)]
    fn cmp_map_pointer_with_const_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_hash_8b = &raw const MAP_HASH_8B;
        let r1 = address(map_hash_8b);
        'l0: {
            if r1 == 0x0000beef {
                break 'l0;
            }
        }
        0
    }

    holds!(
        cmp_map_pointer_with_zero,
        cmp_map_pointer_with_zero_unprivileged,
        => [LinuxSafe, XDP]
    );
    pending!(cmp_map_pointer_with_const => [LinuxSafe, XDP]);
    breaks!(cmp_map_pointer_with_const_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_unpriv.c:695` and `:708`, `unpriv_write_into_frame_pointer`
/// ("unpriv: write into frame pointer") and `unpriv_spill_fill_frame_pointer`
/// ("unpriv: spill/fill frame pointer"): `r10 = r1`, and the frame pointer
/// spilled at `r10 - 8` through `r6` and filled back into `r10`. `__failure
/// __msg("frame pointer is read only") __failure_unpriv` (twice): the
/// kernel ends both loads for both loaders.
///
/// The unprivileged loader reads as
/// `unpriv_write_into_frame_pointer_unprivileged` and
/// `unpriv_spill_fill_frame_pointer_unprivileged`: the kernel ends both loads
/// for it.
const _: () = {
    #[inline(never)]
    fn unpriv_write_into_frame_pointer(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn unpriv_write_into_frame_pointer_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        ended()
    }

    #[inline(never)]
    fn unpriv_spill_fill_frame_pointer(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r6 = r10.wrapping_offset(-8);
        store64(r6, 0, address(r10));
        ended()
    }

    #[inline(never)]
    fn unpriv_spill_fill_frame_pointer_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r6 = r10.wrapping_offset(-8);
        store64(r6, 0, address(r10));
        ended()
    }

    breaks!(
        unpriv_write_into_frame_pointer,
        unpriv_write_into_frame_pointer_unprivileged,
        unpriv_spill_fill_frame_pointer,
        unpriv_spill_fill_frame_pointer_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_unpriv.c:724` and `:769`, `unpriv_cmp_of_frame_pointer`
/// ("unpriv: cmp of frame pointer") and `unpriv_cmp_of_stack_pointer`
/// ("unpriv: cmp of stack pointer"): `if r10 == 0 goto l0`, and `r2 = r10;
/// r2 += -8; if r2 == 0 goto l0`, each jump landing on the next
/// instruction. `__success __failure_unpriv __msg_unpriv("R10 pointer
/// comparison") __retval(0)` and `__success __failure_unpriv
/// __msg_unpriv("R2 pointer comparison") __retval(0)`: the kernel ends both
/// loads for the unprivileged loader.
///
/// The unprivileged loader reads as `unpriv_cmp_of_frame_pointer_unprivileged`
/// and `unpriv_cmp_of_stack_pointer_unprivileged`: the kernel ends both loads
/// for it.
const _: () = {
    #[inline(never)]
    fn unpriv_cmp_of_frame_pointer(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let frame = [0_u8; 0];
        let r10 = frame.as_ptr();
        'l0: {
            if address(r10) == 0 {
                break 'l0;
            }
        }
        0
    }

    #[inline(never)]
    fn unpriv_cmp_of_frame_pointer_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let frame = [0_u8; 0];
        let r10 = frame.as_ptr();
        'l0: {
            if address(r10) == 0 {
                break 'l0;
            }
        }
        0
    }

    #[inline(never)]
    fn unpriv_cmp_of_stack_pointer(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let frame = [0_u8; 8];
        let r10 = frame.as_ptr().wrapping_add(8);
        let r2 = r10.wrapping_offset(-8);
        'l0: {
            if address(r2) == 0 {
                break 'l0;
            }
        }
        0
    }

    #[inline(never)]
    fn unpriv_cmp_of_stack_pointer_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let frame = [0_u8; 8];
        let r10 = frame.as_ptr().wrapping_add(8);
        let r2 = r10.wrapping_offset(-8);
        'l0: {
            if address(r2) == 0 {
                break 'l0;
            }
        }
        0
    }

    pending!(
        unpriv_cmp_of_frame_pointer,
        unpriv_cmp_of_stack_pointer,
        => [LinuxSafe, XDP]
    );
    breaks!(
        unpriv_cmp_of_frame_pointer_unprivileged,
        unpriv_cmp_of_stack_pointer_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_unpriv.c:737` and `:753`, `unpriv_adding_of_fp_reg`
/// ("unpriv: adding of fp, reg") and `unpriv_adding_of_fp_imm` ("unpriv:
/// adding of fp, imm"): `r1 = 0; r1 += r10` and `r1 = r10; r1 += 0`, then an
/// 8-byte store of `r0 = 0` at `r1 - 8`. `__success __failure_unpriv
/// __msg_unpriv("R1 stack pointer arithmetic goes out of range")
/// __retval(0)` (twice): the kernel ends both loads for the unprivileged
/// loader.
///
/// The unprivileged loader reads as `unpriv_adding_of_fp_reg_unprivileged` and
/// `unpriv_adding_of_fp_imm_unprivileged`: the kernel ends both loads for it.
const _: () = {
    #[inline(never)]
    fn unpriv_adding_of_fp_reg(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        let r1: u64 = 0;
        let r1 = r10.wrapping_add(offset(r1));
        store64(r1, -8, r0);
        r0
    }

    #[inline(never)]
    fn unpriv_adding_of_fp_reg_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        let r1: u64 = 0;
        let r1 = r10.wrapping_add(offset(r1));
        store64(r1, -8, r0);
        r0
    }

    #[inline(never)]
    fn unpriv_adding_of_fp_imm(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        let mut r1 = r10;
        r1 = r1.wrapping_add(0);
        store64(r1, -8, r0);
        r0
    }

    #[inline(never)]
    fn unpriv_adding_of_fp_imm_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        let mut r1 = r10;
        r1 = r1.wrapping_add(0);
        store64(r1, -8, r0);
        r0
    }

    holds!(
        unpriv_adding_of_fp_reg,
        unpriv_adding_of_fp_imm,
        => [LinuxSafe, XDP]
    );
    breaks!(
        unpriv_adding_of_fp_reg_unprivileged,
        unpriv_adding_of_fp_imm_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_unpriv.c:784`, `unpriv_spec_v1_type_confusion` ("unpriv:
/// Spectre v1 path-based type confusion of scalar as stack-ptr"): past the
/// null check of the value `bpf_map_lookup_elem` answers for the zero key
/// of `map_hash_8b`, `r6` holds the frame pointer `r10 - 8` and `r9` the
/// scalar `0xffffc900 << 32`; `r0` loads the 8-byte value, `r6 = r9` where
/// `r0` stands 0, and `r9` loads the byte at `r6` where `r0` stands 1, so
/// the load reads the frame on every path the kernel walks; `(r9 & 1) << 9`
/// goes to `r10 - 8` as the key of a second lookup, whose answer the
/// program loads past its null check. `__success __success_unpriv
/// __retval(0)`, with the unprivileged translation `nospec` before the load
/// through `r6`: the kernel loads the program for both loaders.
///
/// The unprivileged loader reads as
/// `unpriv_spec_v1_type_confusion_unprivileged`: the kernel loads the program
/// for it.
const _: () = {
    #[inline(never)]
    fn unpriv_spec_v1_type_confusion(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        first: Option<&[u8; 8]>,
        second: Option<&[u8; 8]>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let Some(first) = first else {
            return 0;
        };
        let r0 = first.as_ptr();
        let mut r6 = r10.wrapping_offset(-8).cast_const();
        let mut r9 = i64::from(0xffffc900_u32.cast_signed()).cast_unsigned();
        r9 <<= 32;
        let r0 = load64(r0, 0);
        'l0: {
            if r0 != 0x0 {
                break 'l0;
            }
            r6 = ptr::with_exposed_provenance(offset(r9));
        }
        'l1: {
            if r0 != 0x1 {
                break 'l1;
            }
            r9 = load8(r6, 0);
        }
        r9 &= 1;
        r9 <<= 9;
        store64(r10, -8, r9);
        'l2: {
            let Some(second) = second else {
                break 'l2;
            };
            let _r0 = load64(second.as_ptr(), 0);
        }
        0
    }

    #[inline(never)]
    fn unpriv_spec_v1_type_confusion_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        first: Option<&[u8; 8]>,
        second: Option<&[u8; 8]>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let Some(first) = first else {
            return 0;
        };
        let r0 = first.as_ptr();
        let mut r6 = r10.wrapping_offset(-8).cast_const();
        let mut r9 = i64::from(0xffffc900_u32.cast_signed()).cast_unsigned();
        r9 <<= 32;
        let r0 = load64(r0, 0);
        'l0: {
            if r0 != 0x0 {
                break 'l0;
            }
            r6 = ptr::with_exposed_provenance(offset(r9));
        }
        'l1: {
            if r0 != 0x1 {
                break 'l1;
            }
            r9 = load8(r6, 0);
        }
        r9 &= 1;
        r9 <<= 9;
        store64(r10, -8, r9);
        'l2: {
            let Some(second) = second else {
                break 'l2;
            };
            let _r0 = load64(second.as_ptr(), 0);
        }
        0
    }

    pending!(
        unpriv_spec_v1_type_confusion,
        unpriv_spec_v1_type_confusion_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_unpriv.c:841`, `unpriv_ldimm64_spectre_v4` ("unpriv:
/// ldimm64 before Spectre v4 barrier"): `r1 = 0x2020200005642020 ll` stored
/// as 8 bytes at `r10 - 8`. `__success __success_unpriv __retval(0)`, with
/// the unprivileged translation `nospec` past the store: the kernel loads
/// the program for both loaders.
///
/// The unprivileged loader reads as `unpriv_ldimm64_spectre_v4_unprivileged`:
/// the kernel loads the program for it.
const _: () = {
    #[inline(never)]
    fn unpriv_ldimm64_spectre_v4(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x2020200005642020;
        store64(r10, -8, r1);
        0
    }

    #[inline(never)]
    fn unpriv_ldimm64_spectre_v4_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x2020200005642020;
        store64(r10, -8, r1);
        0
    }

    holds!(
        unpriv_ldimm64_spectre_v4,
        unpriv_ldimm64_spectre_v4_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_unpriv.c:860`, `unpriv_spectre_v1_and_v4` ("unpriv:
/// Spectre v1 and v4 barrier"): two lookups of the zero key of
/// `map_hash_8b` answer `r8` and `r9`; `r0 = r10`, `r1 = 0`, `r2 = r10`;
/// `r0 = 0` where both answers stand null; where `r8` stands null the
/// program jumps to the store, and otherwise it exits where `r9` stands
/// null and takes `r2 = r0` (the frame pointer on that path) before the
/// 8-byte store of `r1` at `r2 - 64`. `__success __success_unpriv
/// __retval(0)`, with the unprivileged translation `nospec` around the
/// store: the kernel loads the program for both loaders.
///
/// The unprivileged loader reads as `unpriv_spectre_v1_and_v4_unprivileged`:
/// the kernel loads the program for it.
const _: () = {
    #[inline(never)]
    #[allow(unused_assignments)]
    fn unpriv_spectre_v1_and_v4(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        first: Option<&[u8; 8]>,
        second: Option<&[u8; 8]>,
    ) -> u64 {
        let mut frame = [0_u8; 64];
        let r10 = frame.as_mut_ptr().wrapping_add(64);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let r8 = first;
        let r9 = second;
        let mut r0 = r10;
        let r1: u64 = 0;
        let mut r2 = r10;
        'l0: {
            if r8.is_some() {
                break 'l0;
            }
            if r9.is_some() {
                break 'l0;
            }
            r0 = ptr::null_mut();
        }
        'l3: {
            'l2: {
                if r8.is_none() {
                    break 'l2;
                }
                if r9.is_none() {
                    break 'l3;
                }
                r2 = r0;
            }
            store64(r2, -64, r1);
        }
        0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn unpriv_spectre_v1_and_v4_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        first: Option<&[u8; 8]>,
        second: Option<&[u8; 8]>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 64];
        let r10 = frame.as_mut_ptr().wrapping_add(64);
        let r1: u64 = 0;
        store64(r10, -8, r1);
        let r8 = first;
        let r9 = second;
        let mut r0 = r10;
        let r1: u64 = 0;
        let mut r2 = r10;
        'l0: {
            if r8.is_some() {
                break 'l0;
            }
            if r9.is_some() {
                break 'l0;
            }
            r0 = ptr::null_mut();
        }
        'l3: {
            'l2: {
                if r8.is_none() {
                    break 'l2;
                }
                if r9.is_none() {
                    break 'l3;
                }
                r2 = r0;
            }
            store64(r2, -64, r1);
        }
        0
    }

    pending!(
        unpriv_spectre_v1_and_v4,
        unpriv_spectre_v1_and_v4_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_unpriv.c:915` and `:953`, `unpriv_spectre_v1_and_v4_simple`
/// ("unpriv: Spectre v1 and v4 barrier (simple)") and
/// `unpriv_ldimm64_spectre_v1_and_v4_simple` ("unpriv: ldimm64 before
/// Spectre v1 and v4 barrier (simple)"): the flow of
/// `unpriv_spectre_v1_and_v4` on `r8 = 0; r8 ^= r8` and `r9 = 0; r9 ^= r9`,
/// so the program jumps straight to the 8-byte store of `r1` at `r2 - 64`
/// with `r2 = r10`; the second program also loads `r1 =
/// 0x2020200005642020 ll` on the dead path past `r2 = r0`. `__success
/// __success_unpriv __retval(0)` (twice), with the unprivileged translation
/// `goto pc-1` on the dead path: the kernel loads both programs for both
/// loaders.
///
/// The unprivileged loader reads as
/// `unpriv_spectre_v1_and_v4_simple_unprivileged` and
/// `unpriv_ldimm64_spectre_v1_and_v4_simple_unprivileged`: the kernel loads
/// both programs for it.
const _: () = {
    #[inline(never)]
    #[allow(unused_assignments)]
    fn unpriv_spectre_v1_and_v4_simple(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 64];
        let r10 = frame.as_mut_ptr().wrapping_add(64);
        let mut r8: u64 = 0;
        r8 ^= r8;
        let mut r9: u64 = 0;
        r9 ^= r9;
        let mut r0 = r10;
        let r1: u64 = 0;
        let mut r2 = r10;
        'l0: {
            if r8 != 0 {
                break 'l0;
            }
            if r9 != 0 {
                break 'l0;
            }
            r0 = ptr::null_mut();
        }
        'l3: {
            'l2: {
                if r8 == 0 {
                    break 'l2;
                }
                if r9 == 0 {
                    break 'l3;
                }
                r2 = r0;
            }
            store64(r2, -64, r1);
        }
        0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn unpriv_spectre_v1_and_v4_simple_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 64];
        let r10 = frame.as_mut_ptr().wrapping_add(64);
        let mut r8: u64 = 0;
        r8 ^= r8;
        let mut r9: u64 = 0;
        r9 ^= r9;
        let mut r0 = r10;
        let r1: u64 = 0;
        let mut r2 = r10;
        'l0: {
            if r8 != 0 {
                break 'l0;
            }
            if r9 != 0 {
                break 'l0;
            }
            r0 = ptr::null_mut();
        }
        'l3: {
            'l2: {
                if r8 == 0 {
                    break 'l2;
                }
                if r9 == 0 {
                    break 'l3;
                }
                r2 = r0;
            }
            store64(r2, -64, r1);
        }
        0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn unpriv_ldimm64_spectre_v1_and_v4_simple(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 64];
        let r10 = frame.as_mut_ptr().wrapping_add(64);
        let mut r8: u64 = 0;
        r8 ^= r8;
        let mut r9: u64 = 0;
        r9 ^= r9;
        let mut r0 = r10;
        let mut r1: u64 = 0;
        let mut r2 = r10;
        'l0: {
            if r8 != 0 {
                break 'l0;
            }
            if r9 != 0 {
                break 'l0;
            }
            r0 = ptr::null_mut();
        }
        'l3: {
            'l2: {
                if r8 == 0 {
                    break 'l2;
                }
                if r9 == 0 {
                    break 'l3;
                }
                r2 = r0;
                r1 = 0x2020200005642020;
            }
            store64(r2, -64, r1);
        }
        0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn unpriv_ldimm64_spectre_v1_and_v4_simple_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 64];
        let r10 = frame.as_mut_ptr().wrapping_add(64);
        let mut r8: u64 = 0;
        r8 ^= r8;
        let mut r9: u64 = 0;
        r9 ^= r9;
        let mut r0 = r10;
        let mut r1: u64 = 0;
        let mut r2 = r10;
        'l0: {
            if r8 != 0 {
                break 'l0;
            }
            if r9 != 0 {
                break 'l0;
            }
            r0 = ptr::null_mut();
        }
        'l3: {
            'l2: {
                if r8 == 0 {
                    break 'l2;
                }
                if r9 == 0 {
                    break 'l3;
                }
                r2 = r0;
                r1 = 0x2020200005642020;
            }
            store64(r2, -64, r1);
        }
        0
    }

    pending!(
        unpriv_spectre_v1_and_v4_simple,
        unpriv_spectre_v1_and_v4_simple_unprivileged,
        unpriv_ldimm64_spectre_v1_and_v4_simple,
        unpriv_ldimm64_spectre_v1_and_v4_simple_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_unpriv.c:994` and `:1016`,
/// `unpriv_dead_helper_stack_write_nospec_result` ("unpriv: nospec after
/// dead stack write in helper") and `stack_write_nospec_slot_index`
/// ("unpriv: Spectre v4 stack write slot index"): `r0 = 0; if r0 != 1 goto
/// l0` jumps over the call of `bpf_skb_load_bytes_relative` that writes 4
/// bytes at `r10 - 16`, and the second program stores `r0 = 0` as 4 bytes at
/// `r10 - 4` and at `r10 - 8`. `__success __success_unpriv __retval(0)`
/// (twice), with the call rewritten to `goto -1` and a `nospec` past each
/// store in the unprivileged translation: the kernel loads both programs
/// for both loaders.
///
/// The unprivileged loader reads as
/// `unpriv_dead_helper_stack_write_nospec_result_unprivileged` and
/// `stack_write_nospec_slot_index_unprivileged`: the kernel loads both programs
/// for it.
const _: () = {
    #[inline(never)]
    fn unpriv_dead_helper_stack_write_nospec_result(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let mut r0: u64 = 0;
        'l0: {
            if r0 != 1 {
                break 'l0;
            }
            let r2: u32 = 0;
            let r3 = r10.wrapping_offset(-16);
            let r4: u32 = 4;
            let r5: u32 = 0;
            r0 = bpf_skb_load_bytes_relative(
                context,
                u64::from(r2),
                r3,
                u64::from(r4),
                u64::from(r5),
            )
            .cast_signed()
            .cast_unsigned();
        }
        r0
    }

    #[inline(never)]
    fn unpriv_dead_helper_stack_write_nospec_result_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let mut r0: u64 = 0;
        'l0: {
            if r0 != 1 {
                break 'l0;
            }
            let r2: u32 = 0;
            let r3 = r10.wrapping_offset(-16);
            let r4: u32 = 4;
            let r5: u32 = 0;
            r0 = bpf_skb_load_bytes_relative(
                context,
                u64::from(r2),
                r3,
                u64::from(r4),
                u64::from(r5),
            )
            .cast_signed()
            .cast_unsigned();
        }
        r0
    }

    #[inline(never)]
    fn stack_write_nospec_slot_index(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store32(r10, -4, r0);
        store32(r10, -8, r0);
        r0
    }

    #[inline(never)]
    fn stack_write_nospec_slot_index_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store32(r10, -4, r0);
        store32(r10, -8, r0);
        r0
    }

    holds!(
        unpriv_dead_helper_stack_write_nospec_result,
        unpriv_dead_helper_stack_write_nospec_result_unprivileged,
        stack_write_nospec_slot_index,
        stack_write_nospec_slot_index_unprivileged,
        => [LinuxSafe, XDP]
    );
};
