//! Map pointers: the `struct bpf_map` a map pointer addresses, the
//! arithmetic the kernel ends on it, the map pointers a local function or a
//! branch hands to one helper call, the inner maps of a map of maps and
//! their null checks, and the map types `bpf_map_lookup_elem` takes.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_map_ptr.c`: `read_with_negative_offset_rejected`,
//!   `bpf_map_ptr_write_rejected`, `read_non_existent_field_rejected`,
//!   `read_beyond_sha_field_rejected`, `ptr_read_ops_field_accepted`,
//!   `map_ptr_map_ptr_r`, `_0_r_r_map_ptr`.
//! - `progs/verifier_map_ptr_mixing.c`: the auxiliary tail call targets
//!   `dummy_prog_42_socket`, `dummy_prog_24_socket`, `dummy_prog_loop1_socket`,
//!   `dummy_prog_loop2_socket`; `pointers_for_lookup_hash_array`,
//!   `lookup_hash_map_in_map` with their local functions;
//!   `pointers_for_lookup_tail_tail_1`, `pointers_for_lookup_tail_tail_2`.
//! - `progs/verifier_map_in_map.c`: `map_in_map_access`,
//!   `map_in_map_dynamic_inner_array_lookup_is_nullable`,
//!   `map_in_map_state_pruning`, `invalid_inner_map_pointer`,
//!   `on_the_inner_map_pointer`, `map_ptr_is_never_null`,
//!   `map_ptr_is_never_null_inner`, `map_ptr_is_never_null_inner_spill_fill`,
//!   `map_ptr_is_never_null_rb` with `__rb_event_reserve` and
//!   `__rb_event_submit`.
//! - `progs/verifier_prevent_map_lookup.c`: `map_lookup_in_stack_trace`,
//!   `map_lookup_in_prog_array`.
//! - `prog_tests/fd_array.c`: the `fd_array_cnt` paths `no-fd-array`,
//!   `fd-array-ok`, `fd-array-dup-input`, `fd-array-ref-maps-in-array`,
//!   `fd-array-ref-btfs`, `fd-array-trash-input` (its three loads) and
//!   `fd-array-2big`.

use super::*;

/// `progs/verifier_map_ptr.c:34` to `:125`, the reads of `struct bpf_map`
/// through the map pointer of the 48-byte array ("bpf_map_ptr: read with
/// negative offset rejected", "write rejected", "read non-existent field
/// rejected", "read beyond sha field rejected", "read ops field accepted"):
/// an 8-byte load at `-8`, an 8-byte store at 0, 4-byte loads at 41 (the
/// middle of the `inner_map_meta` pointer) and 30 (across the end of the
/// 32-byte `sha`), and an 8-byte load of `ops` at 32; each returns 1.
/// `__failure` with `__msg("R1 is bpf_array invalid negative access:
/// off=-8")`, `__msg("only read from bpf_array is supported")`,
/// `__msg("cannot access ptr member inner_map_meta with moff 40 in struct
/// bpf_map with off 41 size 4")` and `__msg("access beyond the end of member
/// sha (mend:32) in struct bpf_map with off 30 size 4")`, and `__success
/// __retval(1)` for the fifth; each with `__failure_unpriv
/// __msg_unpriv("access is allowed only to CAP_PERFMON and CAP_SYS_ADMIN")`:
/// the kernel ends each load for at least one loader.
const _: () = {
    #[inline(never)]
    fn read_with_negative_offset_rejected(map_array_48b: *const u8) -> u64 {
        let r1 = map_array_48b;
        let _r6 = load64(r1, -8);
        1
    }

    #[inline(never)]
    fn bpf_map_ptr_write_rejected(map_array_48b: *const u8) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store64(r10, -8, r0);
        let r2 = r10.wrapping_offset(-8);
        let r1 = map_array_48b.cast_mut();
        store64(r1, 0, address(r2));
        1
    }

    #[inline(never)]
    fn read_non_existent_field_rejected(map_array_48b: *const u8) -> u64 {
        let _r6: u64 = 0;
        let r1 = map_array_48b;
        let _r6 = load32(r1, 41);
        1
    }

    #[inline(never)]
    fn read_beyond_sha_field_rejected(map_array_48b: *const u8) -> u64 {
        let _r6: u64 = 0;
        let r1 = map_array_48b;
        let _r6 = load32(r1, 30);
        1
    }

    #[inline(never)]
    fn ptr_read_ops_field_accepted(map_array_48b: *const u8) -> u64 {
        let _r6: u64 = 0;
        let r1 = map_array_48b;
        let _r6 = load64(r1, 32);
        1
    }

    breaks!(
        read_with_negative_offset_rejected,
        bpf_map_ptr_write_rejected,
        read_non_existent_field_rejected,
        read_beyond_sha_field_rejected,
        ptr_read_ops_field_accepted,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_map_ptr.c:143` and `:167`, "bpf_map_ptr: r = 0, map_ptr =
/// map_ptr + r" and "bpf_map_ptr: r = 0, r = r + map_ptr": the map pointer
/// of the 16-byte `map_hash_16b` plus the scalar 0, in either operand order,
/// reaches `bpf_map_lookup_elem`. `__success __failure_unpriv
/// __msg_unpriv("R1 has pointer with unsupported alu operation")` (`"R0
/// ..."` for the second) `__retval(0)`: the kernel ends both loads for the
/// unprivileged loader.
const _: () = {
    #[inline(never)]
    fn map_ptr_map_ptr_r(map_hash_16b: *const u8) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store64(r10, -8, r0);
        let r2 = r10.wrapping_offset(-8);
        let r0: u64 = 0;
        let r1 = map_hash_16b.wrapping_add(offset(r0));
        bpf_map_lookup_elem(r1, r2);
        0
    }

    #[inline(never)]
    fn _0_r_r_map_ptr(map_hash_16b: *const u8) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store64(r10, -8, r0);
        let r2 = r10.wrapping_offset(-8);
        let r1: u64 = 0;
        let r0 = map_hash_16b;
        let r1 = r0.wrapping_add(offset(r1));
        bpf_map_lookup_elem(r1, r2);
        0
    }

    breaks!(map_ptr_map_ptr_r, _0_r_r_map_ptr => [LinuxSafe, XDP]);
};

/// `progs/verifier_map_ptr_mixing.c:73` to `:103`, the auxiliary socket
/// programs `dummy_prog_42_socket` (`r0 = 42`), `dummy_prog_24_socket` (`r0
/// = 24`), `dummy_prog_loop1_socket` and `dummy_prog_loop2_socket` (a tail
/// call into slot 1 of `map_prog1_socket` or `map_prog2_socket`, itself,
/// then `r0 = 41`). `__auxiliary __auxiliary_unpriv`: the loader loads each
/// program for both loaders as a tail call target.
const _: () = {
    #[inline(never)]
    fn dummy_prog_42_socket() -> u64 {
        42
    }

    #[inline(never)]
    fn dummy_prog_24_socket() -> u64 {
        24
    }

    #[inline(never)]
    fn dummy_prog_loop1_socket(
        context: *const u8,
        map_prog1_socket: *const u8,
    ) -> u64 {
        let r3: u64 = 1;
        bpf_tail_call(context, map_prog1_socket, low32(r3));
        41
    }

    #[inline(never)]
    fn dummy_prog_loop2_socket(
        context: *const u8,
        map_prog2_socket: *const u8,
    ) -> u64 {
        let r3: u64 = 1;
        bpf_tail_call(context, map_prog2_socket, low32(r3));
        41
    }

    holds!(
        dummy_prog_42_socket,
        dummy_prog_24_socket,
        dummy_prog_loop1_socket,
        dummy_prog_loop2_socket,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_map_ptr_mixing.c:119` and `:169`, "calls: two calls
/// returning different map pointers for lookup (hash, array)" and "(hash,
/// map in map)": by the context pointer `r1`, one of two local functions
/// answers the map pointer of the 48-byte `map_hash_48b` or array (the array or
/// the array of maps for the second program), which `bpf_map_lookup_elem`
/// takes; the program stores `offsetof(struct test_val, foo)` (4) into the
/// answer past its null check. `SEC("tc") __success __retval(1)` and
/// `__failure __msg("only read from bpf_array is supported")`: the kernel
/// loads the first program and ends the load of the second.
const _: () = {
    #[inline(never)]
    fn pointers_for_lookup_hash_array__1(map_hash_48b: *const u8) -> *const u8 {
        map_hash_48b
    }

    #[inline(never)]
    fn pointers_for_lookup_hash_array__2(
        map_array_48b: *const u8,
    ) -> *const u8 {
        map_array_48b
    }

    #[inline(never)]
    fn pointers_for_lookup_hash_array(
        context: *const u8,
        map_hash_48b: *const u8,
        map_array_48b: *const u8,
    ) -> u64 {
        let r0 = if context.is_null() {
            pointers_for_lookup_hash_array__1(map_hash_48b)
        } else {
            pointers_for_lookup_hash_array__2(map_array_48b)
        };
        let r1 = r0;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let r2 = r10.wrapping_offset(-8);
        let r0 = bpf_map_lookup_elem(r1, r2);
        if r0.is_null() {
            return 0;
        }
        store64(r0, 0, 4);
        1
    }

    #[inline(never)]
    fn lookup_hash_map_in_map__1(map_array_48b: *const u8) -> *const u8 {
        map_array_48b
    }

    #[inline(never)]
    fn lookup_hash_map_in_map__2(map_in_map: *const u8) -> *const u8 {
        map_in_map
    }

    #[inline(never)]
    fn lookup_hash_map_in_map(
        context: *const u8,
        map_array_48b: *const u8,
        map_in_map: *const u8,
    ) -> u64 {
        let r0 = if context.is_null() {
            lookup_hash_map_in_map__1(map_array_48b)
        } else {
            lookup_hash_map_in_map__2(map_in_map)
        };
        let r1 = r0;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let r2 = r10.wrapping_offset(-8);
        let r0 = bpf_map_lookup_elem(r1, r2);
        if r0.is_null() {
            return 0;
        }
        store64(r0, 0, 4);
        1
    }

    holds!(pointers_for_lookup_hash_array => [LinuxSafe, XDP]);
    breaks!(lookup_hash_map_in_map => [LinuxSafe, XDP]);
};

/// `progs/verifier_map_ptr_mixing.c:219` and `:243`, "cond: two branches
/// returning different map pointers for lookup (tail, tail)" and "...
/// returning same map pointers ...": by `skb->mark`, `bpf_tail_call` takes
/// `map_prog1_socket` or `map_prog2_socket` (the second program takes
/// `map_prog2_socket` on both sides) at index 7, and the program returns 1
/// past the call; slot 7 of `map_prog2_socket` holds `dummy_prog_42_socket`.
/// `__success __failure_unpriv __msg_unpriv("tail_call abusing map_ptr")
/// __retval(42)` and `__success __success_unpriv __retval(42)`: the kernel
/// ends the load of the first program for the unprivileged loader and loads
/// the second for both.
const _: () = {
    #[inline(never)]
    fn pointers_for_lookup_tail_tail_1(
        context: *const u8,
        mark: u32,
        map_prog1_socket: *const u8,
        map_prog2_socket: *const u8,
    ) -> u64 {
        let r6 = u64::from(mark);
        let r2 = if r6 == 0 {
            map_prog2_socket
        } else {
            map_prog1_socket
        };
        let r3: u64 = 7;
        bpf_tail_call(context, r2, low32(r3));
        1
    }

    #[inline(never)]
    fn pointers_for_lookup_tail_tail_2(
        context: *const u8,
        mark: u32,
        map_prog2_socket: *const u8,
    ) -> u64 {
        let r6 = u64::from(mark);
        let r2 = if r6 != 0 {
            map_prog2_socket
        } else {
            map_prog2_socket
        };
        let r3: u64 = 7;
        bpf_tail_call(context, r2, low32(r3));
        1
    }

    breaks!(pointers_for_lookup_tail_tail_1 => [LinuxSafe, XDP]);
    holds!(pointers_for_lookup_tail_tail_2 => [LinuxSafe, XDP]);
};

/// `progs/verifier_map_in_map.c:35` to `:155`, the lookups through an inner
/// map ("map in map access", "map in map dynamic inner array lookup is
/// nullable", "map in map state pruning", "invalid inner map pointer",
/// "forgot null checking on the inner map pointer"): the 4-byte key 0 of
/// the array of maps answers an inner array map or null, and the second
/// lookup takes the inner map past its null check; the dynamic inner map
/// (`BPF_F_INNER_MAP`, 8 entries) answers a maybe-null value at key 4,
/// which the program loads through unchecked; the pruning program loads
/// through the answer of either chain of two lookups; the fourth moves the
/// inner map pointer by 8, and the fifth hands it over unchecked.
/// `__success __success_unpriv __retval(0)`, `__failure __msg("invalid mem
/// access 'map_value_or_null'")`, `SEC("xdp") __success __msg("processed 15
/// insns") __retval(0)`, `__failure __msg("R1 pointer arithmetic on map_ptr
/// prohibited")` and `__failure __msg("R1 type=map_ptr_or_null
/// expected=map_ptr") __failure_unpriv`: the kernel loads the first and
/// third programs and ends the load of the other three.
const _: () = {
    #[inline(never)]
    fn map_in_map_access(map_in_map: *const u8) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store32(r10, -4, 0);
        let r2 = r10.wrapping_offset(-4);
        let r0 = bpf_map_lookup_elem(map_in_map, r2);
        if !r0.is_null() {
            store32(r10, -4, 0);
            let r2 = r10.wrapping_offset(-4);
            let r1 = r0;
            bpf_map_lookup_elem(r1, r2);
        }
        0
    }

    #[inline(never)]
    fn map_in_map_dynamic_inner_array_lookup_is_nullable(
        map_in_map_dyn: *const u8,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store32(r10, -4, 0);
        let r2 = r10.wrapping_offset(-4);
        let r0 = bpf_map_lookup_elem(map_in_map_dyn, r2);
        if r0.is_null() {
            return 0;
        }
        store32(r10, -8, 4);
        let r2 = r10.wrapping_offset(-8);
        let r1 = r0;
        let r0 = bpf_map_lookup_elem(r1, r2);
        load64(r0, 0)
    }

    #[inline(never)]
    fn map_in_map_state_pruning(map_in_map: *const u8) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store32(r10, -4, 0);
        let r6 = r10.wrapping_offset(-4);
        let r0 = bpf_map_lookup_elem(map_in_map, r6);
        if r0.is_null() {
            return 0;
        }
        let mut r0 = bpf_map_lookup_elem(r0, r6);
        if r0.is_null() {
            let r0_outer = bpf_map_lookup_elem(map_in_map, r6);
            if r0_outer.is_null() {
                return 0;
            }
            r0 = bpf_map_lookup_elem(r0_outer, r6);
            if r0.is_null() {
                return 0;
            }
        }
        load32(r0, 0)
    }

    #[inline(never)]
    fn invalid_inner_map_pointer(map_in_map: *const u8) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store32(r10, -4, 0);
        let r2 = r10.wrapping_offset(-4);
        let r0 = bpf_map_lookup_elem(map_in_map, r2);
        if !r0.is_null() {
            store32(r10, -4, 0);
            let r2 = r10.wrapping_offset(-4);
            let mut r1 = r0;
            r1 = r1.wrapping_add(8);
            bpf_map_lookup_elem(r1, r2);
        }
        0
    }

    #[inline(never)]
    fn on_the_inner_map_pointer(map_in_map: *const u8) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store32(r10, -4, 0);
        let r2 = r10.wrapping_offset(-4);
        let r0 = bpf_map_lookup_elem(map_in_map, r2);
        store32(r10, -4, 0);
        let r2 = r10.wrapping_offset(-4);
        let r1 = r0;
        bpf_map_lookup_elem(r1, r2);
        0
    }

    holds!(map_in_map_access, map_in_map_state_pruning => [LinuxSafe, XDP]);
    breaks!(
        map_in_map_dynamic_inner_array_lookup_is_nullable,
        invalid_inner_map_pointer,
        on_the_inner_map_pointer,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_map_in_map.c:183` to `:222`, "map_ptr is never null",
/// "map_ptr is never null inner" and "map_ptr is never null inner spill
/// fill": the map pointer of the array of maps compared with 0, the inner
/// map answer compared with 0 on both sides, and the inner map answer
/// spilled at `r10 - 16` and filled back past its null check, each leave
/// the write `r10 = 42` on a dead path. `__success`: the kernel loads each
/// program.
const _: () = {
    #[inline(never)]
    fn map_ptr_is_never_null(map_in_map: &u8) -> u64 {
        let r0: u64 = 0;
        let r1 = core::ptr::from_ref(map_in_map);
        if r1.is_null() {
            return ended();
        }
        r0
    }

    #[inline(never)]
    fn map_ptr_is_never_null_inner(map_in_map: &u8) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store32(r10, -4, 0);
        let r2 = r10.wrapping_offset(-4);
        let r0 = bpf_map_lookup_elem(map_in_map, r2);
        if r0.is_null() {
            return address(r0);
        }
        if !r0.is_null() {
            return address(r0);
        }
        ended()
    }

    #[inline(never)]
    fn map_ptr_is_never_null_inner_spill_fill(map_in_map: &u8) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        store32(r10, -4, 0);
        let r2 = r10.wrapping_offset(-4);
        let r0 = bpf_map_lookup_elem(map_in_map, r2);
        if r0.is_null() {
            return address(r0);
        }
        let slot = r0;
        let r1 = slot;
        if !r1.is_null() {
            return address(r0);
        }
        ended()
    }

    holds!(
        map_ptr_is_never_null,
        map_ptr_is_never_null_inner,
        map_ptr_is_never_null_inner_spill_fill,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_map_in_map.c:293`, `map_ptr_is_never_null_rb`: the ring
/// buffer the array of ring buffers holds at the slot `cpu & 1` takes a
/// 256-byte `bpf_ringbuf_reserve_dynptr` into `rb_ctx.dptr` past its null
/// check, and the local function `__rb_event_submit` submits the dynptr
/// where `rb_ctx.rb` stands non-null, which the kernel carries through the
/// call, so every path releases the reference. `SEC("socket")` under the
/// success the loader takes by default: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn __rb_event_submit(ctx: *mut u8) {
        let rb = load64(ctx, 0);
        if rb == 0 {
            return;
        }
        bpf_ringbuf_submit_dynptr(ctx.wrapping_add(8), 0);
    }

    #[inline(never)]
    fn map_ptr_is_never_null_rb(rb_in_map: *const u8) -> u64 {
        let mut rb_ctx = [0_u8; 24];
        let event_ctx = rb_ctx.as_mut_ptr();
        let cpu = bpf_get_smp_processor_id();
        let rb_slot = cpu & 1;
        let rb = bpf_map_lookup_elem(rb_in_map, (&raw const rb_slot).cast());
        if !rb.is_null() {
            store64(event_ctx, 0, address(rb));
            bpf_ringbuf_reserve_dynptr(rb, 256, 0, event_ctx.wrapping_add(8));
        }
        __rb_event_submit(event_ctx);
        0
    }

    holds!(map_ptr_is_never_null_rb => [LinuxSafe, XDP]);
};

/// `progs/verifier_prevent_map_lookup.c:22` and `:41`, "prevent map lookup
/// in stack trace" and "prevent map lookup in prog array":
/// `bpf_map_lookup_elem` takes a stack trace map (`map_type 7`) from a
/// `perf_event` program and a program array (`map_type 3`) from a socket
/// program. `__failure __msg("cannot pass map_type 7 into func
/// bpf_map_lookup_elem")` and `__msg("cannot pass map_type 3 into func
/// bpf_map_lookup_elem")`: the kernel ends both loads.
const _: () = {
    #[inline(never)]
    fn map_lookup_in_stack_trace(map_stacktrace: *const u8) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let r2 = r10.wrapping_offset(-8);
        address(bpf_map_lookup_elem(map_stacktrace, r2))
    }

    #[inline(never)]
    fn map_lookup_in_prog_array(map_prog2_socket: *const u8) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let r2 = r10.wrapping_offset(-8);
        address(bpf_map_lookup_elem(map_prog2_socket, r2))
    }

    breaks!(map_lookup_in_stack_trace, map_lookup_in_prog_array => [LinuxSafe, XDP]);
};

/// `prog_tests/fd_array.c:98`, `__load_test_prog`, the `xdp` program of
/// `fd_array_cnt`: `r1` takes the map (`BPF_LD_MAP_FD`), the 8 frame bytes
/// at `r10 - 8` take the key 0, `bpf_map_lookup_elem(r1, r10 - 8)` runs, and
/// the program returns 0. The paths `no-fd-array`, `fd-array-ok`,
/// `fd-array-dup-input`, `fd-array-ref-maps-in-array` and
/// `fd-array-ref-btfs` pass it a null `fd_array` or one of maps and BTF
/// objects the kernel binds to the program, each `ASSERT_GE(prog_fd, 0)`: the
/// kernel loads the program.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro lookup_program($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(map: *const u8) -> u64 {
                let mut frame = [0_u8; 8];
                let r10 = frame.len();
                let r1 = map;
                frame[r10 - 8..r10].copy_from_slice(&0_u64.to_le_bytes());
                let r2 = frame.as_ptr().wrapping_add(r10 - 8);
                let _r0 = bpf_map_lookup_elem(r1, r2);
                0
            }
        )+

        holds!($($name),+ => [LinuxSafe, XDP]);
    }

    lookup_program!(
        fd_array_cnt_no_fd_array,
        fd_array_cnt_fd_array_ok,
        fd_array_cnt_fd_array_dup_input,
        fd_array_cnt_fd_array_ref_maps_in_array,
        fd_array_cnt_fd_array_ref_btfs,
    );
};

/// `prog_tests/fd_array.c:352` to `:413`, the paths `fd-array-trash-input` and
/// `fd-array-2big` of `fd_array_cnt`: the `xdp` program of `__load_test_prog`
/// above, loaded with `fd_array_cnt` 3 over a map, a BTF object and `0xbeef`,
/// which names no open file (`trash_1`), then over a map, a BTF object and a
/// socket, which names neither a map nor a BTF object (`trash_2`), then over a
/// map and two BTF objects (`trash_removed`); and loaded with `fd_array_cnt`
/// 65 over 65 maps (`fd-array-2big`). The kernel resolves the whole array in
/// `process_fd_array` before it walks the program: `fd 48879 is not pointing
/// to valid bpf_map or btf` for the first two, and `The total number of maps
/// per program has reached the limit of 64` (`MAX_USED_MAPS`) at the 65th map.
/// `ASSERT_EQ(prog_fd, -EBADF)`, `ASSERT_EQ(prog_fd, -EINVAL)`,
/// `ASSERT_GE(prog_fd, 0)` and `ASSERT_EQ(prog_fd, -E2BIG)`: the kernel loads
/// the third program and ends the load of the other three.
const _: () = {
    #[inline(never)]
    fn fd_array_cnt_fd_array_trash_input_trash_1() -> u64 {
        ended()
    }

    #[inline(never)]
    fn fd_array_cnt_fd_array_trash_input_trash_2() -> u64 {
        ended()
    }

    #[inline(never)]
    fn fd_array_cnt_fd_array_trash_input_trash_removed(map: *const u8) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.len();
        let r1 = map;
        frame[r10 - 8..r10].copy_from_slice(&0_u64.to_le_bytes());
        let r2 = frame.as_ptr().wrapping_add(r10 - 8);
        let _r0 = bpf_map_lookup_elem(r1, r2);
        0
    }

    #[inline(never)]
    fn fd_array_cnt_fd_array_2big() -> u64 {
        ended()
    }

    holds!(fd_array_cnt_fd_array_trash_input_trash_removed => [LinuxSafe, XDP]);
    breaks!(
        fd_array_cnt_fd_array_trash_input_trash_1,
        fd_array_cnt_fd_array_trash_input_trash_2,
        fd_array_cnt_fd_array_2big,
        => [LinuxSafe, XDP]
    );
};
