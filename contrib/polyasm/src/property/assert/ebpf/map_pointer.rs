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
//! - `progs/access_map_in_map.c`, with the verdicts `prog_tests/map_in_map.c`
//!   states on `access_map_in_map__load` for each program alone:
//!   `access_map_in_array`, `sleepable_access_map_in_array`,
//!   `access_map_in_htab`, `sleepable_access_map_in_htab`.
//! - `progs/inner_array_lookup.c`, with the verdict
//!   `prog_tests/inner_array_lookup.c` states on its `__open_and_load`:
//!   `handle__sys_enter`.
//! - `progs/test_btf_map_in_map.c`, with the verdict
//!   `prog_tests/btf_map_in_map.c` states on its `__open_and_load`:
//!   `handle__sys_enter`.
//! - `progs/mmap_inner_array.c`, with the verdict
//!   `prog_tests/test_mmap_inner_array.c` states on its `__open_and_load`:
//!   `add_to_list_in_inner_array`.
//! - `progs/map_in_map_btf.c` and `progs/normal_map_btf.c`, with the verdicts
//!   `prog_tests/map_btf.c` states on their `__open_and_load`:
//!   `add_to_list_in_inner_array`, `add_to_list_in_array`.
//! - `progs/map_excl.c`, with the verdicts `prog_tests/map_excl.c` states on
//!   `map_excl__load`: `should_have_access`, `should_not_have_access`.
//! - `progs/test_map_in_map.c` and `progs/test_map_in_map_invalid.c`, with the
//!   verdicts `test_map_in_map` of `test_maps.c` states on `bpf_object__load`:
//!   `xdp_mimtest0`, `xdp_noop0`.
//! - `progs/test_prog_array_init.c`, with the verdict
//!   `prog_tests/prog_array_init.c` states on `test_prog_array_init__load`:
//!   `tailcall_1`, `entry`.
//! - `progs/map_ptr_kern.c`, with the verdict `prog_tests/map_ptr.c` states on
//!   `map_ptr_kern_lskel__load`: `cg_skb`.
//!
//! `progs/update_map_in_htab.c` and `progs/fd_htab_lookup.c` hold maps of
//! maps alone, which `prog_tests/map_in_map.c` and
//! `prog_tests/fd_htab_lookup.c` load for their map operations; they state
//! no verdict on a program.

use core::ptr;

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
///
/// The unprivileged loader reads as
/// `read_with_negative_offset_rejected_unprivileged`,
/// `bpf_map_ptr_write_rejected_unprivileged`,
/// `read_non_existent_field_rejected_unprivileged`,
/// `read_beyond_sha_field_rejected_unprivileged` and
/// `ptr_read_ops_field_accepted_unprivileged`: the kernel ends the loads for
/// it.
const _: () = {
    static MAP_ARRAY_48B: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 48, 1, 0);

    #[inline(never)]
    fn read_with_negative_offset_rejected() -> u64 {
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let r1 = map_array_48b;
        let _r6 = load64(r1.cast(), -8);
        1
    }

    #[inline(never)]
    fn read_with_negative_offset_rejected_unprivileged() -> u64 {
        unprivileged();
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let r1 = map_array_48b;
        let _r6 = load64(r1.cast(), -8);
        1
    }

    #[inline(never)]
    fn bpf_map_ptr_write_rejected() -> u64 {
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store64(r10, -8, r0);
        let r2 = r10.wrapping_offset(-8);
        let r1 = map_array_48b.cast_mut();
        store64(r1.cast(), 0, address(r2));
        1
    }

    #[inline(never)]
    fn bpf_map_ptr_write_rejected_unprivileged() -> u64 {
        unprivileged();
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store64(r10, -8, r0);
        let r2 = r10.wrapping_offset(-8);
        let r1 = map_array_48b.cast_mut();
        store64(r1.cast(), 0, address(r2));
        1
    }

    #[inline(never)]
    fn read_non_existent_field_rejected() -> u64 {
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let _r6: u64 = 0;
        let r1 = map_array_48b;
        let _r6 = load32(r1.cast(), 41);
        1
    }

    #[inline(never)]
    fn read_non_existent_field_rejected_unprivileged() -> u64 {
        unprivileged();
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let _r6: u64 = 0;
        let r1 = map_array_48b;
        let _r6 = load32(r1.cast(), 41);
        1
    }

    #[inline(never)]
    fn read_beyond_sha_field_rejected() -> u64 {
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let _r6: u64 = 0;
        let r1 = map_array_48b;
        let _r6 = load32(r1.cast(), 30);
        1
    }

    #[inline(never)]
    fn read_beyond_sha_field_rejected_unprivileged() -> u64 {
        unprivileged();
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let _r6: u64 = 0;
        let r1 = map_array_48b;
        let _r6 = load32(r1.cast(), 30);
        1
    }

    #[inline(never)]
    fn ptr_read_ops_field_accepted() -> u64 {
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let _r6: u64 = 0;
        let r1 = map_array_48b;
        let _r6 = load64(r1.cast(), 32);
        1
    }

    #[inline(never)]
    fn ptr_read_ops_field_accepted_unprivileged() -> u64 {
        unprivileged();
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let _r6: u64 = 0;
        let r1 = map_array_48b;
        let _r6 = load64(r1.cast(), 32);
        1
    }

    holds!(ptr_read_ops_field_accepted => [LinuxSafe, XDP]);
    breaks!(
        read_with_negative_offset_rejected,
        read_with_negative_offset_rejected_unprivileged,
        bpf_map_ptr_write_rejected,
        bpf_map_ptr_write_rejected_unprivileged,
        read_non_existent_field_rejected,
        read_non_existent_field_rejected_unprivileged,
        read_beyond_sha_field_rejected,
        read_beyond_sha_field_rejected_unprivileged,
        ptr_read_ops_field_accepted_unprivileged,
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
///
/// The unprivileged loader reads as `map_ptr_map_ptr_r_unprivileged` and
/// `_0_r_r_map_ptr_unprivileged`: the kernel ends both loads for it.
const _: () = {
    static MAP_HASH_16B: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 16, 1, 0);

    #[inline(never)]
    fn map_ptr_map_ptr_r() -> u64 {
        let map_hash_16b = &raw const MAP_HASH_16B;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store64(r10, -8, r0);
        let r2 = r10.wrapping_offset(-8);
        let r0: u64 = 0;
        let r1 = map_hash_16b.cast::<u8>().wrapping_add(offset(r0));
        bpf_map_lookup_elem(r1.cast(), r2);
        0
    }

    #[inline(never)]
    fn map_ptr_map_ptr_r_unprivileged() -> u64 {
        unprivileged();
        let map_hash_16b = &raw const MAP_HASH_16B;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store64(r10, -8, r0);
        let r2 = r10.wrapping_offset(-8);
        let r0: u64 = 0;
        let r1 = map_hash_16b.cast::<u8>().wrapping_add(offset(r0));
        bpf_map_lookup_elem(r1.cast(), r2);
        0
    }

    #[inline(never)]
    fn _0_r_r_map_ptr() -> u64 {
        let map_hash_16b = &raw const MAP_HASH_16B;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store64(r10, -8, r0);
        let r2 = r10.wrapping_offset(-8);
        let r1: u64 = 0;
        let r0 = map_hash_16b;
        let r1 = r0.wrapping_add(offset(r1));
        bpf_map_lookup_elem(r1.cast(), r2);
        0
    }

    #[inline(never)]
    fn _0_r_r_map_ptr_unprivileged() -> u64 {
        unprivileged();
        let map_hash_16b = &raw const MAP_HASH_16B;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store64(r10, -8, r0);
        let r2 = r10.wrapping_offset(-8);
        let r1: u64 = 0;
        let r0 = map_hash_16b;
        let r1 = r0.wrapping_add(offset(r1));
        bpf_map_lookup_elem(r1.cast(), r2);
        0
    }

    holds!(map_ptr_map_ptr_r, _0_r_r_map_ptr => [LinuxSafe, XDP]);
    breaks!(
        map_ptr_map_ptr_r_unprivileged,
        _0_r_r_map_ptr_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_map_ptr_mixing.c:73` to `:103`, the auxiliary socket
/// programs `dummy_prog_42_socket` (`r0 = 42`), `dummy_prog_24_socket` (`r0
/// = 24`), `dummy_prog_loop1_socket` and `dummy_prog_loop2_socket` (a tail
/// call into slot 1 of `map_prog1_socket` or `map_prog2_socket`, itself,
/// then `r0 = 41`). `__auxiliary __auxiliary_unpriv`: the loader loads each
/// program for both loaders as a tail call target.
const _: () = {
    static MAP_PROG1_SOCKET: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 4, 0);
    static MAP_PROG2_SOCKET: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 8, 0);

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
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_prog1_socket = &raw const MAP_PROG1_SOCKET;
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r3: u64 = 1;
        bpf_tail_call(context, map_prog1_socket, u64::from(low32(r3)));
        41
    }

    #[inline(never)]
    fn dummy_prog_loop2_socket(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_prog2_socket = &raw const MAP_PROG2_SOCKET;
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r3: u64 = 1;
        bpf_tail_call(context, map_prog2_socket, u64::from(low32(r3)));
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
    static MAP_HASH_48B: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 48, 1, 0);
    static MAP_ARRAY_48B: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 48, 1, 0);
    static MAP_IN_MAP_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static MAP_IN_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0)
            .inner(&MAP_IN_MAP_INNER);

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
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let map_hash_48b = &raw const MAP_HASH_48B;
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r0 = if context.is_null() {
            pointers_for_lookup_hash_array__1(map_hash_48b.cast())
        } else {
            pointers_for_lookup_hash_array__2(map_array_48b.cast())
        };
        let r1 = r0;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let r2 = r10.wrapping_offset(-8);
        let r0 = bpf_map_lookup_elem(r1.cast(), r2);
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
    fn lookup_hash_map_in_map__2(map_in_map: *const BpfMap) -> *const u8 {
        map_in_map.cast()
    }

    #[inline(never)]
    fn lookup_hash_map_in_map(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let map_in_map = &raw const MAP_IN_MAP;
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r0 = if context.is_null() {
            lookup_hash_map_in_map__1(map_array_48b.cast())
        } else {
            lookup_hash_map_in_map__2(map_in_map.cast())
        };
        let r1 = r0;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let r2 = r10.wrapping_offset(-8);
        let r0 = bpf_map_lookup_elem(r1.cast(), r2);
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
///
/// The unprivileged loader reads as
/// `pointers_for_lookup_tail_tail_1_unprivileged` and
/// `pointers_for_lookup_tail_tail_2_unprivileged`: the kernel loads
/// `pointers_for_lookup_tail_tail_2` and ends `pointers_for_lookup_tail_tail_1`
/// for it.
const _: () = {
    static MAP_PROG1_SOCKET: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 4, 0);
    static MAP_PROG2_SOCKET: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 8, 0);

    #[inline(never)]
    fn pointers_for_lookup_tail_tail_1(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        mark: u32,
    ) -> u64 {
        let map_prog1_socket = &raw const MAP_PROG1_SOCKET;
        let map_prog2_socket = &raw const MAP_PROG2_SOCKET;
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r6 = u64::from(mark);
        let r2 = if r6 == 0 {
            map_prog2_socket
        } else {
            map_prog1_socket
        };
        let r3: u64 = 7;
        bpf_tail_call(context, r2.cast(), u64::from(low32(r3)));
        1
    }

    #[inline(never)]
    fn pointers_for_lookup_tail_tail_1_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        mark: u32,
    ) -> u64 {
        unprivileged();
        let map_prog1_socket = &raw const MAP_PROG1_SOCKET;
        let map_prog2_socket = &raw const MAP_PROG2_SOCKET;
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r6 = u64::from(mark);
        let r2 = if r6 == 0 {
            map_prog2_socket
        } else {
            map_prog1_socket
        };
        let r3: u64 = 7;
        bpf_tail_call(context, r2.cast(), u64::from(low32(r3)));
        1
    }

    #[inline(never)]
    fn pointers_for_lookup_tail_tail_2(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        mark: u32,
    ) -> u64 {
        let map_prog2_socket = &raw const MAP_PROG2_SOCKET;
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r6 = u64::from(mark);
        let r2 = if r6 != 0 {
            map_prog2_socket
        } else {
            map_prog2_socket
        };
        let r3: u64 = 7;
        bpf_tail_call(context, r2.cast(), u64::from(low32(r3)));
        1
    }

    #[inline(never)]
    fn pointers_for_lookup_tail_tail_2_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        mark: u32,
    ) -> u64 {
        unprivileged();
        let map_prog2_socket = &raw const MAP_PROG2_SOCKET;
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r6 = u64::from(mark);
        let r2 = if r6 != 0 {
            map_prog2_socket
        } else {
            map_prog2_socket
        };
        let r3: u64 = 7;
        bpf_tail_call(context, r2.cast(), u64::from(low32(r3)));
        1
    }

    holds!(
        pointers_for_lookup_tail_tail_1,
        pointers_for_lookup_tail_tail_2,
        pointers_for_lookup_tail_tail_2_unprivileged,
        => [LinuxSafe, XDP]
    );
    breaks!(pointers_for_lookup_tail_tail_1_unprivileged => [LinuxSafe, XDP]);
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
///
/// The unprivileged loader reads as `map_in_map_access_unprivileged`,
/// `invalid_inner_map_pointer_unprivileged` and
/// `on_the_inner_map_pointer_unprivileged`: the kernel loads
/// `map_in_map_access` and ends `invalid_inner_map_pointer` and
/// `on_the_inner_map_pointer` for it.
const _: () = {
    static MAP_IN_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0)
            .inner(&MAP_IN_MAP_INNER);
    static MAP_IN_MAP_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static MAP_IN_MAP_DYN: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0)
            .inner(&MAP_IN_MAP_DYN_INNER);
    static MAP_IN_MAP_DYN_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 8, BPF_F_INNER_MAP);

    #[inline(never)]
    fn map_in_map_access() -> u64 {
        let map_in_map = &raw const MAP_IN_MAP;
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store32(r10, -4, 0);
        let r2 = r10.wrapping_offset(-4);
        let r0 = bpf_map_lookup_elem(map_in_map, r2);
        if !r0.is_null() {
            store32(r10, -4, 0);
            let r2 = r10.wrapping_offset(-4);
            let r1 = r0;
            bpf_map_lookup_elem(r1.cast(), r2);
        }
        0
    }

    #[inline(never)]
    fn map_in_map_access_unprivileged() -> u64 {
        unprivileged();
        let map_in_map = &raw const MAP_IN_MAP;
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store32(r10, -4, 0);
        let r2 = r10.wrapping_offset(-4);
        let r0 = bpf_map_lookup_elem(map_in_map, r2);
        if !r0.is_null() {
            store32(r10, -4, 0);
            let r2 = r10.wrapping_offset(-4);
            let r1 = r0;
            bpf_map_lookup_elem(r1.cast(), r2);
        }
        0
    }

    #[inline(never)]
    fn map_in_map_dynamic_inner_array_lookup_is_nullable() -> u64 {
        let map_in_map_dyn = &raw const MAP_IN_MAP_DYN;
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
        let r0 = bpf_map_lookup_elem(r1.cast(), r2);
        load64(r0, 0)
    }

    #[inline(never)]
    fn map_in_map_state_pruning() -> u64 {
        let map_in_map = &raw const MAP_IN_MAP;
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store32(r10, -4, 0);
        let r6 = r10.wrapping_offset(-4);
        let r0 = bpf_map_lookup_elem(map_in_map, r6);
        if r0.is_null() {
            return 0;
        }
        let mut r0 = bpf_map_lookup_elem(r0.cast(), r6);
        if r0.is_null() {
            let r0_outer = bpf_map_lookup_elem(map_in_map, r6);
            if r0_outer.is_null() {
                return 0;
            }
            r0 = bpf_map_lookup_elem(r0_outer.cast(), r6);
            if r0.is_null() {
                return 0;
            }
        }
        load32(r0, 0)
    }

    #[inline(never)]
    fn invalid_inner_map_pointer() -> u64 {
        let map_in_map = &raw const MAP_IN_MAP;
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
            bpf_map_lookup_elem(r1.cast(), r2);
        }
        0
    }

    #[inline(never)]
    fn invalid_inner_map_pointer_unprivileged() -> u64 {
        unprivileged();
        let map_in_map = &raw const MAP_IN_MAP;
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
            bpf_map_lookup_elem(r1.cast(), r2);
        }
        0
    }

    #[inline(never)]
    fn on_the_inner_map_pointer() -> u64 {
        let map_in_map = &raw const MAP_IN_MAP;
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store32(r10, -4, 0);
        let r2 = r10.wrapping_offset(-4);
        let r0 = bpf_map_lookup_elem(map_in_map, r2);
        store32(r10, -4, 0);
        let r2 = r10.wrapping_offset(-4);
        let r1 = r0;
        bpf_map_lookup_elem(r1.cast(), r2);
        0
    }

    #[inline(never)]
    fn on_the_inner_map_pointer_unprivileged() -> u64 {
        unprivileged();
        let map_in_map = &raw const MAP_IN_MAP;
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store32(r10, -4, 0);
        let r2 = r10.wrapping_offset(-4);
        let r0 = bpf_map_lookup_elem(map_in_map, r2);
        store32(r10, -4, 0);
        let r2 = r10.wrapping_offset(-4);
        let r1 = r0;
        bpf_map_lookup_elem(r1.cast(), r2);
        0
    }

    holds!(
        map_in_map_access,
        map_in_map_access_unprivileged,
        map_in_map_state_pruning,
        => [LinuxSafe, XDP]
    );
    breaks!(
        map_in_map_dynamic_inner_array_lookup_is_nullable,
        invalid_inner_map_pointer,
        invalid_inner_map_pointer_unprivileged,
        on_the_inner_map_pointer,
        on_the_inner_map_pointer_unprivileged,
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
    static MAP_IN_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0)
            .inner(&MAP_IN_MAP_INNER);
    static MAP_IN_MAP_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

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
    fn map_ptr_is_never_null_inner() -> u64 {
        let map_in_map = &raw const MAP_IN_MAP;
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
    fn map_ptr_is_never_null_inner_spill_fill() -> u64 {
        let map_in_map = &raw const MAP_IN_MAP;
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
    static RB_IN_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0)
            .inner(&RB_IN_MAP_INNER);
    static RB_IN_MAP_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 65536, 0);

    #[inline(never)]
    fn __rb_event_submit(ctx: *mut u8) {
        let rb = load64(ctx, 0);
        if rb == 0 {
            return;
        }
        bpf_ringbuf_submit_dynptr(ctx.wrapping_add(8), 0);
    }

    #[inline(never)]
    fn map_ptr_is_never_null_rb() -> u64 {
        let rb_in_map = &raw const RB_IN_MAP;
        let mut rb_ctx = [0_u8; 24];
        let event_ctx = rb_ctx.as_mut_ptr();
        let cpu = low32(bpf_get_smp_processor_id());
        let rb_slot = cpu & 1;
        let rb = bpf_map_lookup_elem(rb_in_map, (&raw const rb_slot).cast());
        if !rb.is_null() {
            store64(event_ctx, 0, address(rb));
            bpf_ringbuf_reserve_dynptr(
                rb.cast(),
                256,
                0,
                event_ctx.wrapping_add(8),
            );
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
///
/// Each call of `bpf_map_lookup_elem` on a map of a type that
/// `check_map_func_compatibility` closes to the helper wherever the call
/// stands reads as [`ended`].
///
/// The unprivileged loader reads as `map_lookup_in_prog_array_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    static MAP_STACKTRACE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_STACK_TRACE, 4, 8, 1, 0);
    static MAP_PROG2_SOCKET: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 8, 0);

    #[inline(never)]
    fn map_lookup_in_stack_trace() -> u64 {
        let map_stacktrace = &raw const MAP_STACKTRACE;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let _r2 = r10.wrapping_offset(-8);
        let _r1 = map_stacktrace;
        ended()
    }

    #[inline(never)]
    fn map_lookup_in_prog_array() -> u64 {
        let map_prog2_socket = &raw const MAP_PROG2_SOCKET;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let _r2 = r10.wrapping_offset(-8);
        let _r1 = map_prog2_socket;
        ended()
    }

    #[inline(never)]
    fn map_lookup_in_prog_array_unprivileged() -> u64 {
        unprivileged();
        let map_prog2_socket = &raw const MAP_PROG2_SOCKET;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let _r2 = r10.wrapping_offset(-8);
        let _r1 = map_prog2_socket;
        ended()
    }

    breaks!(
        map_lookup_in_stack_trace,
        map_lookup_in_prog_array,
        map_lookup_in_prog_array_unprivileged,
        => [LinuxSafe, XDP]
    );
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
                let _r0 = bpf_map_lookup_elem(r1.cast(), r2);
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
        let _r0 = bpf_map_lookup_elem(r1.cast(), r2);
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

/// `progs/access_map_in_map.c:51` to `:70`, `access_map_in_array`,
/// `sleepable_access_map_in_array`, `access_map_in_htab` and
/// `sleepable_access_map_in_htab`: each `kprobe` or `fentry.s` program
/// hands `outer_array_map` (an array of maps) or `outer_htab_map` (a hash of
/// maps) to the `static` function `acc_map_in_map`, which returns 0 where
/// the upper half of `bpf_get_current_pid_tgid()` differs from the global
/// `tgid`, returns 0 where the lookup of the key 1 answers an inner map,
/// returns 0 where the lookup of the key 0 answers null, and otherwise
/// writes the frame value `0xdeadbeef` at the key 0 of the inner map 2048
/// times, returning 0. `prog_tests/map_in_map.c` loads each program alone
/// and states `ASSERT_OK(err, "access_map_in_map load")`: the kernel loads
/// the four programs.
const _: () = {
    static OUTER_ARRAY_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0)
            .inner(&OUTER_ARRAY_MAP_INNER);
    static OUTER_ARRAY_MAP_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static OUTER_HTAB_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH_OF_MAPS, 4, 4, 1, 0)
            .inner(&OUTER_HTAB_MAP_INNER);
    static OUTER_HTAB_MAP_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

    #[inline(always)]
    fn acc_map_in_map(
        outer_map: *const BpfMap,
        tgid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        let mut key: i32;
        let value: i32 = 0xdeadbeef_u32.cast_signed();
        if pid_tgid >> 32 != i64::from(*tgid).cast_unsigned() {
            return 0;
        }
        key = 1;
        let inner_map = bpf_map_lookup_elem(outer_map, (&raw const key).cast());
        if !inner_map.is_null() {
            return 0;
        }
        key = 0;
        let inner_map = bpf_map_lookup_elem(outer_map, (&raw const key).cast());
        if inner_map.is_null() {
            return 0;
        }
        for _i in 0..2048 {
            bpf_map_update_elem(
                inner_map.cast(),
                (&raw const key).cast(),
                (&raw const value).cast(),
                0,
            );
        }
        0
    }

    #[inline(never)]
    fn access_map_in_array(tgid: &i32, pid_tgid: u64) -> u64 {
        let outer_array_map = &raw const OUTER_ARRAY_MAP;
        acc_map_in_map(outer_array_map, tgid, pid_tgid)
    }

    #[inline(never)]
    fn sleepable_access_map_in_array(tgid: &i32, pid_tgid: u64) -> u64 {
        let outer_array_map = &raw const OUTER_ARRAY_MAP;
        acc_map_in_map(outer_array_map, tgid, pid_tgid)
    }

    #[inline(never)]
    fn access_map_in_htab(tgid: &i32, pid_tgid: u64) -> u64 {
        let outer_htab_map = &raw const OUTER_HTAB_MAP;
        acc_map_in_map(outer_htab_map, tgid, pid_tgid)
    }

    #[inline(never)]
    fn sleepable_access_map_in_htab(tgid: &i32, pid_tgid: u64) -> u64 {
        let outer_htab_map = &raw const OUTER_HTAB_MAP;
        acc_map_in_map(outer_htab_map, tgid, pid_tgid)
    }

    holds!(
        access_map_in_array,
        sleepable_access_map_in_array,
        access_map_in_htab,
        sleepable_access_map_in_htab,
        => [LinuxSafe, XDP]
    );
};

/// `progs/inner_array_lookup.c:17`, `handle__sys_enter`: the
/// `raw_tp/sys_enter` program looks up the key 2 of the hash of maps
/// `outer_map1`, returns 1 at a null answer, looks up the key 3 of the inner
/// array (5 `int` values), returns 1 at a null answer, and stores 2 into the
/// value where it holds 1, returning 0. `prog_tests/inner_array_lookup.c`
/// states that `inner_array_lookup__open_and_load()` answers a skeleton:
/// the kernel loads the program.
const _: () = {
    static OUTER_MAP1: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH_OF_MAPS, 4, 4, 3, 0)
            .inner(&OUTER_MAP1_INNER);
    static OUTER_MAP1_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 5, 0);

    #[inline(never)]
    fn handle__sys_enter() -> u64 {
        let outer_map1 = &raw const OUTER_MAP1;
        let outer_key: i32 = 2;
        let inner_key: i32 = 3;
        let map =
            bpf_map_lookup_elem(outer_map1, (&raw const outer_key).cast());
        if map.is_null() {
            return 1;
        }
        let val =
            bpf_map_lookup_elem(map.cast(), (&raw const inner_key).cast());
        if val.is_null() {
            return 1;
        }
        if load32(val, 0) == 1 {
            store32(val, 0, 2);
        }
        0
    }

    holds!(handle__sys_enter => [LinuxSafe, XDP]);
};

/// `progs/test_btf_map_in_map.c:108`, `handle__sys_enter`: the
/// `raw_tp/sys_enter` program looks up the key 0 of the array of maps
/// `outer_arr`, of the hash of maps `outer_hash` and of the array of maps
/// `outer_arr_dyn` (whose inner maps, `BPF_F_INNER_MAP`, differ in
/// `max_entries`) in turn, returns 1 at each null answer, and writes the
/// global `input`, `input + 1` and `input + 2` at the key 0 of the three
/// inner maps through `bpf_map_update_elem`, returning 0.
/// `prog_tests/btf_map_in_map.c` states `CHECK(!skel, "skel_open", "failed
/// to open&load skeleton\n")` on `test_btf_map_in_map__open_and_load()`:
/// the kernel loads the program.
const _: () = {
    static OUTER_ARR: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 3, 0)
            .inner(&OUTER_ARR_INNER);
    static OUTER_ARR_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static OUTER_HASH: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH_OF_MAPS, 4, 4, 5, 0)
            .inner(&OUTER_HASH_INNER);
    static OUTER_HASH_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static OUTER_ARR_DYN: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 3, 0)
            .inner(&OUTER_ARR_DYN_INNER);
    static OUTER_ARR_DYN_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, BPF_F_INNER_MAP);

    #[inline(never)]
    fn handle__sys_enter(input: &i32) -> u64 {
        let outer_arr = &raw const OUTER_ARR;
        let outer_hash = &raw const OUTER_HASH;
        let outer_arr_dyn = &raw const OUTER_ARR_DYN;
        let key: i32 = 0;
        let inner_map = bpf_map_lookup_elem(outer_arr, (&raw const key).cast());
        if inner_map.is_null() {
            return 1;
        }
        let val = *input;
        bpf_map_update_elem(
            inner_map.cast(),
            (&raw const key).cast(),
            (&raw const val).cast(),
            0,
        );
        let inner_map =
            bpf_map_lookup_elem(outer_hash, (&raw const key).cast());
        if inner_map.is_null() {
            return 1;
        }
        let val = input.wrapping_add(1);
        bpf_map_update_elem(
            inner_map.cast(),
            (&raw const key).cast(),
            (&raw const val).cast(),
            0,
        );
        let inner_map =
            bpf_map_lookup_elem(outer_arr_dyn, (&raw const key).cast());
        if inner_map.is_null() {
            return 1;
        }
        let val = input.wrapping_add(2);
        bpf_map_update_elem(
            inner_map.cast(),
            (&raw const key).cast(),
            (&raw const val).cast(),
            0,
        );
        0
    }

    holds!(handle__sys_enter => [LinuxSafe, XDP]);
};

/// `progs/mmap_inner_array.c:20`, `add_to_list_in_inner_array`: the
/// `fentry` program of `sys_nanosleep` takes the low half of
/// `bpf_get_current_pid_tgid()` as `curr_pid`, returns 0 where the global
/// `done` stands set or `curr_pid` differs from the global `pid`, sets
/// `pid_match`, looks up `curr_pid` in the hash of maps `outer_map`,
/// returns 0 at a null answer, sets `outer_map_match`, looks up the key 0
/// of the inner `BPF_F_MMAPABLE` array of `__u64` values, returns 0 at a
/// null answer, and stores the global `match_value` into the value and sets
/// `done`, returning 0. `prog_tests/test_mmap_inner_array.c` states
/// `ASSERT_OK_PTR(skel, "open_and_load")` on
/// `mmap_inner_array__open_and_load()`: the kernel loads the program.
const _: () = {
    static OUTER_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH_OF_MAPS, 4, 4, 1, 0)
            .inner(&OUTER_MAP_INNER);
    static OUTER_MAP_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, BPF_F_MMAPABLE);

    #[inline(never)]
    fn add_to_list_in_inner_array(
        pid: &i32,
        match_value: &u64,
        done: &mut bool,
        pid_match: &mut bool,
        outer_map_match: &mut bool,
        pid_tgid: u64,
    ) -> u64 {
        let outer_map = &raw const OUTER_MAP;
        let zero: u32 = 0;
        let curr_pid = low32(pid_tgid);
        if *done || curr_pid != pid.cast_unsigned() {
            return 0;
        }
        *pid_match = true;
        let map = bpf_map_lookup_elem(outer_map, (&raw const curr_pid).cast());
        if map.is_null() {
            return 0;
        }
        *outer_map_match = true;
        let value = bpf_map_lookup_elem(map.cast(), (&raw const zero).cast());
        if value.is_null() {
            return 0;
        }
        store64(value, 0, *match_value);
        *done = true;
        0
    }

    holds!(add_to_list_in_inner_array => [LinuxSafe, XDP]);
};

/// `progs/map_in_map_btf.c:28` and `progs/normal_map_btf.c:17`,
/// `add_to_list_in_inner_array` and `add_to_list_in_array`: each `fentry`
/// program of `sys_nanosleep` returns 0 where the global `done` stands set
/// or the low half of `bpf_get_current_pid_tgid()` differs from the global
/// `pid`, looks up the key 0 of the 24-byte `struct map_value` (`struct
/// bpf_list_head head` 0, `struct bpf_spin_lock lock` 16) in the inner
/// array of `outer_array` (in `array`), returning 0 at each null answer,
/// allocates a 32-byte `struct node_data` (`data` 0, `struct bpf_list_node
/// node` 8), returning 0 at a null answer, pushes `&new->node` to the back
/// of `head` under `lock` and sets `done`, returning 0.
/// `prog_tests/map_btf.c` states `ASSERT_OK_PTR(skel, "open_load")` on
/// `map_in_map_btf__open_and_load()` and on
/// `normal_map_btf__open_and_load()`: the kernel loads both programs.
const _: () = {
    static OUTER_ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0)
            .inner(&OUTER_ARRAY_INNER);
    static OUTER_ARRAY_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 24, 1, 0);
    static ARRAY: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 24, 1, 0);

    #[inline(never)]
    fn add_to_list_in_inner_array(
        pid: &i32,
        done: &mut bool,
        pid_tgid: u64,
        local_type_id: u64,
    ) -> u64 {
        let outer_array = &raw const OUTER_ARRAY;
        let zero: i32 = 0;
        if *done || low32(pid_tgid) != pid.cast_unsigned() {
            return 0;
        }
        let map = bpf_map_lookup_elem(outer_array, (&raw const zero).cast());
        if map.is_null() {
            return 0;
        }
        let value = bpf_map_lookup_elem(map.cast(), (&raw const zero).cast());
        if value.is_null() {
            return 0;
        }
        let new = bpf_obj_new(local_type_id);
        if new.is_null() {
            return 0;
        }
        bpf_spin_lock(value.wrapping_add(16));
        bpf_list_push_back(value, new.wrapping_add(8));
        bpf_spin_unlock(value.wrapping_add(16));
        *done = true;
        0
    }

    #[inline(never)]
    fn add_to_list_in_array(
        pid: &i32,
        done: &mut bool,
        pid_tgid: u64,
        local_type_id: u64,
    ) -> u64 {
        let array = &raw const ARRAY;
        let zero: i32 = 0;
        if *done || low32(pid_tgid).cast_signed() != *pid {
            return 0;
        }
        let value = bpf_map_lookup_elem(array, (&raw const zero).cast());
        if value.is_null() {
            return 0;
        }
        let new = bpf_obj_new(local_type_id);
        if new.is_null() {
            return 0;
        }
        bpf_spin_lock(value.wrapping_add(16));
        bpf_list_push_back(value, new.wrapping_add(8));
        bpf_spin_unlock(value.wrapping_add(16));
        *done = true;
        0
    }

    holds!(add_to_list_in_inner_array, add_to_list_in_array => [
        LinuxSafe, XDP,
    ]);
};

/// `progs/map_excl.c:7` and `:14`, `should_have_access` and
/// `should_not_have_access`: each `fentry.s` program writes the frame value
/// `0xdeadbeef` at the key 0 of the array `excl_map` and returns 0.
/// `prog_tests/map_excl.c` makes `excl_map` exclusive to the hash of
/// `should_have_access` through `bpf_map__set_exclusive_program`, then
/// loads each program alone: `ASSERT_OK(err, "map_excl__load")` for
/// `should_have_access` and `ASSERT_EQ(err, -EACCES, "exclusive map access
/// not denied\n")` for `should_not_have_access`. The kernel loads the first
/// and ends the load of the second at the map, whose exclusive hash the
/// program differs from, before it walks the program.
const _: () = {
    static EXCL_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn should_have_access() -> u64 {
        let excl_map = &raw const EXCL_MAP;
        let key: i32 = 0;
        let value: i32 = 0xdeadbeef_u32.cast_signed();
        bpf_map_update_elem(
            excl_map,
            (&raw const key).cast(),
            (&raw const value).cast(),
            0,
        );
        0
    }

    #[inline(never)]
    fn should_not_have_access() -> u64 {
        ended()
    }

    holds!(should_have_access => [LinuxSafe, XDP]);
    breaks!(should_not_have_access => [LinuxSafe, XDP]);
};

/// `progs/test_map_in_map.c:51`, `xdp_mimtest0`: the `xdp` program looks up
/// the key 0 of the array of maps `mim_array`, returns `XDP_DROP` (1) at a
/// null answer, hands the frame key 0 and value 123 to
/// `bpf_map_update_elem` on the inner map, looks the key up there and
/// returns `XDP_DROP` where the answer stands null or its `int` differs
/// from 123, then looks up the key 0 of the hash of maps `mim_hash`,
/// returns `XDP_DROP` at a null answer, updates the inner map the same way
/// and returns `XDP_PASS` (2); both outer maps take the hash map
/// `test_map_in_map` creates (`int` keys and values) as the inner map
/// template, and `mim_array_pe` and `mim_hash_pe` hold the perf event array
/// `inner_map0`. `test_map_in_map` of `test_maps.c` sets the inner map
/// template and ends the run with "Failed to load test prog\n" where
/// `bpf_object__load` answers an error: the kernel loads the program.
const _: () = {
    static MIM_ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0);
    static MIM_HASH: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH_OF_MAPS, 4, 4, 1, 0);

    #[inline(never)]
    fn xdp_mimtest0() -> u64 {
        let mim_array = &raw const MIM_ARRAY;
        let mim_hash = &raw const MIM_HASH;
        let value: i32 = 123;
        let key: i32 = 0;
        let map = bpf_map_lookup_elem(mim_array, ptr::from_ref(&key).cast());
        if map.is_null() {
            return 1;
        }
        bpf_map_update_elem(
            map.cast(),
            ptr::from_ref(&key).cast(),
            ptr::from_ref(&value).cast(),
            0,
        );
        let value_p =
            bpf_map_lookup_elem(map.cast(), ptr::from_ref(&key).cast());
        if value_p.is_null() || low32(load32(value_p, 0)).cast_signed() != 123 {
            return 1;
        }
        let map = bpf_map_lookup_elem(mim_hash, ptr::from_ref(&key).cast());
        if map.is_null() {
            return 1;
        }
        bpf_map_update_elem(
            map.cast(),
            ptr::from_ref(&key).cast(),
            ptr::from_ref(&value).cast(),
            0,
        );
        2
    }

    holds!(xdp_mimtest0 => [LinuxSafe, XDP]);
};

/// `progs/test_map_in_map_invalid.c:21`, `xdp_noop0`: the `xdp` program
/// returns `XDP_PASS` beside the array of maps `mim`, whose `max_entries` 0
/// the kernel ends at `BPF_MAP_CREATE` before the program reaches it.
/// `test_map_in_map` of `test_maps.c` ends the run with "Loading obj
/// supposed to fail\n" where `bpf_object__load` answers success: the load
/// of the object ends.
const _: () = {
    #[inline(never)]
    fn xdp_noop0() -> u64 {
        ended()
    }

    breaks!(xdp_noop0 => [LinuxSafe, XDP]);
};

/// `progs/test_prog_array_init.c:12` and `:30`, `tailcall_1` and `entry`:
/// the `raw_tp/sys_enter` program `tailcall_1` stores 42 into the global
/// `value` and returns 0; `entry` returns 0 where the upper half of
/// `bpf_get_current_pid_tgid()` differs from the frozen `my_pid`, and
/// otherwise tail calls into the slot 1 of `prog_array_init`, which the
/// loader fills with `tailcall_1`, returning 0 past an empty slot.
/// `prog_tests/prog_array_init.c` states `ASSERT_OK(err, "could not load
/// BPF object")` on `test_prog_array_init__load`: the kernel loads the two
/// programs.
const _: () = {
    static PROG_ARRAY_INIT: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 2, 0);

    #[inline(never)]
    fn tailcall_1(value: &mut i32) -> u64 {
        *value = 42;
        0
    }

    #[inline(never)]
    fn entry(
        context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        my_pid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        let prog_array_init = &raw const PROG_ARRAY_INIT;
        let context = core::ptr::from_ref(context).cast::<u8>();
        let pid = low32(pid_tgid >> 32).cast_signed();
        if pid != *my_pid {
            return 0;
        }
        bpf_tail_call(context, prog_array_init, 1);
        0
    }

    holds!(tailcall_1, entry => [LinuxSafe, XDP]);
};

/// `progs/map_ptr_kern.c:686`, `cg_skb`: the `cgroup_skb/egress` program
/// stores each map type into the global `g_map_type` (`VERIFY_TYPE`) and
/// returns 0 where the check of that map answers 0, 1 after the 26 checks;
/// each check stores the line of each condition into the global `g_line`
/// before it (`VERIFY`, the line numbers below) and answers 0 where the
/// condition fails. The map pointers read through the `preserve_access_index`
/// structs the loader relocates against the x86-64 kernel BTF: `struct
/// bpf_map` (296 bytes) `map_type` 64, `key_size` 68, `value_size` 72,
/// `max_entries` 76, `id` 92; `struct bpf_htab` (896 bytes) `count` 816,
/// `n_buckets` 824, `elem_size` 828; `struct bpf_array` (312 bytes)
/// `elem_size` 296; `struct bpf_ringbuf_map` (304 bytes) `rb` 296; and
/// `struct bpf_ringbuf` `consumer_pos` 4096 and `producer_pos` 8192, read
/// through the BTF pointer `rb`. The checks compare the fields of the map
/// pointer with themselves (`check_bpf_map_ptr`), with the map type, the
/// key size, the value size and `max_entries` (`MAX_ENTRIES` 8, 0 for the
/// storage maps, `page_size` for the ring buffer) and `id > 0`
/// (`check_bpf_map_fields`); `check_hash` runs the `__noinline`
/// `check_default_noinline`, checks `n_buckets == 8`, `elem_size == 64`,
/// `count.counter` and `bpf_map_sum_elem_count` at 0, updates the keys 0 to
/// 3 with 1 and checks both at 4; `check_array` checks `elem_size == 8` and
/// looks up the keys below `max_entries` and `LOOP_BOUND` (`0xf`), checking
/// 8 lookups and 8 non-null answers; the maps of maps check the
/// `max_entries` 1234 of the inner map at the key 0 or 2; `check_ringbuf`
/// reserves 128 bytes of `m_ringbuf`, discards them and checks `rb`,
/// `consumer_pos == 0` and `producer_pos == 128 + BPF_RINGBUF_HDR_SZ` (8).
/// `prog_tests/map_ptr.c` sets the `max_entries` of `m_ringbuf` and
/// `page_size` to the page size and states `ASSERT_OK(err, "skel_load")` on
/// `map_ptr_kern_lskel__load`: the kernel loads the program.
const _: () = {
    const MAX_ENTRIES: u32 = 8;
    const HALF_ENTRIES: u32 = MAX_ENTRIES >> 1;
    const LOOP_BOUND: u32 = 0xf;
    const INNER_MAX_ENTRIES: u32 = 1234;
    const BPF_RINGBUF_HDR_SZ: u64 = 8;

    #[rustc_macro_transparency = "semiopaque"]
    macro at_line($g_line:expr, $line:literal, $condition:expr) {
        *$g_line = $line;
        if !$condition {
            return 0;
        }
    }

    #[inline(always)]
    fn check_bpf_map_fields(
        map: *const u8,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        g_map_type: &u32,
        g_line: &mut u32,
    ) -> i32 {
        at_line!(g_line, 41, load32(map.cast(), 64) == u64::from(*g_map_type));
        at_line!(g_line, 42, load32(map.cast(), 68) == u64::from(key_size));
        at_line!(g_line, 43, load32(map.cast(), 72) == u64::from(value_size));
        at_line!(g_line, 44, load32(map.cast(), 76) == u64::from(max_entries));
        at_line!(g_line, 45, load32(map.cast(), 92) > 0);
        1
    }

    #[inline(always)]
    fn check_bpf_map_ptr(
        indirect: *const u8,
        direct: *const u8,
        g_line: &mut u32,
    ) -> i32 {
        at_line!(
            g_line,
            53,
            load32(indirect.cast(), 64) == load32(direct.cast(), 64)
        );
        at_line!(
            g_line,
            54,
            load32(indirect.cast(), 68) == load32(direct.cast(), 68)
        );
        at_line!(
            g_line,
            55,
            load32(indirect.cast(), 72) == load32(direct.cast(), 72)
        );
        at_line!(
            g_line,
            56,
            load32(indirect.cast(), 76) == load32(direct.cast(), 76)
        );
        at_line!(
            g_line,
            57,
            load32(indirect.cast(), 92) == load32(direct.cast(), 92)
        );
        1
    }

    #[inline(always)]
    fn check(
        indirect: *const u8,
        direct: *const u8,
        sizes: (u32, u32, u32),
        g_map_type: &u32,
        g_line: &mut u32,
    ) -> i32 {
        let (key_size, value_size, max_entries) = sizes;
        at_line!(g_line, 65, check_bpf_map_ptr(indirect, direct, g_line) != 0);
        at_line!(
            g_line,
            66,
            check_bpf_map_fields(
                indirect,
                key_size,
                value_size,
                max_entries,
                g_map_type,
                g_line,
            ) != 0
        );
        1
    }

    #[inline(always)]
    fn check_default(
        indirect: *const u8,
        direct: *const u8,
        g_map_type: &u32,
        g_line: &mut u32,
    ) -> i32 {
        at_line!(
            g_line,
            74,
            check(indirect, direct, (4, 4, MAX_ENTRIES), g_map_type, g_line)
                != 0
        );
        1
    }

    #[inline(never)]
    fn check_default_noinline(
        indirect: *const u8,
        direct: *const u8,
        g_map_type: &u32,
        g_line: &mut u32,
    ) -> i32 {
        at_line!(
            g_line,
            82,
            check(indirect, direct, (4, 4, MAX_ENTRIES), g_map_type, g_line)
                != 0
        );
        1
    }

    #[inline(always)]
    fn check_hash(
        m_hash: &[u8; 896],
        g_map_type: &u32,
        g_line: &mut u32,
    ) -> i32 {
        let hash = m_hash.as_ptr();
        let map = m_hash.as_ptr();
        at_line!(
            g_line,
            114,
            check_default_noinline(hash, map, g_map_type, g_line) != 0
        );
        at_line!(g_line, 116, load32(hash, 824) == u64::from(MAX_ENTRIES));
        at_line!(g_line, 117, load32(hash, 828) == 64);
        at_line!(g_line, 119, load32(hash, 816) == 0);
        at_line!(
            g_line,
            120,
            bpf_map_sum_elem_count(map.cast()).cast_signed() == 0
        );
        let mut i: u32 = 0;
        while i < HALF_ENTRIES {
            let key: u32 = i;
            let val: u32 = 1;
            if bpf_map_update_elem(
                hash.cast(),
                ptr::from_ref(&key).cast(),
                ptr::from_ref(&val).cast(),
                0,
            )
            .cast_signed()
                != 0
            {
                return 0;
            }
            i += 1;
        }
        at_line!(g_line, 129, load32(hash, 816) == u64::from(HALF_ENTRIES));
        at_line!(
            g_line,
            130,
            bpf_map_sum_elem_count(map.cast()).cast_signed()
                == i64::from(HALF_ENTRIES)
        );
        1
    }

    #[inline(always)]
    fn check_array(
        m_array: &[u8; 312],
        g_map_type: &u32,
        g_line: &mut u32,
    ) -> i32 {
        let array = m_array.as_ptr();
        let map = m_array.as_ptr();
        let mut n_lookups: i32 = 0;
        let mut n_keys: i32 = 0;
        at_line!(
            g_line,
            153,
            check_default(array, map, g_map_type, g_line) != 0
        );
        at_line!(g_line, 155, load32(array, 296) == 8);
        let mut i: u32 = 0;
        while u64::from(i) < load32(array, 76) && i < LOOP_BOUND {
            let key: u32 = i;
            let val =
                bpf_map_lookup_elem(array.cast(), ptr::from_ref(&key).cast());
            n_lookups += 1;
            if !val.is_null() {
                n_keys += 1;
            }
            i += 1;
        }
        at_line!(g_line, 166, n_lookups.cast_unsigned() == MAX_ENTRIES);
        at_line!(g_line, 167, n_keys.cast_unsigned() == MAX_ENTRIES);
        1
    }

    #[inline(always)]
    fn check_of_maps(
        outer: *const BpfMap,
        key: i32,
        lines: (u32, u32, u32),
        g_map_type: &u32,
        g_line: &mut u32,
    ) -> i32 {
        let (default_line, null_line, entries_line) = lines;
        *g_line = default_line;
        if check_default(outer.cast(), outer.cast(), g_map_type, g_line) == 0 {
            return 0;
        }
        let inner_map = bpf_map_lookup_elem(outer, ptr::from_ref(&key).cast());
        *g_line = null_line;
        if inner_map.is_null() {
            return 0;
        }
        *g_line = entries_line;
        if load32(inner_map, 76) != u64::from(INNER_MAX_ENTRIES) {
            return 0;
        }
        1
    }

    #[inline(always)]
    fn check_ringbuf(
        m_ringbuf: &[u8; 304],
        page_size: &i32,
        g_map_type: &u32,
        g_line: &mut u32,
    ) -> i32 {
        let ringbuf = m_ringbuf.as_ptr();
        let map = m_ringbuf.as_ptr();
        at_line!(
            g_line,
            671,
            check(
                ringbuf,
                map,
                (0, 0, page_size.cast_unsigned()),
                g_map_type,
                g_line,
            ) != 0
        );
        let reserved = bpf_ringbuf_reserve(map.cast(), 128, 0);
        at_line!(g_line, 674, !reserved.is_null());
        bpf_ringbuf_discard(reserved, 0);
        let rb: *const u8 =
            ptr::with_exposed_provenance(offset(load64(ringbuf, 296)));
        at_line!(g_line, 678, !rb.is_null());
        let mut consumer_pos = 0_u64;
        bpf_probe_read_kernel(
            ptr::from_mut(&mut consumer_pos).cast(),
            8,
            rb.wrapping_add(4096),
        );
        at_line!(g_line, 679, consumer_pos == 0);
        let mut producer_pos = 0_u64;
        bpf_probe_read_kernel(
            ptr::from_mut(&mut producer_pos).cast(),
            8,
            rb.wrapping_add(8192),
        );
        at_line!(g_line, 680, producer_pos == 128 + BPF_RINGBUF_HDR_SZ);
        1
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro with_map_type($g_map_type:expr, $map_type:literal, $check:expr) {
        *$g_map_type = $map_type;
        if $check == 0 {
            return bounded(0, 0, 3);
        }
    }

    #[inline(never)]
    fn cg_skb(
        maps: (&[u8; 896], &[u8; 312], &[u8; 312], &[u8; 312], &[u8; 896]),
        m_percpu_array: &[u8; 312],
        m_stack_trace: &[u8; 296],
        m_cgroup_array: &[u8; 312],
        lru: (&[u8; 896], &[u8; 896]),
        m_lpm_trie: &[u8; 296],
        of_maps: (&[u8; 312], &[u8; 896]),
        sockets: (&[u8; 296], &[u8; 296], &[u8; 296], &[u8; 296], &[u8; 296]),
        storages: (&[u8; 296], &[u8; 312], &[u8; 296]),
        queues: (&[u8; 296], &[u8; 296], &[u8; 296], &[u8; 296]),
        m_ringbuf: &[u8; 304],
        page_size: &i32,
        g_map_type: &mut u32,
        g_line: &mut u32,
    ) -> u64 {
        let (m_hash, m_array, m_prog_array, m_perf_event_array, m_percpu_hash) =
            maps;
        let (m_lru_hash, m_lru_percpu_hash) = lru;
        let (m_array_of_maps, m_hash_of_maps) = of_maps;
        let (m_devmap, m_sockmap, m_cpumap, m_xskmap, m_sockhash) = sockets;
        let (m_cgroup_storage, m_reuseport_sockarray, m_percpu_cgroup_storage) =
            storages;
        let (m_queue, m_stack, m_sk_storage, m_devmap_hash) = queues;
        with_map_type!(g_map_type, 1, check_hash(m_hash, g_map_type, g_line));
        with_map_type!(g_map_type, 2, check_array(m_array, g_map_type, g_line));
        with_map_type!(g_map_type, 3, {
            let map = m_prog_array.as_ptr();
            *g_line = 184;
            i32::from(check_default(map, map, g_map_type, g_line) != 0)
        });
        with_map_type!(g_map_type, 4, {
            let map = m_perf_event_array.as_ptr();
            *g_line = 201;
            i32::from(check_default(map, map, g_map_type, g_line) != 0)
        });
        with_map_type!(g_map_type, 5, {
            let map = m_percpu_hash.as_ptr();
            *g_line = 218;
            i32::from(check_default(map, map, g_map_type, g_line) != 0)
        });
        with_map_type!(g_map_type, 6, {
            let map = m_percpu_array.as_ptr();
            *g_line = 235;
            i32::from(check_default(map, map, g_map_type, g_line) != 0)
        });
        with_map_type!(g_map_type, 7, {
            let map = m_stack_trace.as_ptr();
            *g_line = 257;
            i32::from(
                check(map, map, (4, 8, MAX_ENTRIES), g_map_type, g_line) != 0,
            )
        });
        with_map_type!(g_map_type, 8, {
            let map = m_cgroup_array.as_ptr();
            *g_line = 275;
            i32::from(check_default(map, map, g_map_type, g_line) != 0)
        });
        with_map_type!(g_map_type, 9, {
            let map = m_lru_hash.as_ptr();
            *g_line = 292;
            i32::from(check_default(map, map, g_map_type, g_line) != 0)
        });
        with_map_type!(g_map_type, 10, {
            let map = m_lru_percpu_hash.as_ptr();
            *g_line = 309;
            i32::from(check_default(map, map, g_map_type, g_line) != 0)
        });
        with_map_type!(g_map_type, 11, {
            let map = m_lpm_trie.as_ptr();
            *g_line = 336;
            i32::from(
                check(map, map, (8, 4, MAX_ENTRIES), g_map_type, g_line) != 0,
            )
        });
        with_map_type!(
            g_map_type,
            12,
            check_of_maps(
                m_array_of_maps.as_ptr().cast(),
                0,
                (373, 375, 376),
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            13,
            check_of_maps(
                m_hash_of_maps.as_ptr().cast(),
                2,
                (400, 402, 403),
                g_map_type,
                g_line,
            )
        );
        with_map_type!(g_map_type, 14, {
            let map = m_devmap.as_ptr();
            *g_line = 424;
            i32::from(check_default(map, map, g_map_type, g_line) != 0)
        });
        with_map_type!(g_map_type, 15, {
            let map = m_sockmap.as_ptr();
            *g_line = 445;
            i32::from(check_default(map, map, g_map_type, g_line) != 0)
        });
        with_map_type!(g_map_type, 16, {
            let map = m_cpumap.as_ptr();
            *g_line = 466;
            i32::from(check_default(map, map, g_map_type, g_line) != 0)
        });
        with_map_type!(g_map_type, 17, {
            let map = m_xskmap.as_ptr();
            *g_line = 487;
            i32::from(check_default(map, map, g_map_type, g_line) != 0)
        });
        with_map_type!(g_map_type, 18, {
            let map = m_sockhash.as_ptr();
            *g_line = 508;
            i32::from(check_default(map, map, g_map_type, g_line) != 0)
        });
        with_map_type!(g_map_type, 19, {
            let map = m_cgroup_storage.as_ptr();
            *g_line = 529;
            i32::from(check(map, map, (16, 4, 0), g_map_type, g_line) != 0)
        });
        with_map_type!(g_map_type, 20, {
            let map = m_reuseport_sockarray.as_ptr();
            *g_line = 552;
            i32::from(check_default(map, map, g_map_type, g_line) != 0)
        });
        with_map_type!(g_map_type, 21, {
            let map = m_percpu_cgroup_storage.as_ptr();
            *g_line = 569;
            i32::from(check(map, map, (16, 4, 0), g_map_type, g_line) != 0)
        });
        with_map_type!(g_map_type, 22, {
            let map = m_queue.as_ptr();
            *g_line = 590;
            i32::from(
                check(map, map, (0, 4, MAX_ENTRIES), g_map_type, g_line) != 0,
            )
        });
        with_map_type!(g_map_type, 23, {
            let map = m_stack.as_ptr();
            *g_line = 606;
            i32::from(
                check(map, map, (0, 4, MAX_ENTRIES), g_map_type, g_line) != 0,
            )
        });
        with_map_type!(g_map_type, 24, {
            let map = m_sk_storage.as_ptr();
            *g_line = 628;
            i32::from(check(map, map, (4, 4, 0), g_map_type, g_line) != 0)
        });
        with_map_type!(g_map_type, 25, {
            let map = m_devmap_hash.as_ptr();
            *g_line = 645;
            i32::from(check_default(map, map, g_map_type, g_line) != 0)
        });
        with_map_type!(
            g_map_type,
            27,
            check_ringbuf(m_ringbuf, page_size, g_map_type, g_line,)
        );
        bounded(1, 0, 3)
    }

    holds!(cg_skb => [LinuxSafe, XDP]);
};
