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
    fn read_with_negative_offset_rejected(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let r1 = map_array_48b;
        let _r6 = load64(r1.cast(), -8);
        1
    }

    #[inline(never)]
    fn read_with_negative_offset_rejected_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let r1 = map_array_48b;
        let _r6 = load64(r1.cast(), -8);
        1
    }

    #[inline(never)]
    fn bpf_map_ptr_write_rejected(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn bpf_map_ptr_write_rejected_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn read_non_existent_field_rejected(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let _r6: u64 = 0;
        let r1 = map_array_48b;
        let _r6 = load32(r1.cast(), 41);
        1
    }

    #[inline(never)]
    fn read_non_existent_field_rejected_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let _r6: u64 = 0;
        let r1 = map_array_48b;
        let _r6 = load32(r1.cast(), 41);
        1
    }

    #[inline(never)]
    fn read_beyond_sha_field_rejected(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let _r6: u64 = 0;
        let r1 = map_array_48b;
        let _r6 = load32(r1.cast(), 30);
        1
    }

    #[inline(never)]
    fn read_beyond_sha_field_rejected_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let _r6: u64 = 0;
        let r1 = map_array_48b;
        let _r6 = load32(r1.cast(), 30);
        1
    }

    #[inline(never)]
    fn ptr_read_ops_field_accepted(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let _r6: u64 = 0;
        let r1 = map_array_48b;
        let _r6 = load64(r1.cast(), 32);
        1
    }

    #[inline(never)]
    fn ptr_read_ops_field_accepted_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let _r6: u64 = 0;
        let r1 = map_array_48b;
        let _r6 = load64(r1.cast(), 32);
        1
    }

    pending!(ptr_read_ops_field_accepted => [LinuxSafe, XDP]);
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
    fn map_ptr_map_ptr_r(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn map_ptr_map_ptr_r_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn _0_r_r_map_ptr(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
    fn _0_r_r_map_ptr_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn dummy_prog_42_socket(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        42
    }

    #[inline(never)]
    fn dummy_prog_24_socket(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
#[allow(
    non_snake_case,
    reason = "the programs keep the names the kernel source gives them"
)]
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
        let map_in_map = &MAP_IN_MAP;
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r0 = if context.is_null() {
            lookup_hash_map_in_map__1(map_array_48b.cast())
        } else {
            lookup_hash_map_in_map__2(map_in_map)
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

    pending!(pointers_for_lookup_hash_array => [LinuxSafe, XDP]);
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
        pointers_for_lookup_tail_tail_2,
        pointers_for_lookup_tail_tail_2_unprivileged,
        => [LinuxSafe, XDP]
    );
    pending!(pointers_for_lookup_tail_tail_1 => [LinuxSafe, XDP]);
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
    fn map_in_map_access(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn map_in_map_access_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn map_in_map_dynamic_inner_array_lookup_is_nullable(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn map_in_map_state_pruning(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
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
    fn invalid_inner_map_pointer(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn invalid_inner_map_pointer_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn on_the_inner_map_pointer(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn on_the_inner_map_pointer_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn map_ptr_is_never_null(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        let r1 = &raw const MAP_IN_MAP;
        if r1.is_null() {
            return ended();
        }
        r0
    }

    #[inline(never)]
    fn map_ptr_is_never_null_inner(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn map_ptr_is_never_null_inner_spill_fill(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

    pending!(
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
    fn map_ptr_is_never_null_rb(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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

    pending!(map_ptr_is_never_null_rb => [LinuxSafe, XDP]);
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
    fn map_lookup_in_stack_trace(
        _context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
    ) -> u64 {
        let map_stacktrace = &raw const MAP_STACKTRACE;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let _r2 = r10.wrapping_offset(-8);
        let _r1 = map_stacktrace;
        ended()
    }

    #[inline(never)]
    fn map_lookup_in_prog_array(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_prog2_socket = &raw const MAP_PROG2_SOCKET;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let _r2 = r10.wrapping_offset(-8);
        let _r1 = map_prog2_socket;
        ended()
    }

    #[inline(never)]
    fn map_lookup_in_prog_array_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
/// `fd_array_cnt`: `r1` takes the map of `new_map` (`BPF_LD_MAP_FD`, an array
/// of one 8-byte value under a 4-byte key), the 8 frame bytes at `r10 - 8` take
/// the key 0, `bpf_map_lookup_elem(r1, r10 - 8)` runs, and the program returns
/// 0. The paths `no-fd-array`, `fd-array-ok`, `fd-array-dup-input`,
/// `fd-array-ref-maps-in-array` and `fd-array-ref-btfs` pass it a null
/// `fd_array` or one of maps and BTF objects the kernel binds to the program,
/// each `ASSERT_GE(prog_fd, 0)`: the kernel loads the program.
const _: () = {
    static MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0);

    #[rustc_macro_transparency = "semiopaque"]
    macro lookup_program($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(_context: &XdpMd<BPF_PROG_TYPE_XDP>) -> u64 {
                let mut frame = [0_u8; 8];
                let r10 = frame.len();
                let r1 = &raw const MAP;
                frame[r10 - 8..r10].copy_from_slice(&0_u64.to_le_bytes());
                let r2 = frame.as_ptr().wrapping_add(r10 - 8);
                let _r0 = bpf_map_lookup_elem(r1, r2);
                0
            }
        )+

        pending!($($name),+ => [LinuxSafe, XDP]);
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
    static MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0);

    #[inline(never)]
    fn fd_array_cnt_fd_array_trash_input_trash_1(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn fd_array_cnt_fd_array_trash_input_trash_2(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn fd_array_cnt_fd_array_trash_input_trash_removed(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.len();
        let r1 = &raw const MAP;
        frame[r10 - 8..r10].copy_from_slice(&0_u64.to_le_bytes());
        let r2 = frame.as_ptr().wrapping_add(r10 - 8);
        let _r0 = bpf_map_lookup_elem(r1, r2);
        0
    }

    #[inline(never)]
    fn fd_array_cnt_fd_array_2big(_context: &XdpMd<BPF_PROG_TYPE_XDP>) -> u64 {
        ended()
    }

    pending!(
        fd_array_cnt_fd_array_trash_input_trash_removed,
        => [LinuxSafe, XDP]
    );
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
        outer_map: &'static BpfMap,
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
    fn access_map_in_array(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        tgid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        let outer_array_map = &OUTER_ARRAY_MAP;
        acc_map_in_map(outer_array_map, tgid, pid_tgid)
    }

    #[inline(never)]
    fn sleepable_access_map_in_array(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        tgid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        sleepable();
        let outer_array_map = &OUTER_ARRAY_MAP;
        acc_map_in_map(outer_array_map, tgid, pid_tgid)
    }

    #[inline(never)]
    fn access_map_in_htab(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        tgid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        let outer_htab_map = &OUTER_HTAB_MAP;
        acc_map_in_map(outer_htab_map, tgid, pid_tgid)
    }

    #[inline(never)]
    fn sleepable_access_map_in_htab(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        tgid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        sleepable();
        let outer_htab_map = &OUTER_HTAB_MAP;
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
#[allow(
    non_snake_case,
    reason = "the programs keep the names the kernel source gives them"
)]
const _: () = {
    static OUTER_MAP1: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH_OF_MAPS, 4, 4, 3, 0)
            .inner(&OUTER_MAP1_INNER);
    static OUTER_MAP1_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 5, 0);

    #[inline(never)]
    fn handle__sys_enter(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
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
#[allow(
    non_snake_case,
    reason = "the programs keep the names the kernel source gives them"
)]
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
    fn handle__sys_enter(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        input: &i32,
    ) -> u64 {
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
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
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
    /// `struct node_data` (`progs/normal_map_btf.c`, 32 bytes): `data` 0,
    /// `node` 8.
    #[repr(C)]
    struct NodeData {
        data: u64,
        node: BpfListNode,
    }

    /// `struct map_value` (`progs/normal_map_btf.c`, 24 bytes): `head` 0,
    /// `lock` 16.
    #[repr(C)]
    struct MapValue {
        head: BpfListHead<NodeData, { core::mem::offset_of!(NodeData, node) }>,
        lock: BpfSpinLock,
    }

    static OUTER_ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0)
            .inner(&OUTER_ARRAY_INNER);
    static OUTER_ARRAY_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 24, 1, 0).value::<MapValue>();
    static ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 24, 1, 0).value::<MapValue>();

    #[inline(never)]
    fn add_to_list_in_inner_array(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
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
        let Some(new) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        bpf_spin_lock(value.wrapping_add(16));
        bpf_list_push_back(member!(value, MapValue, head), new.cast());
        bpf_spin_unlock(value.wrapping_add(16));
        *done = true;
        0
    }

    #[inline(never)]
    fn add_to_list_in_array(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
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
        let Some(new) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        bpf_spin_lock(value.wrapping_add(16));
        bpf_list_push_back(member!(value, MapValue, head), new.cast());
        bpf_spin_unlock(value.wrapping_add(16));
        *done = true;
        0
    }

    pending!(
        add_to_list_in_inner_array,
        add_to_list_in_array,
        => [LinuxSafe, XDP]
    );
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
    fn should_have_access(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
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
    fn should_not_have_access(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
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
    fn xdp_mimtest0(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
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

    pending!(xdp_mimtest0 => [LinuxSafe, XDP]);
};

/// `progs/test_map_in_map_invalid.c:21`, `xdp_noop0`: the `xdp` program
/// returns `XDP_PASS` beside the array of maps `mim`, whose `max_entries` 0
/// the kernel ends at `BPF_MAP_CREATE` before the program reaches it.
/// `test_map_in_map` of `test_maps.c` ends the run with "Loading obj
/// supposed to fail\n" where `bpf_object__load` answers success: the load
/// of the object ends.
const _: () = {
    #[inline(never)]
    fn xdp_noop0(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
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
    fn tailcall_1(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        value: &mut i32,
    ) -> u64 {
        *value = 42;
        0
    }

    #[inline(never)]
    fn entry(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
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
/// condition fails. Each of the 26 maps reads as the [`BpfMap`] static of
/// its definition, and each `preserve_access_index` cast as the cast of the
/// static to the struct of [`kernel`] the source names, the kernel struct of
/// the map type (`map_btf_id`): `struct bpf_map` (`map_type` 56, `key_size`
/// 60, `value_size` 64, `max_entries` 68, `id` 84) at the start of `struct
/// bpf_htab` (832 bytes: `count` 752, `n_buckets` 760, `elem_size` 764),
/// `struct bpf_array` (288 bytes: `elem_size` 272), `struct bpf_stack_map`
/// (312), `struct lpm_trie` (392), `struct bpf_dtab` (320), `struct
/// bpf_stab` (352), `struct bpf_cpu_map` (280), `struct xsk_map` (280),
/// `struct bpf_shtab` (360), `struct bpf_cgroup_storage_map` (304), `struct
/// reuseport_array` (272), `struct bpf_queue_stack` (288), `struct
/// bpf_local_storage_map` (288) and `struct bpf_ringbuf_map` (280: `rb`
/// 272), and `struct bpf_ringbuf` (`consumer_pos` 4096, `producer_pos`
/// 8192) read through the BTF pointer `rb`. The checks compare the fields of
/// the map pointer with themselves (`check_bpf_map_ptr`), with the map type,
/// the key size, the value size and `max_entries` (`MAX_ENTRIES` 8, 0 for the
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

    static M_HASH: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 4, MAX_ENTRIES, BPF_F_NO_PREALLOC);
    static M_ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, MAX_ENTRIES, 0);
    static M_PROG_ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, MAX_ENTRIES, 0);
    static M_PERF_EVENT_ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, MAX_ENTRIES, 0);
    static M_PERCPU_HASH: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_HASH, 4, 4, MAX_ENTRIES, 0);
    static M_PERCPU_ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 4, MAX_ENTRIES, 0);
    static M_STACK_TRACE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_STACK_TRACE, 4, 8, MAX_ENTRIES, 0);
    static M_CGROUP_ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_CGROUP_ARRAY, 4, 4, MAX_ENTRIES, 0);
    static M_LRU_HASH: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_LRU_HASH, 4, 4, MAX_ENTRIES, 0);
    static M_LRU_PERCPU_HASH: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_LRU_PERCPU_HASH, 4, 4, MAX_ENTRIES, 0);
    static M_LPM_TRIE: BpfMap = BpfMap::new(
        BPF_MAP_TYPE_LPM_TRIE,
        8,
        4,
        MAX_ENTRIES,
        BPF_F_NO_PREALLOC,
    );
    static INNER_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, INNER_MAX_ENTRIES, 0);
    static M_ARRAY_OF_MAPS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, MAX_ENTRIES, 0)
            .inner(&INNER_MAP);
    static M_HASH_OF_MAPS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH_OF_MAPS, 4, 4, MAX_ENTRIES, 0)
            .inner(&INNER_MAP);
    static M_DEVMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_DEVMAP, 4, 4, MAX_ENTRIES, 0);
    static M_SOCKMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SOCKMAP, 4, 4, MAX_ENTRIES, 0);
    static M_CPUMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_CPUMAP, 4, 4, MAX_ENTRIES, 0);
    static M_XSKMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_XSKMAP, 4, 4, MAX_ENTRIES, 0);
    static M_SOCKHASH: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SOCKHASH, 4, 4, MAX_ENTRIES, 0);
    static M_CGROUP_STORAGE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_CGROUP_STORAGE, 16, 4, 0, 0);
    static M_REUSEPORT_SOCKARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_REUSEPORT_SOCKARRAY, 4, 4, MAX_ENTRIES, 0);
    static M_PERCPU_CGROUP_STORAGE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE, 16, 4, 0, 0);
    static M_QUEUE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_QUEUE, 0, 4, MAX_ENTRIES, 0);
    static M_STACK: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_STACK, 0, 4, MAX_ENTRIES, 0);
    static M_SK_STORAGE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 4, 0, BPF_F_NO_PREALLOC);
    static M_DEVMAP_HASH: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_DEVMAP_HASH, 4, 4, MAX_ENTRIES, 0);
    static M_RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    /// `*(u32 *)&object->member`: a load of the 4 bytes of a member of the
    /// kernel struct of a map, at its offset.
    #[inline(always)]
    fn member32<T>(object: *const T, off: usize) -> u64 {
        load32(object.cast::<u8>(), off.cast_signed())
    }

    #[inline(always)]
    fn check_bpf_map_fields(
        map: *const kernel::BpfMap,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        g_map_type: &u32,
        g_line: &mut u32,
    ) -> i32 {
        at_line!(
            g_line,
            41,
            member32(map, field!(BpfMap, map_type)) == u64::from(*g_map_type)
        );
        at_line!(
            g_line,
            42,
            member32(map, field!(BpfMap, key_size)) == u64::from(key_size)
        );
        at_line!(
            g_line,
            43,
            member32(map, field!(BpfMap, value_size)) == u64::from(value_size)
        );
        at_line!(
            g_line,
            44,
            member32(map, field!(BpfMap, max_entries))
                == u64::from(max_entries)
        );
        at_line!(g_line, 45, member32(map, field!(BpfMap, id)) > 0);
        1
    }

    #[inline(always)]
    fn check_bpf_map_ptr(
        indirect: *const kernel::BpfMap,
        direct: *const kernel::BpfMap,
        g_line: &mut u32,
    ) -> i32 {
        at_line!(
            g_line,
            53,
            member32(indirect, field!(BpfMap, map_type))
                == member32(direct, field!(BpfMap, map_type))
        );
        at_line!(
            g_line,
            54,
            member32(indirect, field!(BpfMap, key_size))
                == member32(direct, field!(BpfMap, key_size))
        );
        at_line!(
            g_line,
            55,
            member32(indirect, field!(BpfMap, value_size))
                == member32(direct, field!(BpfMap, value_size))
        );
        at_line!(
            g_line,
            56,
            member32(indirect, field!(BpfMap, max_entries))
                == member32(direct, field!(BpfMap, max_entries))
        );
        at_line!(
            g_line,
            57,
            member32(indirect, field!(BpfMap, id))
                == member32(direct, field!(BpfMap, id))
        );
        1
    }

    #[inline(always)]
    fn check(
        indirect: *const kernel::BpfMap,
        direct: *const kernel::BpfMap,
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
        indirect: *const kernel::BpfMap,
        direct: *const kernel::BpfMap,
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
        indirect: *const kernel::BpfMap,
        direct: *const kernel::BpfMap,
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

    /// `&object->map` and `(struct bpf_map *)&m_*`: the `struct bpf_map` at
    /// the start of the kernel struct `T` of the map `map`, and the map
    /// itself cast to `struct bpf_map`.
    #[inline(always)]
    fn maps<T>(
        map: &'static BpfMap,
    ) -> (*const T, *const kernel::BpfMap, *const kernel::BpfMap) {
        let object = ptr::from_ref(map).cast::<T>();
        (
            object,
            field_of(object, 0).cast::<kernel::BpfMap>(),
            ptr::from_ref(map).cast::<kernel::BpfMap>(),
        )
    }

    #[inline(always)]
    fn check_hash(g_map_type: &u32, g_line: &mut u32) -> i32 {
        let (hash, hash_map, map) = maps::<kernel::BpfHtab>(&M_HASH);
        at_line!(
            g_line,
            114,
            check_default_noinline(hash_map, map, g_map_type, g_line) != 0
        );
        at_line!(
            g_line,
            116,
            member32(hash, field!(BpfHtab, n_buckets))
                == u64::from(MAX_ENTRIES)
        );
        at_line!(
            g_line,
            117,
            member32(hash, field!(BpfHtab, elem_size)) == 64
        );
        at_line!(g_line, 119, member32(hash, field!(BpfHtab, count)) == 0);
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
                &raw const M_HASH,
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
        at_line!(
            g_line,
            129,
            member32(hash, field!(BpfHtab, count)) == u64::from(HALF_ENTRIES)
        );
        at_line!(
            g_line,
            130,
            bpf_map_sum_elem_count(map.cast()).cast_signed()
                == i64::from(HALF_ENTRIES)
        );
        1
    }

    #[inline(always)]
    fn check_array(g_map_type: &u32, g_line: &mut u32) -> i32 {
        let (array, array_map, map) = maps::<kernel::BpfArray>(&M_ARRAY);
        let mut n_lookups: i32 = 0;
        let mut n_keys: i32 = 0;
        at_line!(
            g_line,
            153,
            check_default(array_map, map, g_map_type, g_line) != 0
        );
        at_line!(
            g_line,
            155,
            member32(array, field!(BpfArray, elem_size)) == 8
        );
        let mut i: u32 = 0;
        while u64::from(i) < member32(array, field!(BpfArray, map.max_entries))
            && i < LOOP_BOUND
        {
            let key: u32 = i;
            let val = bpf_map_lookup_elem(
                &raw const M_ARRAY,
                ptr::from_ref(&key).cast(),
            );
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
    fn check_of_maps<T>(
        outer: &'static BpfMap,
        key: i32,
        lines: (u32, u32, u32),
        g_map_type: &u32,
        g_line: &mut u32,
    ) -> i32 {
        let (default_line, null_line, entries_line) = lines;
        let (_object, object_map, map) = maps::<T>(outer);
        *g_line = default_line;
        if check_default(object_map, map, g_map_type, g_line) == 0 {
            return 0;
        }
        let inner_map = bpf_map_lookup_elem(outer, ptr::from_ref(&key).cast());
        *g_line = null_line;
        if inner_map.is_null() {
            return 0;
        }
        *g_line = entries_line;
        if member32(
            inner_map.cast::<kernel::BpfArray>(),
            field!(BpfArray, map.max_entries),
        ) != u64::from(INNER_MAX_ENTRIES)
        {
            return 0;
        }
        1
    }

    /// The check of a map whose kernel struct `T` the program reads through
    /// its `struct bpf_map` alone: `check(&object->map, map, sizes)` at the
    /// line of the source.
    #[inline(always)]
    fn check_map<T>(
        map: &'static BpfMap,
        line: u32,
        sizes: Option<(u32, u32, u32)>,
        g_map_type: &u32,
        g_line: &mut u32,
    ) -> i32 {
        let (_object, object_map, map) = maps::<T>(map);
        *g_line = line;
        let held = match sizes {
            Some(sizes) => check(object_map, map, sizes, g_map_type, g_line),
            None => check_default(object_map, map, g_map_type, g_line),
        };
        i32::from(held != 0)
    }

    #[inline(always)]
    fn check_ringbuf(
        page_size: &i32,
        g_map_type: &u32,
        g_line: &mut u32,
    ) -> i32 {
        let (ringbuf, ringbuf_map, map) =
            maps::<kernel::BpfRingbufMap>(&M_RINGBUF);
        at_line!(
            g_line,
            671,
            check(
                ringbuf_map,
                map,
                (0, 0, page_size.cast_unsigned()),
                g_map_type,
                g_line,
            ) != 0
        );
        let reserved = bpf_ringbuf_reserve(&raw const M_RINGBUF, 128, 0);
        at_line!(g_line, 674, !reserved.is_null());
        bpf_ringbuf_discard(reserved, 0);
        let rb = kernel_pointer::<kernel::BpfRingbuf>(load64(
            ringbuf.cast::<u8>(),
            field!(BpfRingbufMap, rb).cast_signed(),
        ));
        at_line!(g_line, 678, !rb.is_null());
        let mut consumer_pos = 0_u64;
        bpf_probe_read_kernel(
            ptr::from_mut(&mut consumer_pos).cast(),
            8,
            field_of(rb, field!(BpfRingbuf, consumer_pos)),
        );
        at_line!(g_line, 679, consumer_pos == 0);
        let mut producer_pos = 0_u64;
        bpf_probe_read_kernel(
            ptr::from_mut(&mut producer_pos).cast(),
            8,
            field_of(rb, field!(BpfRingbuf, producer_pos)),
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
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
        page_size: &i32,
        g_map_type: &mut u32,
        g_line: &mut u32,
    ) -> u64 {
        let _ = context;
        with_map_type!(g_map_type, 1, check_hash(g_map_type, g_line));
        with_map_type!(g_map_type, 2, check_array(g_map_type, g_line));
        with_map_type!(
            g_map_type,
            3,
            check_map::<kernel::BpfArray>(
                &M_PROG_ARRAY,
                184,
                None,
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            4,
            check_map::<kernel::BpfArray>(
                &M_PERF_EVENT_ARRAY,
                201,
                None,
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            5,
            check_map::<kernel::BpfHtab>(
                &M_PERCPU_HASH,
                218,
                None,
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            6,
            check_map::<kernel::BpfArray>(
                &M_PERCPU_ARRAY,
                235,
                None,
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            7,
            check_map::<kernel::BpfStackMap>(
                &M_STACK_TRACE,
                257,
                Some((4, 8, MAX_ENTRIES)),
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            8,
            check_map::<kernel::BpfArray>(
                &M_CGROUP_ARRAY,
                275,
                None,
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            9,
            check_map::<kernel::BpfHtab>(
                &M_LRU_HASH,
                292,
                None,
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            10,
            check_map::<kernel::BpfHtab>(
                &M_LRU_PERCPU_HASH,
                309,
                None,
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            11,
            check_map::<kernel::LpmTrie>(
                &M_LPM_TRIE,
                336,
                Some((8, 4, MAX_ENTRIES)),
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            12,
            check_of_maps::<kernel::BpfArray>(
                &M_ARRAY_OF_MAPS,
                0,
                (373, 375, 376),
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            13,
            check_of_maps::<kernel::BpfHtab>(
                &M_HASH_OF_MAPS,
                2,
                (400, 402, 403),
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            14,
            check_map::<kernel::BpfDtab>(
                &M_DEVMAP, 424, None, g_map_type, g_line,
            )
        );
        with_map_type!(
            g_map_type,
            15,
            check_map::<kernel::BpfStab>(
                &M_SOCKMAP, 445, None, g_map_type, g_line,
            )
        );
        with_map_type!(
            g_map_type,
            16,
            check_map::<kernel::BpfCpuMap>(
                &M_CPUMAP, 466, None, g_map_type, g_line,
            )
        );
        with_map_type!(
            g_map_type,
            17,
            check_map::<kernel::XskMap>(
                &M_XSKMAP, 487, None, g_map_type, g_line,
            )
        );
        with_map_type!(
            g_map_type,
            18,
            check_map::<kernel::BpfShtab>(
                &M_SOCKHASH,
                508,
                None,
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            19,
            check_map::<kernel::BpfCgroupStorageMap>(
                &M_CGROUP_STORAGE,
                529,
                Some((16, 4, 0)),
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            20,
            check_map::<kernel::ReuseportArray>(
                &M_REUSEPORT_SOCKARRAY,
                552,
                None,
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            21,
            check_map::<kernel::BpfCgroupStorageMap>(
                &M_PERCPU_CGROUP_STORAGE,
                569,
                Some((16, 4, 0)),
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            22,
            check_map::<kernel::BpfQueueStack>(
                &M_QUEUE,
                590,
                Some((0, 4, MAX_ENTRIES)),
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            23,
            check_map::<kernel::BpfQueueStack>(
                &M_STACK,
                606,
                Some((0, 4, MAX_ENTRIES)),
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            24,
            check_map::<kernel::BpfLocalStorageMap>(
                &M_SK_STORAGE,
                628,
                Some((4, 4, 0)),
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            25,
            check_map::<kernel::BpfDtab>(
                &M_DEVMAP_HASH,
                645,
                None,
                g_map_type,
                g_line,
            )
        );
        with_map_type!(
            g_map_type,
            27,
            check_ringbuf(page_size, g_map_type, g_line)
        );
        bounded(1, 0, 3)
    }

    pending!(cg_skb => [LinuxSafe, XDP]);
};
