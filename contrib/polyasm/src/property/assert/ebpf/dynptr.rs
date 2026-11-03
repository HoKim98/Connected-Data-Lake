//! Dynptrs: the 16-byte `struct bpf_dynptr` objects of the frame that
//! `bpf_ringbuf_reserve_dynptr`, `bpf_dynptr_from_mem`,
//! `bpf_dynptr_from_skb`, `bpf_dynptr_from_skb_meta`, `bpf_dynptr_from_xdp`
//! and `bpf_dynptr_clone` initialize; the reference a ring buffer dynptr
//! holds until `bpf_ringbuf_submit_dynptr` or `bpf_ringbuf_discard_dynptr`
//! releases it; the slices `bpf_dynptr_data`, `bpf_dynptr_slice` and
//! `bpf_dynptr_slice_rdwr` answer, bounded by the length the call names and
//! ended with the dynptr, with every clone of it, and with every call that
//! changes the packet; and the frame bytes of the object, which the kernel
//! keeps out of every access but the dynptr calls.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/dynptr_fail.c`: `ringbuf_missing_release1`,
//!   `ringbuf_missing_release2`, `ringbuf_missing_release_callback`,
//!   `ringbuf_release_uninit_dynptr`, `use_after_invalid`,
//!   `ringbuf_invalid_api`, `add_dynptr_to_map1`, `add_dynptr_to_map2`,
//!   `data_slice_out_of_bounds_ringbuf`, `data_slice_out_of_bounds_skb`,
//!   `data_slice_out_of_bounds_skb_meta`, `data_slice_out_of_bounds_map_value`,
//!   `data_slice_use_after_release1`, `data_slice_use_after_release2`,
//!   `data_slice_missing_null_check1`, `data_slice_missing_null_check2`,
//!   `invalid_helper1`, `invalid_helper2`, `invalid_write1` to
//!   `invalid_write4`, `global`, `invalid_read1` to `invalid_read4`,
//!   `invalid_offset`, `release_twice`, `release_twice_callback`,
//!   `dynptr_from_mem_invalid_api`, `dynptr_from_dynptr_data`,
//!   `dynptr_from_dynptr_slice`, `dynptr_pruning_overwrite`,
//!   `dynptr_pruning_stacksafe`, `dynptr_pruning_type_confusion`,
//!   `dynptr_var_off_overwrite`, `dynptr_partial_slot_invalidate`,
//!   `dynptr_overwrite_unref`, `dynptr_invalidate_slice_reinit`,
//!   `dynptr_invalidate_slice_or_null`, `dynptr_invalidate_slice_failure`,
//!   `dynptr_invalidate_slice_success`, `dynptr_overwrite_ref`,
//!   `dynptr_read_into_slot`, `skb_invalid_slice_write`,
//!   `skb_meta_invalid_slice_write`, `skb_invalid_data_slice1` to
//!   `skb_invalid_data_slice4`, `ro_skb_slice_invalid_after_metadata_write`,
//!   `rw_skb_slice_invalid_after_metadata_write`,
//!   `ro_skb_meta_slice_invalid_after_payload_write`,
//!   `rw_skb_meta_slice_invalid_after_payload_write`,
//!   `ro_skb_meta_slice_invalid_after_payload_helper`,
//!   `rw_skb_meta_slice_invalid_after_payload_helper`,
//!   `ro_skb_meta_slice_invalid_after_metadata_write`,
//!   `rw_skb_meta_slice_invalid_after_metadata_write`,
//!   `xdp_invalid_data_slice1`, `xdp_invalid_data_slice2`, `skb_invalid_ctx`,
//!   `skb_meta_invalid_ctx`, `skb_invalid_ctx_fentry`, `skb_invalid_ctx_fexit`,
//!   `uninit_write_into_slot`, `xdp_invalid_ctx`, `dynptr_slice_var_len1`,
//!   `dynptr_slice_var_len2`, `dynptr_slice_commuted_invalidate`,
//!   `invalid_data_slices`, `invalid_slice_rdwr_rdonly`,
//!   `dynptr_adjust_invalid`, `dynptr_is_null_invalid`,
//!   `dynptr_is_rdonly_invalid`, `dynptr_size_invalid`, `clone_invalid1`,
//!   `clone_invalid2`, `clone_invalidate1` to `clone_invalidate6`,
//!   `clone_skb_packet_data`, `clone_skb_packet_meta`, `clone_xdp_packet_data`,
//!   `test_dynptr_skb_small_buff`, `test_dynptr_reg_type`,
//!   `dynptr_overwrite_ref_with_clone`, `dynptr_overwrite_ref_last_clone`,
//!   `dynptr_overwrite_clone_with_original`,
//!   `dynptr_overwrite_ref_invalidate_slice`,
//!   `dynptr_overwrite_ref_clone_slice_valid`.
//! - `progs/dynptr_success.c`, with the verdicts of the `success_tests` table
//!   of `prog_tests/dynptr.c`: `test_read_write`, `test_dynptr_data`,
//!   `test_dynptr_copy`, `test_dynptr_copy_xdp`, `test_dynptr_memset_zero`,
//!   `test_dynptr_memset_notzero`, `test_dynptr_memset_zero_offset`,
//!   `test_dynptr_memset_zero_adjusted`, `test_dynptr_memset_overflow`,
//!   `test_dynptr_memset_overflow_offset`, `test_dynptr_memset_readonly`,
//!   `test_dynptr_memset_xdp_chunks`, `test_ringbuf`, `test_skb_readonly`,
//!   `test_dynptr_skb_data`, `test_dynptr_skb_slice_non_linear`,
//!   `test_dynptr_skb_meta_data`, `test_dynptr_skb_meta_flags`, `test_adjust`,
//!   `test_adjust_err`, `test_zero_size_dynptr`, `test_dynptr_is_null`,
//!   `test_dynptr_is_rdonly`, `test_dynptr_clone`, `test_dynptr_skb_no_buff`,
//!   `test_dynptr_skb_strcmp`, `test_dynptr_skb_tp_btf`,
//!   `test_probe_read_user_dynptr`, `test_probe_read_kernel_dynptr`,
//!   `test_probe_read_user_str_dynptr`, `test_probe_read_kernel_str_dynptr`,
//!   `test_copy_from_user_dynptr`, `test_copy_from_user_str_dynptr`,
//!   `test_copy_from_user_task_dynptr`, `test_copy_from_user_task_str_dynptr`.
//! - `progs/user_ringbuf_success.c`, with the verdict
//!   `prog_tests/user_ringbuf.c` states on its `__load`:
//!   `test_user_ringbuf_protocol`, `test_user_ringbuf`,
//!   `test_user_ringbuf_epoll`.
//! - `progs/file_reader.c`, with the verdicts `prog_tests/file_reader.c` states
//!   on its loads: `on_open_expect_fault`, `on_open_validate_file_read`.
//!
//! A `struct bpf_dynptr` of the frame reads as a local `MaybeUninit<[u8;
//! 16]>`, or `[0_u8; 16]` where its initializer zeroes it, handed to the
//! dynptr helpers and kfuncs through `as_mut_ptr().cast()`; an asm program
//! spells it as the frame bytes it addresses. The globals `err` and `val`
//! read as `&mut i32` arguments, and as `static mut` items of a block whose
//! callback reaches them; the ring buffer `ringbuf` a callback reaches reads
//! as a `static` byte of the block, handed through `&raw const`. `struct
//! sample` holds `pid` 0, `value` 8 and `comm` 16 in 32 bytes, and `struct
//! ethhdr` holds `h_proto` at 12 in 14 bytes.

use core::{convert::identity, mem::MaybeUninit, ptr};

use super::*;

/// `get_map_val_dynptr` of `progs/dynptr_fail.c:62`: the global `val` stored
/// at the key 0 of `array_map3`, then a local dynptr over the 4 bytes of the
/// value the lookup answers, written into `ptr`; `-ENOENT` (-2) where the
/// lookup answers null.
#[inline(always)]
fn get_map_val_dynptr(
    array_map3: &'static BpfMap,
    val: &i32,
    ptr: *mut u8,
) -> i32 {
    let key: u32 = 0;
    bpf_map_update_elem(
        array_map3,
        ptr::from_ref(&key).cast(),
        ptr::from_ref(val).cast(),
        0,
    );
    let map_val = bpf_map_lookup_elem(array_map3, ptr::from_ref(&key).cast());
    if map_val.is_null() {
        return -2;
    }
    bpf_dynptr_from_mem(map_val, 4, 0, ptr);
    0
}

/// `progs/dynptr_fail.c:77` to `:191`, the reference of a ring buffer
/// dynptr: a reservation of `val` bytes kept at `exit`; two reservations of
/// `sizeof(struct sample)` (32), the first submitted past the null check of
/// its data and the second kept; a reservation kept by the callback of
/// `bpf_loop(10, ...)`; a submit of an uninitialized dynptr; a read of 64
/// bytes through a dynptr past its submit; and the data of a dynptr, past
/// its null check, written and handed to `bpf_ringbuf_submit`. `SEC("?raw_tp")`
/// with `__failure` and `__msg("Unreleased reference id=1")`,
/// `__msg("Unreleased reference id=3")`, `__msg("Unreleased reference id")`,
/// `__msg("Expected an initialized dynptr as R1")`, `__msg("Expected an
/// initialized dynptr as R3")` and `__msg("type=mem expected=ringbuf_mem")`:
/// the kernel ends the six loads.
const _: () = {
    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);
    static mut VAL: i32 = 0;

    #[inline(never)]
    fn ringbuf_missing_release1(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = [0_u8; 16];
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            u64::from((*val).cast_unsigned()),
            0,
            ptr.as_mut_ptr(),
        );
        0
    }

    #[inline(never)]
    fn ringbuf_missing_release2(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr1 = MaybeUninit::<[u8; 16]>::uninit();
        let mut ptr2 = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 32, 0, ptr1.as_mut_ptr().cast());
        bpf_ringbuf_reserve_dynptr(ringbuf, 32, 0, ptr2.as_mut_ptr().cast());
        let sample = bpf_dynptr_data(ptr1.as_ptr().cast(), 0, 32);
        if sample.is_null() {
            bpf_ringbuf_discard_dynptr(ptr1.as_mut_ptr().cast(), 0);
            bpf_ringbuf_discard_dynptr(ptr2.as_mut_ptr().cast(), 0);
            return 0;
        }
        bpf_ringbuf_submit_dynptr(ptr1.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    extern "C" fn missing_release_callback_fn(
        _index: u64,
        _data: *mut u8,
    ) -> i64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let val = &raw const VAL;
        // SAFETY: `val` names the global `val` of the program, which the
        // callback reads alone.
        let size = unsafe { *val }.cast_unsigned();
        bpf_ringbuf_reserve_dynptr(
            &raw const RINGBUF,
            u64::from(size),
            0,
            ptr.as_mut_ptr().cast(),
        );
        0
    }

    #[inline(never)]
    fn ringbuf_missing_release_callback(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        bpf_loop(10, missing_release_callback_fn, ptr::null_mut(), 0);
        0
    }

    #[inline(never)]
    fn ringbuf_release_uninit_dynptr(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_submit_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn use_after_invalid(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut read_data = MaybeUninit::<[u8; 64]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 64, 0, ptr.as_mut_ptr().cast());
        bpf_dynptr_read(
            read_data.as_mut_ptr().cast(),
            64,
            ptr.as_ptr().cast(),
            0,
            0,
        );
        bpf_ringbuf_submit_dynptr(ptr.as_mut_ptr().cast(), 0);
        bpf_dynptr_read(
            read_data.as_mut_ptr().cast(),
            64,
            ptr.as_ptr().cast(),
            0,
            0,
        );
        0
    }

    #[inline(never)]
    fn ringbuf_invalid_api(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 32, 0, ptr.as_mut_ptr().cast());
        let sample = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 32);
        if !sample.is_null() {
            store32(sample, 0, 123);
            ended();
        }
        bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    breaks!(
        ringbuf_missing_release1,
        ringbuf_missing_release2,
        ringbuf_missing_release_callback,
        ringbuf_release_uninit_dynptr,
        use_after_invalid,
        ringbuf_invalid_api,
        => [LinuxSafe, XDP]
    );
};

/// `progs/dynptr_fail.c:193` to `:415`, the frame bytes and the slices of a
/// dynptr: a reserved dynptr, alone or as the `ptr` (8) of a `struct
/// test_info`, handed to `bpf_map_update_elem` as the value; a byte loaded at
/// the end of an 8-byte slice of a ring buffer dynptr; a byte stored at the
/// end of the 14-byte `struct ethhdr` slice of an skb dynptr, and of the
/// 1-byte slice of an skb metadata dynptr; a byte loaded at offset 5 of the
/// 4-byte slice of a map value dynptr; the `pid` of a slice loaded or stored
/// past the submit of its dynptr (the second of two dynptrs at `r10 - 16`);
/// and a slice stored through before its null check, or past the null check
/// of a second slice. `SEC("?raw_tp")` and `SEC("?tc")` with `__failure` and
/// `__msg("invalid read from stack")` (twice), `__msg("value is outside of
/// the allowed memory range")` (four times), `__msg("invalid mem access
/// 'scalar'")` (twice) and `__msg("invalid mem access 'mem_or_null'")`
/// (twice): the kernel ends the ten loads.
const _: () = {
    static ARRAY_MAP1: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0);
    static ARRAY_MAP2: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 24, 1, 0);
    static ARRAY_MAP3: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[inline(never)]
    fn add_dynptr_to_map1(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let array_map1 = &raw const ARRAY_MAP1;
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let key: i32 = 0;
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            u64::from((*val).cast_unsigned()),
            0,
            ptr.as_mut_ptr().cast(),
        );
        let _r1 = array_map1;
        let _r2 = ptr::from_ref(&key);
        ended();
        bpf_ringbuf_submit_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn add_dynptr_to_map2(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let array_map2 = &raw const ARRAY_MAP2;
        let ringbuf = &raw const RINGBUF;
        let mut x = MaybeUninit::<[u8; 24]>::uninit();
        let key: i32 = 0;
        let x_ptr = x.as_mut_ptr().cast::<u8>().wrapping_add(8);
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            u64::from((*val).cast_unsigned()),
            0,
            x_ptr,
        );
        let _r1 = array_map2;
        let _r2 = ptr::from_ref(&key);
        ended();
        bpf_ringbuf_submit_dynptr(x_ptr, 0);
        0
    }

    #[inline(never)]
    fn data_slice_out_of_bounds_ringbuf(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &mut i32,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 8, 0, ptr.as_mut_ptr().cast());
        let data = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 8);
        if !data.is_null() {
            *val = i32::from(low8(load8(data, 8)).cast_signed());
        }
        bpf_ringbuf_submit_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn data_slice_out_of_bounds_skb(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut buffer = [0_u8; 14];
        bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast());
        let hdr = bpf_dynptr_slice_rdwr(
            ptr.as_ptr().cast(),
            0,
            buffer.as_mut_ptr(),
            14,
        );
        if hdr.is_null() {
            return 0;
        }
        store8(hdr, 14, 1);
        1
    }

    #[inline(never)]
    fn data_slice_out_of_bounds_skb_meta(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb_meta(skb, 0, meta.as_mut_ptr().cast());
        let md =
            bpf_dynptr_slice_rdwr(meta.as_ptr().cast(), 0, ptr::null_mut(), 1);
        if md.is_null() {
            return 0;
        }
        store8(md, 1, 42);
        1
    }

    #[inline(never)]
    fn data_slice_out_of_bounds_map_value(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &mut i32,
    ) -> u64 {
        let array_map3 = &ARRAY_MAP3;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        get_map_val_dynptr(array_map3, val, ptr.as_mut_ptr().cast());
        let data = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 4);
        if data.is_null() {
            return 0;
        }
        *val = i32::from(low8(load8(data, 4 + 1)).cast_signed());
        0
    }

    #[inline(never)]
    fn data_slice_use_after_release1(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &mut i32,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 32, 0, ptr.as_mut_ptr().cast());
        let sample = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 32);
        if sample.is_null() {
            bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
            return 0;
        }
        store32(sample, 0, 123);
        bpf_ringbuf_submit_dynptr(ptr.as_mut_ptr().cast(), 0);
        *val = low32(load32(sample, 0)).cast_signed();
        0
    }

    #[inline(never)]
    fn data_slice_use_after_release2(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr1 = MaybeUninit::<[u8; 16]>::uninit();
        let mut ptr2 = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 64, 0, ptr1.as_mut_ptr().cast());
        bpf_ringbuf_reserve_dynptr(ringbuf, 32, 0, ptr2.as_mut_ptr().cast());
        let sample = bpf_dynptr_data(ptr2.as_ptr().cast(), 0, 32);
        if sample.is_null() {
            bpf_ringbuf_discard_dynptr(ptr2.as_mut_ptr().cast(), 0);
            bpf_ringbuf_discard_dynptr(ptr1.as_mut_ptr().cast(), 0);
            return 0;
        }
        store32(sample, 0, 23);
        bpf_ringbuf_submit_dynptr(ptr2.as_mut_ptr().cast(), 0);
        store32(sample, 0, 23);
        bpf_ringbuf_submit_dynptr(ptr1.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn data_slice_missing_null_check1(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 8, 0, ptr.as_mut_ptr().cast());
        let data = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 8);
        store8(data, 0, 3);
        bpf_ringbuf_submit_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn data_slice_missing_null_check2(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 16, 0, ptr.as_mut_ptr().cast());
        let data1 = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 8);
        let data2 = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 8);
        if !data1.is_null() {
            store64(data2, 0, 3);
        }
        bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    breaks!(
        add_dynptr_to_map1,
        add_dynptr_to_map2,
        data_slice_out_of_bounds_ringbuf,
        data_slice_out_of_bounds_skb,
        data_slice_out_of_bounds_skb_meta,
        data_slice_out_of_bounds_map_value,
        data_slice_use_after_release1,
        data_slice_use_after_release2,
        data_slice_missing_null_check1,
        data_slice_missing_null_check2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/dynptr_fail.c:417` to `:666`, the accesses of the frame bytes of
/// a dynptr: a map value dynptr handed to `bpf_strncmp` as its 16 bytes,
/// and to `bpf_dynptr_read` at `&ptr + 8` and at `&ptr + 1`; a byte stored
/// at its offset 0 before `bpf_dynptr_data`; a byte stored at offset 8 of a
/// ring buffer dynptr, and at the offset `len`, the low 4 bits of the first
/// byte of `val`; a ring buffer dynptr reserved into the global
/// `global_dynptr`; 4 bytes loaded at offsets 0 and 8 of a ring buffer
/// dynptr; a reservation into `&ptr + 1`; and a discard taken twice.
/// `SEC("?raw_tp")` with `__failure` and `__msg("invalid read from stack")`,
/// `__msg("cannot pass in dynptr at an offset=-8")`, `__msg("Expected an
/// initialized dynptr as R1")`, `__msg("cannot overwrite referenced
/// dynptr")` (twice), `__msg("type=map_value expected=fp")`, `__msg("invalid
/// read from stack")`, `__msg("cannot pass in dynptr at an offset")`,
/// `__msg("invalid read from stack")`, `__msg("cannot pass in dynptr at an
/// offset=0")` and `__msg("Expected an initialized dynptr as R1")`: the
/// kernel ends the eleven loads.
const _: () = {
    static ARRAY_MAP3: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[inline(never)]
    fn invalid_helper1(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let array_map3 = &ARRAY_MAP3;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        get_map_val_dynptr(array_map3, val, ptr.as_mut_ptr().cast());
        ended();
        0
    }

    #[inline(never)]
    fn invalid_helper2(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let array_map3 = &ARRAY_MAP3;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let _read_data = MaybeUninit::<[u8; 64]>::uninit();
        get_map_val_dynptr(array_map3, val, ptr.as_mut_ptr().cast());
        ended();
        0
    }

    #[inline(never)]
    fn invalid_write1(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let array_map3 = &ARRAY_MAP3;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let x: u8 = 0;
        get_map_val_dynptr(array_map3, val, ptr.as_mut_ptr().cast());
        store8(ptr.as_mut_ptr().cast(), 0, u64::from(x));
        let _data = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 1);
        0
    }

    #[inline(never)]
    fn invalid_write2(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut read_data = MaybeUninit::<[u8; 64]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 64, 0, ptr.as_mut_ptr().cast());
        ended();
        bpf_dynptr_read(
            read_data.as_mut_ptr().cast(),
            64,
            ptr.as_ptr().cast(),
            0,
            0,
        );
        bpf_ringbuf_submit_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn invalid_write3(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut stack_buf = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 8, 0, ptr.as_mut_ptr().cast());
        store32(
            stack_buf.as_mut_ptr().cast(),
            0,
            u64::from((*val).cast_unsigned()),
        );
        let len = load8(stack_buf.as_ptr().cast(), 0) & 0xf;
        let _dst = ptr.as_mut_ptr().cast::<u8>().wrapping_add(offset(len));
        ended();
        bpf_ringbuf_submit_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn global(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        global_dynptr: &mut [u8; 16],
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let _r1 = ringbuf;
        let _r4 = global_dynptr.as_mut_ptr();
        ended();
        bpf_ringbuf_discard_dynptr(global_dynptr.as_mut_ptr(), 0);
        0
    }

    #[inline(never)]
    fn invalid_read1(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &mut i32,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 64, 0, ptr.as_mut_ptr().cast());
        *val = low32(ended()).cast_signed();
        bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn invalid_read2(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let array_map3 = &ARRAY_MAP3;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let _read_data = MaybeUninit::<[u8; 64]>::uninit();
        get_map_val_dynptr(array_map3, val, ptr.as_mut_ptr().cast());
        ended();
        0
    }

    #[inline(never)]
    fn invalid_read3(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &mut i32,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr1 = MaybeUninit::<[u8; 16]>::uninit();
        let mut ptr2 = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 16, 0, ptr1.as_mut_ptr().cast());
        bpf_ringbuf_reserve_dynptr(ringbuf, 16, 0, ptr2.as_mut_ptr().cast());
        *val = low32(ended()).cast_signed();
        bpf_ringbuf_discard_dynptr(ptr1.as_mut_ptr().cast(), 0);
        bpf_ringbuf_discard_dynptr(ptr2.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn invalid_offset(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let _r1 = ringbuf;
        ended();
        bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn release_twice(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 16, 0, ptr.as_mut_ptr().cast());
        bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
        bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    breaks!(
        invalid_helper1,
        invalid_helper2,
        invalid_write1,
        invalid_write2,
        invalid_write3,
        global,
        invalid_read1,
        invalid_read2,
        invalid_read3,
        invalid_offset,
        release_twice,
        => [LinuxSafe, XDP]
    );
};

/// `progs/dynptr_fail.c:519` to `:692`, a reserved ring buffer dynptr handed
/// to the callback of `bpf_loop(10, ...)`, which stores 123 into its first 4
/// bytes, loads them into the global `val`, or discards it after the caller
/// discarded it, the caller submitting it past the loop in the first two.
/// `SEC("?raw_tp")` with `__failure` and `__msg("cannot overwrite referenced
/// dynptr")`, `__msg("invalid read from stack")` and `__msg("Expected an
/// initialized dynptr as R1")`: the kernel ends the three loads.
const _: () = {
    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    static mut VAL: i32 = 0;

    #[inline(never)]
    extern "C" fn invalid_write4_callback(_index: u64, data: *mut u8) -> i64 {
        let _data = data;
        ended();
        0
    }

    #[inline(never)]
    fn invalid_write4(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 64, 0, ptr.as_mut_ptr().cast());
        bpf_loop(10, invalid_write4_callback, ptr.as_mut_ptr().cast(), 0);
        bpf_ringbuf_submit_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    extern "C" fn invalid_read4_callback(_index: u64, data: *mut u8) -> i64 {
        let _data = data;
        let value = low32(ended()).cast_signed();
        let val = &raw mut VAL;
        // SAFETY: `val` names the global `val` of the program, which the
        // callback writes alone.
        unsafe { *val = value };
        0
    }

    #[inline(never)]
    fn invalid_read4(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 64, 0, ptr.as_mut_ptr().cast());
        bpf_loop(10, invalid_read4_callback, ptr.as_mut_ptr().cast(), 0);
        bpf_ringbuf_submit_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    extern "C" fn release_twice_callback_fn(_index: u64, data: *mut u8) -> i64 {
        bpf_ringbuf_discard_dynptr(data, 0);
        0
    }

    #[inline(never)]
    fn release_twice_callback(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 32, 0, ptr.as_mut_ptr().cast());
        bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
        bpf_loop(10, release_twice_callback_fn, ptr.as_mut_ptr().cast(), 0);
        0
    }

    breaks!(
        invalid_write4,
        invalid_read4,
        release_twice_callback,
        => [LinuxSafe, XDP]
    );
};

/// `progs/dynptr_fail.c:694` to `:748`, the memory `bpf_dynptr_from_mem`
/// takes: a 4-byte local of the frame; the 4-byte slice of a map value
/// dynptr past its null check; and the 14-byte `struct ethhdr` slice of an
/// skb dynptr past its null check. `SEC("?raw_tp")` and `SEC("?tc")` with
/// `__failure` and `__msg("Unsupported reg type fp for bpf_dynptr_from_mem
/// data")` and `__msg("Unsupported reg type mem for bpf_dynptr_from_mem
/// data")` (twice): the kernel ends the three loads.
const _: () = {
    static ARRAY_MAP3: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn dynptr_from_mem_invalid_api(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let _ptr = MaybeUninit::<[u8; 16]>::uninit();
        let x: i32 = 0;
        let _r1 = ptr::from_ref(&x);
        ended();
        0
    }

    #[inline(never)]
    fn dynptr_from_dynptr_data(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let array_map3 = &ARRAY_MAP3;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let _ptr2 = MaybeUninit::<[u8; 16]>::uninit();
        if get_map_val_dynptr(array_map3, val, ptr.as_mut_ptr().cast()) != 0 {
            return 0;
        }
        let data = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 4);
        if data.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn dynptr_from_dynptr_slice(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let _ptr2 = MaybeUninit::<[u8; 16]>::uninit();
        let mut buffer = [0_u8; 14];
        bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast());
        let hdr = bpf_dynptr_slice_rdwr(
            ptr.as_ptr().cast(),
            0,
            buffer.as_mut_ptr(),
            14,
        );
        if hdr.is_null() {
            return 0;
        }
        ended();
        1
    }

    breaks!(
        dynptr_from_mem_invalid_api,
        dynptr_from_dynptr_data,
        dynptr_from_dynptr_slice,
        => [LinuxSafe, XDP]
    );
};

/// `progs/dynptr_fail.c:750` to `:988`, the asm programs of `tc` that
/// overwrite the frame bytes of a ring buffer dynptr at `r10 - 16` on the
/// path where the reservation answers 0: 8 bytes of `0xeB9F` stored at `r10
/// - 16`, or `r9 = r9` alone, before the discard; the dynptr reserved past
/// the update and the lookup of the key 0 of `array_map4` (whose value the
/// frame bytes at `r10 - 24` give), then 0 stored at `r10 - 8` and `r10 -
/// 16` and a local dynptr over the value at `r10 - 16`, or seven `r8 = r8`
/// on the other path; a reservation at `r10 - 32 + r8`, `r8` the 4 bytes of
/// 16 spilled at `r10 - 4`, checked into `0` to `16` and masked with 16;
/// and a dynptr reserved at `r10 - 24` whose upper half the store of `r9` at
/// `r10 - 16` overwrites, then a local dynptr at `r10 - 16` and a read of
/// 488 bytes into `r10 - 512`. `SEC("?tc")` with `__failure __msg("cannot
/// overwrite referenced dynptr") __log_level(2)`, `__success __msg("12:
/// safe") __log_level(2)`, `__failure __msg("cannot overwrite referenced
/// dynptr") __log_level(2)`, `__failure __msg("dynptr has to be at a constant
/// offset") __log_level(2)` and `__failure __msg("cannot overwrite referenced
/// dynptr") __log_level(2)`: the kernel loads the second program and ends
/// the other four.
const _: () = {
    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);
    static ARRAY_MAP4: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0);

    #[inline(never)]
    fn dynptr_pruning_overwrite(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let _r9: u64 = 0xeB9F;
        let r6 = ringbuf;
        let r0 = bpf_ringbuf_reserve_dynptr(
            r6.cast(),
            8,
            0,
            r10.wrapping_offset(-16),
        )
        .cast_signed();
        if r0 == 0 {
            ended();
        }
        bpf_ringbuf_discard_dynptr(r10.wrapping_offset(-16), 0);
        0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn dynptr_pruning_stacksafe(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let mut r9: u64 = 0xeB9F;
        let r6 = ringbuf;
        let r0 = bpf_ringbuf_reserve_dynptr(
            r6.cast(),
            8,
            0,
            r10.wrapping_offset(-16),
        )
        .cast_signed();
        if r0 == 0 {
            r9 = identity(r9);
        }
        bpf_ringbuf_discard_dynptr(r10.wrapping_offset(-16), 0);
        0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn dynptr_pruning_type_confusion(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let array_map4 = &raw const ARRAY_MAP4;
        let ringbuf = &raw const RINGBUF;
        let mut frame = [0_u8; 24];
        let r10 = frame.as_mut_ptr().wrapping_add(24);
        let r6 = array_map4;
        let r7 = ringbuf;
        let r2 = r10.wrapping_offset(-8);
        let r9: u64 = 0;
        store64(r2, 0, r9);
        let r3 = r10.wrapping_offset(-24);
        let r9 = i64::from(0xeB9FeB9F_u32.cast_signed()).cast_unsigned();
        store64(r10, -16, r9);
        store64(r10, -24, r9);
        let r9: u64 = 0;
        let r4: u64 = 0;
        let r8 = r2;
        bpf_map_update_elem(r6.cast(), r2, r3, r4);
        let r0 = bpf_map_lookup_elem(r6.cast(), r8);
        if r0.is_null() {
            return 0;
        }
        let mut r8 = r0;
        let _r0 = load64(r0, 0);
        let r0 = bpf_ringbuf_reserve_dynptr(
            r7.cast(),
            8,
            0,
            r10.wrapping_offset(-16),
        )
        .cast_signed();
        if r0 == 0 {
            ended();
            store64(r10, -16, r9);
            bpf_dynptr_from_mem(
                r8.wrapping_add(8),
                0,
                0,
                r10.wrapping_offset(-16),
            );
        } else {
            rept!([1 1 1]
                r8 = identity(r8);
            );
        }
        bpf_ringbuf_discard_dynptr(r10.wrapping_offset(-16), 0);
        0
    }

    #[inline(never)]
    fn dynptr_var_off_overwrite(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        let r9: u64 = 16;
        store32(r10, -4, r9);
        let mut r8 = load32(r10, -4);
        if r8 > 16 {
            return 1;
        }
        r8 &= 16;
        let _r1 = ringbuf;
        let _r4 = r10.wrapping_offset(-32).wrapping_add(offset(r8));
        ended();
        let r9: u64 = 0xeB9F;
        store64(r10, -16, r9);
        let r1 = r10.wrapping_offset(-32).wrapping_add(offset(r8));
        bpf_ringbuf_discard_dynptr(r1, 0);
        0
    }

    #[inline(never)]
    fn dynptr_partial_slot_invalidate(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let array_map4 = &raw const ARRAY_MAP4;
        let mut frame = [0_u8; 512];
        let r10 = frame.as_mut_ptr().wrapping_add(512);
        let r6 = ringbuf;
        let r7 = array_map4;
        let r2 = r10.wrapping_offset(-8);
        let r9: u64 = 0;
        store64(r2, 0, r9);
        let r8 = r2;
        bpf_map_update_elem(r7.cast(), r2, r2, 0);
        let r0 = bpf_map_lookup_elem(r7.cast(), r8);
        if r0.is_null() {
            return 0;
        }
        let r7 = r0;
        bpf_ringbuf_reserve_dynptr(r6.cast(), 8, 0, r10.wrapping_offset(-24));
        ended();
        bpf_dynptr_from_mem(r7, 8, 0, r10.wrapping_offset(-16));
        let r0 = bpf_dynptr_read(
            r10.wrapping_offset(-512),
            488,
            r10.wrapping_offset(-24),
            0,
            0,
        )
        .cast_signed();
        let _r8 = u64::from(r0 != 0);
        bpf_ringbuf_discard_dynptr(r10.wrapping_offset(-24), 0);
        0
    }

    pending!(dynptr_pruning_stacksafe => [LinuxSafe, XDP]);
    breaks!(
        dynptr_pruning_overwrite,
        dynptr_pruning_type_confusion,
        dynptr_var_off_overwrite,
        dynptr_partial_slot_invalidate,
        => [LinuxSafe, XDP]
    );
};

/// `progs/dynptr_fail.c:990` to `:1131`, the overwrites of a dynptr: a map
/// value dynptr initialized three times over; the 1-byte slice of a map
/// value dynptr loaded past a second initialization of the dynptr; that
/// slice handed to `bpf_this_cpu_ptr` past a store of 0 into the first byte
/// of the dynptr; the slice of the first of two map value dynptrs, and of
/// the second, loaded past a store of 0 into the first byte of the first; a
/// map value dynptr initialized over a reserved ring buffer dynptr; and a
/// read of 64 bytes into a union whose bytes 48 to 63 hold a reserved ring
/// buffer dynptr. `SEC("?raw_tp")` with `__success`, `__failure` and
/// `__msg("invalid mem access 'scalar'")`, `__msg("R{{[0-9]+}} type=scalar
/// expected=percpu_ptr_")`, `__msg("R{{[0-9]+}} invalid mem access
/// 'scalar'")`, `__success` and `__msg("cannot overwrite referenced dynptr")`
/// (twice): the kernel loads the first and the fifth programs and ends the
/// other five.
const _: () = {
    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);
    static ARRAY_MAP3: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn dynptr_overwrite_unref(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let array_map3 = &ARRAY_MAP3;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        if get_map_val_dynptr(array_map3, val, ptr.as_mut_ptr().cast()) != 0 {
            return 0;
        }
        if get_map_val_dynptr(array_map3, val, ptr.as_mut_ptr().cast()) != 0 {
            return 0;
        }
        if get_map_val_dynptr(array_map3, val, ptr.as_mut_ptr().cast()) != 0 {
            return 0;
        }
        0
    }

    #[inline(never)]
    fn dynptr_invalidate_slice_reinit(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let array_map3 = &ARRAY_MAP3;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        if get_map_val_dynptr(array_map3, val, ptr.as_mut_ptr().cast()) != 0 {
            return 0;
        }
        let p = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 1);
        if p.is_null() {
            return 0;
        }
        if get_map_val_dynptr(array_map3, val, ptr.as_mut_ptr().cast()) != 0 {
            return 0;
        }
        load8(p, 0)
    }

    #[inline(never)]
    fn dynptr_invalidate_slice_or_null(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let array_map3 = &ARRAY_MAP3;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        if get_map_val_dynptr(array_map3, val, ptr.as_mut_ptr().cast()) != 0 {
            return 0;
        }
        let _p = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 1);
        store8(ptr.as_mut_ptr().cast(), 0, 0);
        ended();
        0
    }

    #[inline(never)]
    fn dynptr_invalidate_slice_failure(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let array_map3 = &ARRAY_MAP3;
        let mut ptr1 = MaybeUninit::<[u8; 16]>::uninit();
        let mut ptr2 = MaybeUninit::<[u8; 16]>::uninit();
        if get_map_val_dynptr(array_map3, val, ptr1.as_mut_ptr().cast()) != 0 {
            return 0;
        }
        if get_map_val_dynptr(array_map3, val, ptr2.as_mut_ptr().cast()) != 0 {
            return 0;
        }
        let p1 = bpf_dynptr_data(ptr1.as_ptr().cast(), 0, 1);
        if p1.is_null() {
            return 0;
        }
        let p2 = bpf_dynptr_data(ptr2.as_ptr().cast(), 0, 1);
        if p2.is_null() {
            return 0;
        }
        store8(ptr1.as_mut_ptr().cast(), 0, 0);
        load8(p1, 0)
    }

    #[inline(never)]
    fn dynptr_invalidate_slice_success(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let array_map3 = &ARRAY_MAP3;
        let mut ptr1 = MaybeUninit::<[u8; 16]>::uninit();
        let mut ptr2 = MaybeUninit::<[u8; 16]>::uninit();
        if get_map_val_dynptr(array_map3, val, ptr1.as_mut_ptr().cast()) != 0 {
            return 1;
        }
        if get_map_val_dynptr(array_map3, val, ptr2.as_mut_ptr().cast()) != 0 {
            return 1;
        }
        let p1 = bpf_dynptr_data(ptr1.as_ptr().cast(), 0, 1);
        if p1.is_null() {
            return 1;
        }
        let p2 = bpf_dynptr_data(ptr2.as_ptr().cast(), 0, 1);
        if p2.is_null() {
            return 1;
        }
        store8(ptr1.as_mut_ptr().cast(), 0, 0);
        load8(p2, 0)
    }

    #[inline(never)]
    fn dynptr_overwrite_ref(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let array_map3 = &raw const ARRAY_MAP3;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 64, 0, ptr.as_mut_ptr().cast());
        let key: u32 = 0;
        bpf_map_update_elem(
            array_map3,
            ptr::from_ref(&key).cast(),
            ptr::from_ref(val).cast(),
            0,
        );
        let map_val =
            bpf_map_lookup_elem(array_map3, ptr::from_ref(&key).cast());
        let err: i32 = if map_val.is_null() {
            -2
        } else {
            ended();
            0
        };
        if err != 0 {
            bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
        }
        0
    }

    #[inline(never)]
    fn dynptr_read_into_slot(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut data = MaybeUninit::<[u8; 64]>::uninit();
        let data_ptr = data.as_mut_ptr().cast::<u8>().wrapping_add(48);
        bpf_ringbuf_reserve_dynptr(ringbuf, 64, 0, data_ptr);
        ended();
        0
    }

    pending!(
        dynptr_overwrite_unref,
        dynptr_invalidate_slice_success,
        => [LinuxSafe, XDP]
    );
    breaks!(
        dynptr_invalidate_slice_reinit,
        dynptr_invalidate_slice_or_null,
        dynptr_invalidate_slice_failure,
        dynptr_overwrite_ref,
        dynptr_read_into_slot,
        => [LinuxSafe, XDP]
    );
};

/// `progs/dynptr_fail.c:1133` to `:1457`, the slices of the skb and skb
/// metadata dynptrs of a `tc` program: a store into the read-only slice
/// `bpf_dynptr_slice` answers (`h_proto` of a `struct ethhdr`, or the 1-byte
/// metadata); and a load from or a store into a slice past a call that
/// changes the packet data: `bpf_skb_pull_data(skb, skb->len)` (`len` 0),
/// `bpf_dynptr_write` of the 64 bytes of `"hello there, world!!"` into the
/// same dynptr, or of the 1 byte of `"x"` into the data or the metadata
/// dynptr. `SEC("?tc")` with `__failure` and `__msg("R{{[0-9]+}} cannot write
/// into rdonly_mem")` (twice) and `__msg("invalid mem access 'scalar'")`
/// (twelve times): the kernel ends the fourteen loads.
const _: () = {
    /// `char write_data[64] = "hello there, world!!"`.
    #[inline(always)]
    fn write_data() -> [u8; 64] {
        let mut write_data = [0_u8; 64];
        write_data[..20].copy_from_slice(b"hello there, world!!");
        write_data
    }

    #[inline(never)]
    fn skb_invalid_slice_write(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut buffer = [0_u8; 14];
        bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast());
        let hdr =
            bpf_dynptr_slice(ptr.as_ptr().cast(), 0, buffer.as_mut_ptr(), 14);
        if hdr.is_null() {
            return 0;
        }
        ended();
        1
    }

    #[inline(never)]
    fn skb_meta_invalid_slice_write(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb_meta(skb, 0, meta.as_mut_ptr().cast());
        let md = bpf_dynptr_slice(meta.as_ptr().cast(), 0, ptr::null_mut(), 1);
        if md.is_null() {
            return 0;
        }
        ended();
        1
    }

    #[inline(never)]
    fn skb_invalid_data_slice1(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        val: &mut i32,
    ) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut buffer = [0_u8; 14];
        bpf_dynptr_from_skb(
            ptr::from_ref(skb).cast::<u8>(),
            0,
            ptr.as_mut_ptr().cast(),
        );
        let hdr =
            bpf_dynptr_slice(ptr.as_ptr().cast(), 0, buffer.as_mut_ptr(), 14);
        if hdr.is_null() {
            return 0;
        }
        *val = low32(load16(hdr, 12)).cast_signed();
        if bpf_skb_pull_data(
            ptr::from_ref(skb).cast::<u8>(),
            u64::from(low32(load32(ptr::from_ref(skb).cast::<u8>(), 0))),
        )
        .cast_signed()
            != 0
        {
            return 0;
        }
        *val = low32(load16(hdr, 12)).cast_signed();
        1
    }

    #[inline(never)]
    fn skb_invalid_data_slice2(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut buffer = [0_u8; 14];
        bpf_dynptr_from_skb(
            ptr::from_ref(skb).cast::<u8>(),
            0,
            ptr.as_mut_ptr().cast(),
        );
        let hdr = bpf_dynptr_slice_rdwr(
            ptr.as_ptr().cast(),
            0,
            buffer.as_mut_ptr(),
            14,
        );
        if hdr.is_null() {
            return 0;
        }
        store16(hdr, 12, 123);
        if bpf_skb_pull_data(
            ptr::from_ref(skb).cast::<u8>(),
            u64::from(low32(load32(ptr::from_ref(skb).cast::<u8>(), 0))),
        )
        .cast_signed()
            != 0
        {
            return 0;
        }
        store16(hdr, 12, 1);
        1
    }

    #[inline(never)]
    fn skb_invalid_data_slice3(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        val: &mut i32,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let write_data = write_data();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut buffer = [0_u8; 14];
        bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast());
        let hdr =
            bpf_dynptr_slice(ptr.as_ptr().cast(), 0, buffer.as_mut_ptr(), 14);
        if hdr.is_null() {
            return 0;
        }
        *val = low32(load16(hdr, 12)).cast_signed();
        bpf_dynptr_write(ptr.as_ptr().cast(), 0, write_data.as_ptr(), 64, 0);
        *val = low32(load16(hdr, 12)).cast_signed();
        1
    }

    #[inline(never)]
    fn skb_invalid_data_slice4(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let write_data = write_data();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut buffer = [0_u8; 14];
        bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast());
        let hdr = bpf_dynptr_slice_rdwr(
            ptr.as_ptr().cast(),
            0,
            buffer.as_mut_ptr(),
            14,
        );
        if hdr.is_null() {
            return 0;
        }
        store16(hdr, 12, 123);
        bpf_dynptr_write(ptr.as_ptr().cast(), 0, write_data.as_ptr(), 64, 0);
        store16(hdr, 12, 1);
        1
    }

    #[inline(never)]
    fn ro_skb_slice_invalid_after_metadata_write(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        val: &mut i32,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut data = MaybeUninit::<[u8; 16]>::uninit();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb, 0, data.as_mut_ptr().cast());
        bpf_dynptr_from_skb_meta(skb, 0, meta.as_mut_ptr().cast());
        let d = bpf_dynptr_slice(data.as_ptr().cast(), 0, ptr::null_mut(), 1);
        if d.is_null() {
            return 0;
        }
        bpf_dynptr_write(meta.as_ptr().cast(), 0, b"x".as_ptr(), 1, 0);
        *val = low32(load8(d, 0)).cast_signed();
        1
    }

    #[inline(never)]
    fn rw_skb_slice_invalid_after_metadata_write(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut data = MaybeUninit::<[u8; 16]>::uninit();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb, 0, data.as_mut_ptr().cast());
        bpf_dynptr_from_skb_meta(skb, 0, meta.as_mut_ptr().cast());
        let d =
            bpf_dynptr_slice_rdwr(data.as_ptr().cast(), 0, ptr::null_mut(), 1);
        if d.is_null() {
            return 0;
        }
        bpf_dynptr_write(meta.as_ptr().cast(), 0, b"x".as_ptr(), 1, 0);
        store8(d, 0, 42);
        1
    }

    #[inline(never)]
    fn ro_skb_meta_slice_invalid_after_payload_write(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        val: &mut i32,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut data = MaybeUninit::<[u8; 16]>::uninit();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb, 0, data.as_mut_ptr().cast());
        bpf_dynptr_from_skb_meta(skb, 0, meta.as_mut_ptr().cast());
        let md = bpf_dynptr_slice(meta.as_ptr().cast(), 0, ptr::null_mut(), 1);
        if md.is_null() {
            return 0;
        }
        bpf_dynptr_write(data.as_ptr().cast(), 0, b"x".as_ptr(), 1, 0);
        *val = low32(load8(md, 0)).cast_signed();
        1
    }

    #[inline(never)]
    fn rw_skb_meta_slice_invalid_after_payload_write(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut data = MaybeUninit::<[u8; 16]>::uninit();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb, 0, data.as_mut_ptr().cast());
        bpf_dynptr_from_skb_meta(skb, 0, meta.as_mut_ptr().cast());
        let md =
            bpf_dynptr_slice_rdwr(meta.as_ptr().cast(), 0, ptr::null_mut(), 1);
        if md.is_null() {
            return 0;
        }
        bpf_dynptr_write(data.as_ptr().cast(), 0, b"x".as_ptr(), 1, 0);
        store8(md, 0, 42);
        1
    }

    #[inline(never)]
    fn ro_skb_meta_slice_invalid_after_payload_helper(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        val: &mut i32,
    ) -> u64 {
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb_meta(
            ptr::from_ref(skb).cast::<u8>(),
            0,
            meta.as_mut_ptr().cast(),
        );
        let md = bpf_dynptr_slice(meta.as_ptr().cast(), 0, ptr::null_mut(), 1);
        if md.is_null() {
            return 0;
        }
        if bpf_skb_pull_data(
            ptr::from_ref(skb).cast::<u8>(),
            u64::from(low32(load32(ptr::from_ref(skb).cast::<u8>(), 0))),
        )
        .cast_signed()
            != 0
        {
            return 0;
        }
        *val = low32(load8(md, 0)).cast_signed();
        1
    }

    #[inline(never)]
    fn rw_skb_meta_slice_invalid_after_payload_helper(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb_meta(
            ptr::from_ref(skb).cast::<u8>(),
            0,
            meta.as_mut_ptr().cast(),
        );
        let md =
            bpf_dynptr_slice_rdwr(meta.as_ptr().cast(), 0, ptr::null_mut(), 1);
        if md.is_null() {
            return 0;
        }
        if bpf_skb_pull_data(
            ptr::from_ref(skb).cast::<u8>(),
            u64::from(low32(load32(ptr::from_ref(skb).cast::<u8>(), 0))),
        )
        .cast_signed()
            != 0
        {
            return 0;
        }
        store8(md, 0, 42);
        1
    }

    #[inline(never)]
    fn ro_skb_meta_slice_invalid_after_metadata_write(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        val: &mut i32,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb_meta(skb, 0, meta.as_mut_ptr().cast());
        let md = bpf_dynptr_slice(meta.as_ptr().cast(), 0, ptr::null_mut(), 1);
        if md.is_null() {
            return 0;
        }
        bpf_dynptr_write(meta.as_ptr().cast(), 0, b"x".as_ptr(), 1, 0);
        *val = low32(load8(md, 0)).cast_signed();
        1
    }

    #[inline(never)]
    fn rw_skb_meta_slice_invalid_after_metadata_write(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb_meta(skb, 0, meta.as_mut_ptr().cast());
        let md =
            bpf_dynptr_slice_rdwr(meta.as_ptr().cast(), 0, ptr::null_mut(), 1);
        if md.is_null() {
            return 0;
        }
        bpf_dynptr_write(meta.as_ptr().cast(), 0, b"x".as_ptr(), 1, 0);
        store8(md, 0, 42);
        1
    }

    breaks!(
        skb_invalid_slice_write,
        skb_meta_invalid_slice_write,
        skb_invalid_data_slice1,
        skb_invalid_data_slice2,
        skb_invalid_data_slice3,
        skb_invalid_data_slice4,
        ro_skb_slice_invalid_after_metadata_write,
        rw_skb_slice_invalid_after_metadata_write,
        ro_skb_meta_slice_invalid_after_payload_write,
        rw_skb_meta_slice_invalid_after_payload_write,
        ro_skb_meta_slice_invalid_after_payload_helper,
        rw_skb_meta_slice_invalid_after_payload_helper,
        ro_skb_meta_slice_invalid_after_metadata_write,
        rw_skb_meta_slice_invalid_after_metadata_write,
        => [LinuxSafe, XDP]
    );
};

/// `progs/dynptr_fail.c:1459` to `:1507`, the slices of an xdp dynptr: the
/// `h_proto` of the read-only and of the read-write `struct ethhdr` slice
/// loaded or stored past `bpf_xdp_adjust_head(xdp, 0 - (int)sizeof(*hdr))`.
/// `SEC("?xdp")` with `__failure __msg("invalid mem access 'scalar'")`
/// (twice): the kernel ends both loads.
const _: () = {
    #[inline(never)]
    fn xdp_invalid_data_slice1(
        xdp: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        val: &mut i32,
    ) -> u64 {
        let xdp = ptr::from_ref(xdp).cast::<u8>();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut buffer = [0_u8; 14];
        bpf_dynptr_from_xdp(xdp, 0, ptr.as_mut_ptr().cast());
        let hdr =
            bpf_dynptr_slice(ptr.as_ptr().cast(), 0, buffer.as_mut_ptr(), 14);
        if hdr.is_null() {
            return 0;
        }
        *val = low32(load16(hdr, 12)).cast_signed();
        if bpf_xdp_adjust_head(xdp, i64::from(0 - 14).cast_unsigned())
            .cast_signed()
            != 0
        {
            return 1;
        }
        *val = low32(load16(hdr, 12)).cast_signed();
        2
    }

    #[inline(never)]
    fn xdp_invalid_data_slice2(xdp: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let xdp = ptr::from_ref(xdp).cast::<u8>();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut buffer = [0_u8; 14];
        bpf_dynptr_from_xdp(xdp, 0, ptr.as_mut_ptr().cast());
        let hdr = bpf_dynptr_slice_rdwr(
            ptr.as_ptr().cast(),
            0,
            buffer.as_mut_ptr(),
            14,
        );
        if hdr.is_null() {
            return 0;
        }
        store16(hdr, 12, 9);
        if bpf_xdp_adjust_head(xdp, i64::from(0 - 14).cast_unsigned())
            .cast_signed()
            != 0
        {
            return 1;
        }
        store16(hdr, 12, 1);
        2
    }

    breaks!(
        xdp_invalid_data_slice1,
        xdp_invalid_data_slice2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/dynptr_fail.c:1509` to `:1631`, the program types and the
/// arguments of the dynptr constructors and slices: `bpf_dynptr_from_skb` in
/// an `xdp` program and on the untrusted `skb` of `fentry/skb_tx_error` and
/// `fexit/skb_tx_error`, `bpf_dynptr_from_skb_meta` and `bpf_dynptr_from_xdp`
/// in a `raw_tp` program; `bpf_get_current_comm(data.buf, 80)` over the 64
/// bytes of `buf` and the reserved dynptr `ptr` (64) behind them; and
/// `bpf_dynptr_slice` and `bpf_dynptr_slice_rdwr` of the length the global
/// `hdr_size` holds, the second past the check `hdr_size <= sizeof(buffer)`.
/// `SEC("?xdp")`, `SEC("?raw_tp")`, `SEC("fentry/skb_tx_error")`,
/// `SEC("fexit/skb_tx_error")` and `SEC("?tc")` with `__failure` and
/// `__msg("calling kernel function bpf_dynptr_from_skb is not allowed")`,
/// `__msg("calling kernel function bpf_dynptr_from_skb_meta is not
/// allowed")`, `__msg("must be referenced or trusted")` (twice),
/// `__msg("cannot overwrite referenced dynptr")`, `__msg("calling kernel
/// function bpf_dynptr_from_xdp is not allowed")` and `__msg("must be a known
/// constant") __msg("requires this memory size to be a verifier-known
/// constant")` (twice): the kernel ends the eight loads.
const _: () = {
    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[inline(never)]
    fn skb_invalid_ctx(context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let _ptr = MaybeUninit::<[u8; 16]>::uninit();
        let _r1 = context;
        ended();
        0
    }

    #[inline(never)]
    fn skb_meta_invalid_ctx(
        context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let _meta = MaybeUninit::<[u8; 16]>::uninit();
        let _r1 = context;
        ended();
        0
    }

    #[inline(never)]
    fn skb_invalid_ctx_fentry(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let skb = ptr::with_exposed_provenance::<u8>(offset(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )));
        let _ptr = MaybeUninit::<[u8; 16]>::uninit();
        let _r1 = skb;
        ended();
        0
    }

    #[inline(never)]
    fn skb_invalid_ctx_fexit(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
    ) -> u64 {
        let skb = ptr::with_exposed_provenance::<u8>(offset(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )));
        let _ptr = MaybeUninit::<[u8; 16]>::uninit();
        let _r1 = skb;
        ended();
        0
    }

    #[inline(never)]
    fn uninit_write_into_slot(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut data = MaybeUninit::<[u8; 80]>::uninit();
        let data_ptr = data.as_mut_ptr().cast::<u8>().wrapping_add(64);
        bpf_ringbuf_reserve_dynptr(ringbuf, 80, 0, data_ptr);
        let _r1 = data.as_mut_ptr().cast::<u8>();
        ended();
        0
    }

    #[inline(never)]
    fn xdp_invalid_ctx(
        context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let _ptr = MaybeUninit::<[u8; 16]>::uninit();
        let _r1 = context;
        ended();
        0
    }

    #[inline(never)]
    fn dynptr_slice_var_len1(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        hdr_size: &u32,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let _buffer = [0_u8; 14];
        bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast());
        let _r4 = *hdr_size;
        let hdr = ended();
        if hdr == 0 {
            return 0;
        }
        1
    }

    #[inline(never)]
    fn dynptr_slice_var_len2(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        hdr_size: &u32,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let _buffer = [0_u8; 14];
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast());
        if *hdr_size <= 14 {
            let _r4 = *hdr_size;
            let hdr = ended();
            if hdr == 0 {
                return 0;
            }
            store16(ptr::with_exposed_provenance_mut(offset(hdr)), 12, 12);
        }
        1
    }

    breaks!(
        skb_invalid_ctx,
        skb_meta_invalid_ctx,
        skb_invalid_ctx_fentry,
        skb_invalid_ctx_fexit,
        uninit_write_into_slot,
        xdp_invalid_ctx,
        dynptr_slice_var_len1,
        dynptr_slice_var_len2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/dynptr_fail.c:1633` to `:1715`, the slices a dynptr loses: a
/// 4-byte slice of a ring buffer dynptr copied by the commuted asm add
/// (`derived = 0; derived += slice; slice = 0`) and loaded past the discard;
/// a 4-byte slice of a map value dynptr stored through past
/// `bpf_loop(10, callback, &ptr, 0)`, whose callback stores 123 into the
/// first 4 bytes of the dynptr; and `bpf_dynptr_slice_rdwr` in a
/// `cgroup_skb/ingress` program. `SEC("?raw_tp")` and
/// `SEC("cgroup_skb/ingress")` with `__failure` and `__msg("invalid mem
/// access 'scalar'")` (twice) and `__msg("the prog does not allow writes to
/// packet data")`: the kernel ends the three loads.
const _: () = {
    static ARRAY_MAP3: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[inline(never)]
    extern "C" fn callback(_index: u64, data: *mut u8) -> i64 {
        store32(data, 0, 123);
        0
    }

    #[inline(never)]
    fn dynptr_slice_commuted_invalidate(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &mut i32,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 4, 0, ptr.as_mut_ptr().cast());
        let slice = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 4);
        if slice.is_null() {
            bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
            return 0;
        }
        let mut derived: u64 = 0;
        derived = derived.wrapping_add(address(slice));
        let _slice: u64 = 0;
        bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
        let derived = ptr::with_exposed_provenance::<u8>(offset(derived));
        *val = low32(load32(derived, 0)).cast_signed();
        0
    }

    #[inline(never)]
    fn invalid_data_slices(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let array_map3 = &ARRAY_MAP3;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        if get_map_val_dynptr(array_map3, val, ptr.as_mut_ptr().cast()) != 0 {
            return 0;
        }
        let slice = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 4);
        if slice.is_null() {
            return 0;
        }
        bpf_loop(10, callback, ptr.as_mut_ptr().cast(), 0);
        store32(slice, 0, 1);
        0
    }

    #[inline(never)]
    fn invalid_slice_rdwr_rdonly(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let _buffer = [0_u8; 14];
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast());
        let _hdr = ended();
        0
    }

    breaks!(
        dynptr_slice_commuted_invalidate,
        invalid_data_slices,
        invalid_slice_rdwr_rdonly,
        => [LinuxSafe, XDP]
    );
};

/// `progs/dynptr_fail.c:1717` to `:1801`, the dynptr kfuncs on a zeroed dynptr:
/// `bpf_dynptr_adjust(&ptr, 1, 2)`, `bpf_dynptr_is_null`,
/// `bpf_dynptr_is_rdonly`, `bpf_dynptr_size` and `bpf_dynptr_clone` of a zeroed
/// `struct bpf_dynptr`; and a clone of an xdp dynptr into a reserved ring
/// buffer dynptr. `SEC("?raw_tp")` and `SEC("?xdp")` with `__failure` and
/// `__msg("Expected an initialized dynptr as R1")` (five times) and
/// `__msg("cannot overwrite referenced dynptr")`: the kernel ends the six
/// loads.
const _: () = {
    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[inline(never)]
    fn dynptr_adjust_invalid(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut ptr = [0_u8; 16];
        bpf_dynptr_adjust(ptr.as_mut_ptr(), 1, 2);
        0
    }

    #[inline(never)]
    fn dynptr_is_null_invalid(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ptr = [0_u8; 16];
        bpf_dynptr_is_null(ptr.as_ptr());
        0
    }

    #[inline(never)]
    fn dynptr_is_rdonly_invalid(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ptr = [0_u8; 16];
        bpf_dynptr_is_rdonly(ptr.as_ptr());
        0
    }

    #[inline(never)]
    fn dynptr_size_invalid(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ptr = [0_u8; 16];
        bpf_dynptr_size(ptr.as_ptr());
        0
    }

    #[inline(never)]
    fn clone_invalid1(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ptr1 = [0_u8; 16];
        let mut ptr2 = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_clone(ptr1.as_ptr(), ptr2.as_mut_ptr().cast());
        0
    }

    #[inline(never)]
    fn clone_invalid2(xdp: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let xdp = ptr::from_ref(xdp).cast::<u8>();
        let mut ptr1 = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_xdp(xdp, 0, ptr1.as_mut_ptr().cast());
        bpf_ringbuf_reserve_dynptr(ringbuf, 64, 0, clone.as_mut_ptr().cast());
        ended();
        bpf_ringbuf_submit_dynptr(clone.as_mut_ptr().cast(), 0);
        0
    }

    breaks!(
        dynptr_adjust_invalid,
        dynptr_is_null_invalid,
        dynptr_is_rdonly_invalid,
        dynptr_size_invalid,
        clone_invalid1,
        clone_invalid2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/dynptr_fail.c:1803` to `:2025`, the clones of a dynptr: a ring
/// buffer dynptr of `val` bytes cloned, then the original, the clone or one
/// of two clones submitted and a read of 64 bytes through the clone, the
/// original or the other clone; the 4-byte slice of a clone, of the
/// original, or of one of two clones stored through past the submit of the
/// original, the clone or the other clone; and the 4-byte read-write slice
/// of a clone of an skb, skb metadata or xdp dynptr stored through past
/// `bpf_skb_pull_data(skb, skb->len)` or `bpf_xdp_adjust_head(xdp, 0 -
/// (int)sizeof(*hdr))`. `SEC("?raw_tp")`, `SEC("?tc")` and `SEC("?xdp")` with
/// `__failure` and `__msg("Expected an initialized dynptr as R3")` (three
/// times) and `__msg("invalid mem access 'scalar'")` (six times): the kernel
/// ends the nine loads.
const _: () = {
    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[inline(never)]
    fn clone_invalidate1(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut read_data = MaybeUninit::<[u8; 64]>::uninit();
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            u64::from((*val).cast_unsigned()),
            0,
            ptr.as_mut_ptr().cast(),
        );
        bpf_dynptr_clone(ptr.as_ptr().cast(), clone.as_mut_ptr().cast());
        bpf_ringbuf_submit_dynptr(ptr.as_mut_ptr().cast(), 0);
        bpf_dynptr_read(
            read_data.as_mut_ptr().cast(),
            64,
            clone.as_ptr().cast(),
            0,
            0,
        );
        0
    }

    #[inline(never)]
    fn clone_invalidate2(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        let mut read_data = MaybeUninit::<[u8; 64]>::uninit();
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            u64::from((*val).cast_unsigned()),
            0,
            ptr.as_mut_ptr().cast(),
        );
        bpf_dynptr_clone(ptr.as_ptr().cast(), clone.as_mut_ptr().cast());
        bpf_ringbuf_submit_dynptr(clone.as_mut_ptr().cast(), 0);
        bpf_dynptr_read(
            read_data.as_mut_ptr().cast(),
            64,
            ptr.as_ptr().cast(),
            0,
            0,
        );
        0
    }

    #[inline(never)]
    fn clone_invalidate3(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone1 = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone2 = MaybeUninit::<[u8; 16]>::uninit();
        let mut read_data = MaybeUninit::<[u8; 64]>::uninit();
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            u64::from((*val).cast_unsigned()),
            0,
            ptr.as_mut_ptr().cast(),
        );
        bpf_dynptr_clone(ptr.as_ptr().cast(), clone1.as_mut_ptr().cast());
        bpf_dynptr_clone(ptr.as_ptr().cast(), clone2.as_mut_ptr().cast());
        bpf_ringbuf_submit_dynptr(clone2.as_mut_ptr().cast(), 0);
        bpf_dynptr_read(
            read_data.as_mut_ptr().cast(),
            64,
            clone1.as_ptr().cast(),
            0,
            0,
        );
        0
    }

    #[inline(never)]
    fn clone_invalidate4(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            u64::from((*val).cast_unsigned()),
            0,
            ptr.as_mut_ptr().cast(),
        );
        bpf_dynptr_clone(ptr.as_ptr().cast(), clone.as_mut_ptr().cast());
        let data = bpf_dynptr_data(clone.as_ptr().cast(), 0, 4);
        if data.is_null() {
            return 0;
        }
        bpf_ringbuf_submit_dynptr(ptr.as_mut_ptr().cast(), 0);
        store32(data, 0, 123);
        0
    }

    #[inline(never)]
    fn clone_invalidate5(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            u64::from((*val).cast_unsigned()),
            0,
            ptr.as_mut_ptr().cast(),
        );
        let data = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 4);
        if data.is_null() {
            return 0;
        }
        bpf_dynptr_clone(ptr.as_ptr().cast(), clone.as_mut_ptr().cast());
        bpf_ringbuf_submit_dynptr(clone.as_mut_ptr().cast(), 0);
        store32(data, 0, 123);
        0
    }

    #[inline(never)]
    fn clone_invalidate6(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone1 = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone2 = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            u64::from((*val).cast_unsigned()),
            0,
            ptr.as_mut_ptr().cast(),
        );
        bpf_dynptr_clone(ptr.as_ptr().cast(), clone1.as_mut_ptr().cast());
        bpf_dynptr_clone(ptr.as_ptr().cast(), clone2.as_mut_ptr().cast());
        let data = bpf_dynptr_data(clone1.as_ptr().cast(), 0, 4);
        if data.is_null() {
            return 0;
        }
        bpf_ringbuf_submit_dynptr(clone2.as_mut_ptr().cast(), 0);
        store32(data, 0, 123);
        0
    }

    #[inline(never)]
    fn clone_skb_packet_data(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut buffer = [0_u8; 4];
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(
            ptr::from_ref(skb).cast::<u8>(),
            0,
            ptr.as_mut_ptr().cast(),
        );
        bpf_dynptr_clone(ptr.as_ptr().cast(), clone.as_mut_ptr().cast());
        let data = bpf_dynptr_slice_rdwr(
            clone.as_ptr().cast(),
            0,
            buffer.as_mut_ptr(),
            4,
        );
        if data.is_null() {
            return 1;
        }
        if bpf_skb_pull_data(
            ptr::from_ref(skb).cast::<u8>(),
            u64::from(low32(load32(ptr::from_ref(skb).cast::<u8>(), 0))),
        )
        .cast_signed()
            != 0
        {
            return 0;
        }
        store32(data, 0, 123);
        0
    }

    #[inline(never)]
    fn clone_skb_packet_meta(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb_meta(
            ptr::from_ref(skb).cast::<u8>(),
            0,
            meta.as_mut_ptr().cast(),
        );
        bpf_dynptr_clone(meta.as_ptr().cast(), clone.as_mut_ptr().cast());
        let md =
            bpf_dynptr_slice_rdwr(clone.as_ptr().cast(), 0, ptr::null_mut(), 1);
        if md.is_null() {
            return 0;
        }
        if bpf_skb_pull_data(
            ptr::from_ref(skb).cast::<u8>(),
            u64::from(low32(load32(ptr::from_ref(skb).cast::<u8>(), 0))),
        )
        .cast_signed()
            != 0
        {
            return 0;
        }
        store8(md, 0, 42);
        0
    }

    #[inline(never)]
    fn clone_xdp_packet_data(xdp: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let xdp = ptr::from_ref(xdp).cast::<u8>();
        let mut buffer = [0_u8; 4];
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_xdp(xdp, 0, ptr.as_mut_ptr().cast());
        bpf_dynptr_clone(ptr.as_ptr().cast(), clone.as_mut_ptr().cast());
        let data = bpf_dynptr_slice_rdwr(
            clone.as_ptr().cast(),
            0,
            buffer.as_mut_ptr(),
            4,
        );
        if data.is_null() {
            return 1;
        }
        if bpf_xdp_adjust_head(xdp, i64::from(0 - 14).cast_unsigned())
            .cast_signed()
            != 0
        {
            return 1;
        }
        store32(data, 0, 123);
        0
    }

    breaks!(
        clone_invalidate1,
        clone_invalidate2,
        clone_invalidate3,
        clone_invalidate4,
        clone_invalidate5,
        clone_invalidate6,
        clone_skb_packet_data,
        clone_skb_packet_meta,
        clone_xdp_packet_data,
        => [LinuxSafe, XDP]
    );
};

/// `progs/dynptr_fail.c:2027` to `:2184`, the buffer of a slice, the type of
/// a dynptr argument and the overwrites of cloned ring buffer dynptrs: a
/// 9-byte `bpf_dynptr_slice` into an 8-byte buffer of a
/// `cgroup_skb/egress` program, whose failed `bpf_dynptr_from_skb` stores 1
/// into the global `err`; the null `struct task_struct *` handed to the
/// global function `global_call_bpf_dynptr(const struct bpf_dynptr *)`, which
/// returns 0; and a reserved dynptr cloned, then a byte of 0 stored into the
/// original with the clone discarded, into the original and the clone, into
/// the clone with the original discarded, into the original past a 4-byte
/// slice of the original stored through, and into the original past a
/// 4-byte slice of the clone stored through and the clone discarded.
/// `SEC("?cgroup_skb/egress")` and `SEC("?raw_tp")` with `__failure` and
/// `__msg("memory, len pair leads to invalid memory access")`, `__msg("R1
/// expected pointer to stack or const struct bpf_dynptr")`, `__success`,
/// `__msg("cannot overwrite referenced dynptr")`, `__success`, `__msg("invalid
/// mem access 'scalar'")` and `__success`: the kernel loads the third, the
/// fifth and the seventh programs and ends the other four.
const _: () = {
    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[inline(never)]
    fn test_dynptr_skb_small_buff(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
        err: &mut i32,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut buffer = [0_u8; 8];
        if low32(bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast()))
            .cast_signed()
            != 0
        {
            *err = 1;
            return 1;
        }
        let data =
            bpf_dynptr_slice(ptr.as_ptr().cast(), 0, buffer.as_mut_ptr(), 9);
        u64::from(!data.is_null())
    }

    #[inline(never)]
    fn global_call_bpf_dynptr(_dynptr: *const u8) -> i64 {
        global();
        let ret: i64 = 0;
        ret
    }

    #[inline(never)]
    fn test_dynptr_reg_type(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let current = ptr::null::<u8>();
        ended();
        global_call_bpf_dynptr(current);
        0
    }

    #[inline(never)]
    fn dynptr_overwrite_ref_with_clone(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 64, 0, ptr.as_mut_ptr().cast());
        bpf_dynptr_clone(ptr.as_ptr().cast(), clone.as_mut_ptr().cast());
        store8(ptr.as_mut_ptr().cast(), 0, 0);
        bpf_ringbuf_discard_dynptr(clone.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn dynptr_overwrite_ref_last_clone(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 64, 0, ptr.as_mut_ptr().cast());
        bpf_dynptr_clone(ptr.as_ptr().cast(), clone.as_mut_ptr().cast());
        store8(ptr.as_mut_ptr().cast(), 0, 0);
        ended();
        0
    }

    #[inline(never)]
    fn dynptr_overwrite_clone_with_original(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 64, 0, ptr.as_mut_ptr().cast());
        bpf_dynptr_clone(ptr.as_ptr().cast(), clone.as_mut_ptr().cast());
        store8(clone.as_mut_ptr().cast(), 0, 0);
        bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn dynptr_overwrite_ref_invalidate_slice(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            u64::from((*val).cast_unsigned()),
            0,
            ptr.as_mut_ptr().cast(),
        );
        let data = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 4);
        if data.is_null() {
            return 0;
        }
        bpf_dynptr_clone(ptr.as_ptr().cast(), clone.as_mut_ptr().cast());
        store8(ptr.as_mut_ptr().cast(), 0, 0);
        store32(data, 0, 123);
        0
    }

    #[inline(never)]
    fn dynptr_overwrite_ref_clone_slice_valid(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val: &i32,
    ) -> u64 {
        let ringbuf = &raw const RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            u64::from((*val).cast_unsigned()),
            0,
            ptr.as_mut_ptr().cast(),
        );
        bpf_dynptr_clone(ptr.as_ptr().cast(), clone.as_mut_ptr().cast());
        let data = bpf_dynptr_data(clone.as_ptr().cast(), 0, 4);
        if data.is_null() {
            bpf_ringbuf_discard_dynptr(clone.as_mut_ptr().cast(), 0);
            return 0;
        }
        store8(ptr.as_mut_ptr().cast(), 0, 0);
        store32(data, 0, 123);
        bpf_ringbuf_discard_dynptr(clone.as_mut_ptr().cast(), 0);
        0
    }

    pending!(
        dynptr_overwrite_ref_with_clone,
        dynptr_overwrite_clone_with_original,
        dynptr_overwrite_ref_clone_slice_valid,
        => [LinuxSafe, XDP]
    );
    breaks!(
        test_dynptr_skb_small_buff,
        test_dynptr_reg_type,
        dynptr_overwrite_ref_last_clone,
        dynptr_overwrite_ref_invalidate_slice,
        => [LinuxSafe, XDP]
    );
};

/// `progs/user_ringbuf_fail.c:29` to `:245`, the callbacks of
/// `bpf_user_ringbuf_drain(&user_ringbuf, ...)` on the 4096-byte
/// `BPF_MAP_TYPE_USER_RINGBUF` the `ld_imm64` of each program names, each
/// taking the drained sample as a `CONST_PTR_TO_DYNPTR`: `bpf_dynptr_data` of
/// the dynptr moved back and forward by one `struct bpf_dynptr`; a store of 8
/// bytes into the dynptr; a store into and a load from the null `context`; the
/// dynptr discarded and submitted; a return of 2;
/// `bpf_dynptr_from_mem(&map_value, 4, 0, dynptr)` and
/// `bpf_ringbuf_reserve_dynptr(&ringbuf, 8, 0, dynptr)`; and the global
/// function `global_call_bpf_dynptr_data`, which takes `bpf_dynptr_data(dynptr,
/// 0xA, 0xA)`, called on the dynptr moved by 1024 of them. `SEC("?raw_tp")`
/// with `__failure` and `__msg("negative offset dynptr_ptr ptr")`,
/// `__msg("dereference of modified dynptr_ptr ptr")`, `__msg("invalid mem
/// access 'dynptr_ptr'")`, `__msg("invalid mem access 'scalar'")` (twice),
/// `__msg("CONST_PTR_TO_DYNPTR cannot be released")` (twice), `__msg("At
/// callback return the register R0 has ")`, `__msg("Dynptr has to be an
/// uninitialized dynptr")` (twice) and `__msg("dereference of modified
/// dynptr_ptr ptr R1 off=16384 disallowed")`: the kernel ends the eleven loads.
const _: () = {
    static USER_RINGBUF: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_USER_RINGBUF, 0, 0, 4096, 0);

    static mut MAP_VALUE: i32 = 0;

    #[inline(never)]
    extern "C" fn bad_access1(dynptr: *const u8, _context: *mut u8) -> i64 {
        let _r1 = dynptr.wrapping_sub(16);
        let _sample = ended();
        bpf_trace_printk(b"Was able to pass bad pointer %lx\n\0".as_ptr(), 34);
        0
    }

    #[inline(never)]
    extern "C" fn bad_access2(dynptr: *const u8, _context: *mut u8) -> i64 {
        let _r1 = dynptr.wrapping_add(16);
        let _sample = ended();
        bpf_trace_printk(b"Was able to pass bad pointer %lx\n\0".as_ptr(), 34);
        0
    }

    #[inline(never)]
    extern "C" fn write_forbidden(dynptr: *const u8, _context: *mut u8) -> i64 {
        let _r1 = dynptr;
        ended();
        0
    }

    #[inline(never)]
    extern "C" fn null_context_write(
        _dynptr: *const u8,
        context: *mut u8,
    ) -> i64 {
        store64(context, 0, 0);
        0
    }

    #[inline(never)]
    extern "C" fn null_context_read(
        _dynptr: *const u8,
        context: *mut u8,
    ) -> i64 {
        let _id = load64(context, 0);
        bpf_trace_printk(b"Read id %lu\n\0".as_ptr(), 13);
        0
    }

    #[inline(never)]
    extern "C" fn try_discard_dynptr(
        dynptr: *const u8,
        _context: *mut u8,
    ) -> i64 {
        let _r1 = dynptr;
        ended();
        0
    }

    #[inline(never)]
    extern "C" fn try_submit_dynptr(
        dynptr: *const u8,
        _context: *mut u8,
    ) -> i64 {
        let _r1 = dynptr;
        ended();
        0
    }

    #[inline(never)]
    extern "C" fn invalid_drain_callback_return(
        _dynptr: *const u8,
        _context: *mut u8,
    ) -> i64 {
        bounded(2, 0, 1).cast_signed()
    }

    #[inline(never)]
    extern "C" fn try_reinit_dynptr_mem(
        dynptr: *const u8,
        _context: *mut u8,
    ) -> i64 {
        let _r1 = &raw mut MAP_VALUE;
        let _r4 = dynptr;
        ended();
        0
    }

    #[inline(never)]
    extern "C" fn try_reinit_dynptr_ringbuf(
        dynptr: *const u8,
        _context: *mut u8,
    ) -> i64 {
        let _r4 = dynptr;
        ended();
        0
    }

    #[inline(never)]
    fn global_call_bpf_dynptr_data(dynptr: *const u8) -> i64 {
        global();
        bpf_dynptr_data(dynptr, 0xA, 0xA);
        0
    }

    #[inline(never)]
    extern "C" fn callback_adjust_bpf_dynptr_reg_off(
        dynptr: *const u8,
        _ctx: *mut u8,
    ) -> i64 {
        let dynptr = dynptr.wrapping_add(1024 * 16);
        ended();
        global_call_bpf_dynptr_data(dynptr);
        0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro drain($($name:ident: $callback:ident;)+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
            ) -> u64 {
                let user_ringbuf = &raw const USER_RINGBUF;
                bpf_user_ringbuf_drain(
                    user_ringbuf,
                    $callback,
                    ptr::null_mut(),
                    0,
                );
                0
            }
        )+
    }

    drain!(
        user_ringbuf_callback_bad_access1: bad_access1;
        user_ringbuf_callback_bad_access2: bad_access2;
        user_ringbuf_callback_write_forbidden: write_forbidden;
        user_ringbuf_callback_null_context_write: null_context_write;
        user_ringbuf_callback_null_context_read: null_context_read;
        user_ringbuf_callback_discard_dynptr: try_discard_dynptr;
        user_ringbuf_callback_submit_dynptr: try_submit_dynptr;
        user_ringbuf_callback_invalid_return: invalid_drain_callback_return;
        user_ringbuf_callback_reinit_dynptr_mem: try_reinit_dynptr_mem;
        user_ringbuf_callback_reinit_dynptr_ringbuf: try_reinit_dynptr_ringbuf;
        user_ringbuf_callback_const_ptr_to_dynptr_reg_off:
            callback_adjust_bpf_dynptr_reg_off;
    );

    breaks!(
        user_ringbuf_callback_bad_access1,
        user_ringbuf_callback_bad_access2,
        user_ringbuf_callback_write_forbidden,
        user_ringbuf_callback_null_context_write,
        user_ringbuf_callback_null_context_read,
        user_ringbuf_callback_discard_dynptr,
        user_ringbuf_callback_submit_dynptr,
        user_ringbuf_callback_invalid_return,
        user_ringbuf_callback_reinit_dynptr_mem,
        user_ringbuf_callback_reinit_dynptr_ringbuf,
        user_ringbuf_callback_const_ptr_to_dynptr_reg_off,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_kfunc_dynptr_param.c:32` to `:80`, the dynptr arguments of
/// `bpf_verify_pkcs7_signature` in `lsm.s/bpf` programs: an 8-byte `unsigned
/// long` of the frame handed as both dynptrs; a `static struct bpf_dynptr`
/// handed as both; and, past the check of `bpf_get_current_pid_tgid() >> 32`
/// against the global `pid` and the null check of the lookup of the key 0
/// of `array_map`, the dynptr `bpf_dynptr_from_mem` leaves past invalid
/// flags (`~0ULL`, answering `-EINVAL`) handed as both past the null check
/// of `bpf_lookup_system_key(0)`, the answer in the global `err` and the
/// key released. `SEC("?lsm.s/bpf")` with `__failure` and `__msg("cannot pass
/// in dynptr at an offset=-8")` and `__msg("R1 expected pointer to stack or
/// const struct bpf_dynptr")`, and `SEC("lsm.s/bpf")` with the success the
/// loader takes by default: the kernel ends the first two loads and loads
/// the third.
const _: () = {
    #[inline(never)]
    fn not_valid_dynptr(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::Bpf,
        >,
    ) -> u64 {
        sleepable();
        let val: u64 = 0;
        let _r1 = ptr::from_ref(&val);
        ended()
    }

    #[inline(never)]
    fn not_ptr_to_stack(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::Bpf,
        >,
        val: &mut [u8; 16],
    ) -> u64 {
        sleepable();
        let _r1 = val.as_mut_ptr();
        ended()
    }

    #[inline(never)]
    fn dynptr_data_null(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::Bpf,
        >,
        pid_tgid: u64,
        pid: &i32,
        value: Option<&mut [u8; 4]>,
        err: &mut i32,
    ) -> u64 {
        sleepable();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        let Some(value) = value else {
            return 0;
        };
        let ret = bpf_dynptr_from_mem(
            value.as_mut_ptr(),
            4,
            !0_u64,
            ptr.as_mut_ptr().cast(),
        )
        .cast_signed();
        if ret != -22 {
            return 0;
        }
        let Some(trusted_keyring) = bpf_lookup_system_key(0) else {
            return 0;
        };
        *err = low32(bpf_verify_pkcs7_signature(
            ptr.as_ptr().cast(),
            ptr.as_ptr().cast(),
            &trusted_keyring,
        ))
        .cast_signed();
        bpf_key_put(trusted_keyring);
        0
    }

    breaks!(not_valid_dynptr, not_ptr_to_stack, => [LinuxSafe, XDP]);
    pending!(dynptr_data_null => [LinuxSafe, XDP]);
};

/// `progs/file_reader_fail.c:15` to `:112`, the file dynptrs of
/// `bpf_dynptr_from_file` over the referenced `bpf_get_task_exe_file` of the
/// current task: a file dynptr kept at `exit` with the file; an xdp dynptr,
/// and an uninitialized one, handed to `bpf_dynptr_file_discard`; and a file
/// released through `bpf_put_file` while its dynptr stands, then a read of
/// 64 bytes through the dynptr, or the first byte of its 1-byte slice
/// returned. `SEC("lsm/file_open")` and `SEC("xdp")` with `__failure` and
/// `__msg("Unreleased reference id=")`, `__msg("Expected a dynptr of type
/// file as R1")`, `__msg("Expected an initialized dynptr as R1")` and
/// `__msg("Leaking reference id={{[0-9]+}} alloc_insn={{[0-9]+}}. Release it
/// first.")` (twice): the kernel ends the five loads.
const _: () = {
    #[inline(never)]
    fn on_nanosleep_unreleased_ref(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileOpen,
        >,
        err: &mut i32,
    ) -> u64 {
        let task = bpf_get_current_task_btf();
        let file = bpf_get_task_exe_file(task);
        let mut dynptr = MaybeUninit::<[u8; 16]>::uninit();
        let Some(file) = file else {
            return 0;
        };
        *err =
            low32(bpf_dynptr_from_file(&file, 0, dynptr.as_mut_ptr().cast()))
                .cast_signed();
        u64::from(*err != 0)
    }

    #[inline(never)]
    fn xdp_wrong_dynptr_type(xdp: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let xdp = ptr::from_ref(xdp).cast::<u8>();
        let mut dynptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_xdp(xdp, 0, dynptr.as_mut_ptr().cast());
        ended();
        0
    }

    #[inline(never)]
    fn xdp_no_dynptr_type(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let mut dynptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_file_discard(dynptr.as_mut_ptr().cast());
        0
    }

    #[inline(never)]
    fn use_file_dynptr_after_put_file(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileOpen,
        >,
    ) -> u64 {
        let task = bpf_get_current_task_btf();
        let file = bpf_get_task_exe_file(task);
        let mut dynptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut buf = MaybeUninit::<[u8; 64]>::uninit();
        let Some(file) = file else {
            return 0;
        };
        if low32(bpf_dynptr_from_file(&file, 0, dynptr.as_mut_ptr().cast()))
            .cast_signed()
            != 0
        {
            bpf_dynptr_file_discard(dynptr.as_mut_ptr().cast());
            bpf_put_file(file);
            return 0;
        }
        bpf_put_file(file);
        bpf_dynptr_read(
            buf.as_mut_ptr().cast(),
            64,
            dynptr.as_ptr().cast(),
            0,
            0,
        );
        0
    }

    #[inline(never)]
    fn use_file_dynptr_slice_after_put_file(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileOpen,
        >,
    ) -> u64 {
        let task = bpf_get_current_task_btf();
        let file = bpf_get_task_exe_file(task);
        let mut dynptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut buf = MaybeUninit::<[u8; 1]>::uninit();
        let Some(file) = file else {
            return 0;
        };
        'out: {
            if low32(bpf_dynptr_from_file(&file, 0, dynptr.as_mut_ptr().cast()))
                .cast_signed()
                != 0
            {
                break 'out;
            }
            let data = bpf_dynptr_slice(
                dynptr.as_ptr().cast(),
                0,
                buf.as_mut_ptr().cast(),
                1,
            );
            if data.is_null() {
                break 'out;
            }
            bpf_put_file(file);
            return i64::from(low8(load8(data, 0)).cast_signed())
                .cast_unsigned();
        }
        bpf_dynptr_file_discard(dynptr.as_mut_ptr().cast());
        bpf_put_file(file);
        0
    }

    breaks!(
        on_nanosleep_unreleased_ref,
        xdp_wrong_dynptr_type,
        xdp_no_dynptr_type,
        use_file_dynptr_after_put_file,
        use_file_dynptr_slice_after_put_file,
        => [LinuxSafe, XDP]
    );
};

/// The four `__auxiliary` operations of the `struct Qdisc_ops test` of each
/// `progs/bpf_qdisc_*.c` program below: `bpf_qdisc_test_dequeue` returns
/// `NULL`, `bpf_qdisc_test_init` returns 0, and `bpf_qdisc_test_reset` and
/// `bpf_qdisc_test_destroy` return `void`. `SEC("struct_ops")
/// __auxiliary`: the loader loads the four operations beside each program.
const _: () = {
    #[inline(never)]
    fn bpf_qdisc_test_dequeue(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn bpf_qdisc_test_init(
        _context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn bpf_qdisc_test_reset(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) {
    }

    #[inline(never)]
    fn bpf_qdisc_test_destroy(
        _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
    ) {
    }

    holds!(
        bpf_qdisc_test_dequeue,
        bpf_qdisc_test_init,
        bpf_qdisc_test_reset,
        bpf_qdisc_test_destroy,
        => [LinuxSafe, XDP]
    );
};

/// `progs/bpf_qdisc_dynptr_use_after_invalidate_clone.c:12`,
/// `progs/bpf_qdisc_fail__invalid_dynptr.c:12`,
/// `progs/bpf_qdisc_fail__invalid_dynptr_cross_frame.c:12` and
/// `progs/bpf_qdisc_fail__invalid_dynptr_slice.c:12`, the `enqueue`
/// operations of a `struct_ops` qdisc over the referenced `skb`: an skb
/// dynptr cloned, a 14-byte slice of the clone past its null check, 4 bytes
/// of 0 stored into the original, then the `h_proto` of the slice in the
/// global `proto` and the skb dropped through `bpf_qdisc_skb_drop`; the skb
/// dropped, then a slice of its dynptr; and a slice of its dynptr past its
/// null check, then the skb freed by the local function `free_skb` through
/// `bpf_kfree_skb`, or dropped, and the `h_proto` of the slice loaded; each
/// returning `NET_XMIT_DROP` (1). `SEC("struct_ops")` with `__success`,
/// `__failure __msg("Expected an initialized dynptr as R1")` and `__failure
/// __msg("invalid mem access 'scalar'")` (twice): the kernel loads the first
/// program and ends the other three.
const _: () = {
    #[inline(never)]
    fn free_skb(skb: Referenced<'static, kernel::SkBuff>) -> i32 {
        bpf_kfree_skb(skb);
        0
    }

    #[inline(never)]
    fn dynptr_use_after_invalidate_clone(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
        proto: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let skb = referenced_argument::<kernel::SkBuff>(context, 0);
        let to_free =
            trusted_argument::<kernel::BpfSkBuffPtr>(context, 2).get();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut ptr_clone = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb.as_ptr().cast(), 0, ptr.as_mut_ptr().cast());
        bpf_dynptr_clone(ptr.as_ptr().cast(), ptr_clone.as_mut_ptr().cast());
        let hdr =
            bpf_dynptr_slice(ptr_clone.as_ptr().cast(), 0, ptr::null_mut(), 14);
        if hdr.is_null() {
            bpf_qdisc_skb_drop(skb, to_free);
            return 1;
        }
        store32(ptr.as_mut_ptr().cast(), 0, 0);
        *proto = low32(load16(hdr, 12)).cast_signed();
        bpf_qdisc_skb_drop(skb, to_free);
        1
    }

    #[inline(never)]
    fn invalid_dynptr(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
        proto: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let skb = referenced_argument::<kernel::SkBuff>(context, 0);
        let to_free =
            trusted_argument::<kernel::BpfSkBuffPtr>(context, 2).get();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb.as_ptr().cast(), 0, ptr.as_mut_ptr().cast());
        bpf_qdisc_skb_drop(skb, to_free);
        let hdr = bpf_dynptr_slice(ptr.as_ptr().cast(), 0, ptr::null_mut(), 14);
        if hdr.is_null() {
            return 1;
        }
        *proto = low32(load16(hdr, 12)).cast_signed();
        1
    }

    #[inline(never)]
    fn invalid_dynptr_cross_frame(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
        proto: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let skb = referenced_argument::<kernel::SkBuff>(context, 0);
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb.as_ptr().cast(), 0, ptr.as_mut_ptr().cast());
        let hdr = bpf_dynptr_slice(ptr.as_ptr().cast(), 0, ptr::null_mut(), 14);
        if hdr.is_null() {
            return 1;
        }
        free_skb(skb);
        *proto = low32(load16(hdr, 12)).cast_signed();
        1
    }

    #[inline(never)]
    fn invalid_dynptr_slice(
        context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_STRUCT_OPS>,
        proto: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let skb = referenced_argument::<kernel::SkBuff>(context, 0);
        let to_free =
            trusted_argument::<kernel::BpfSkBuffPtr>(context, 2).get();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb.as_ptr().cast(), 0, ptr.as_mut_ptr().cast());
        let hdr = bpf_dynptr_slice(ptr.as_ptr().cast(), 0, ptr::null_mut(), 14);
        if hdr.is_null() {
            bpf_qdisc_skb_drop(skb, to_free);
            return 1;
        }
        bpf_qdisc_skb_drop(skb, to_free);
        *proto = low32(load16(hdr, 12)).cast_signed();
        1
    }

    pending!(dynptr_use_after_invalidate_clone => [LinuxSafe, XDP]);
    breaks!(
        invalid_dynptr,
        invalid_dynptr_cross_frame,
        invalid_dynptr_slice,
        => [LinuxSafe, XDP]
    );
};

/// `bpf_for(i, start, end) body`: a `bpf_iter_num` iterator over `start` to
/// `end`, each step answering the next number, checked against the range.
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

/// `err = err ?: value`: `err` where it holds nonzero, `value` otherwise.
#[inline(always)]
fn or_else(err: i32, value: impl FnOnce() -> i32) -> i32 {
    if err != 0 { err } else { value() }
}

/// `progs/dynptr_success.c:17` to `:645`, the programs `prog_tests/dynptr.c`
/// loads one at a time through `bpf_program__set_autoload` from its
/// `success_tests` table (each beside the programs the object loads by
/// default), over the `.bss` globals `pid`, `err` and `val`, `ringbuf` (a
/// ring buffer of 4096 bytes) and `array_map` (one `__u32`):
/// `test_read_write` writes 64 bytes into a ring buffer dynptr and reads them
/// back; `test_dynptr_data` takes the slices of a local dynptr over the map
/// value past its end, past its size and over its 4 bytes; `test_ringbuf`
/// reserves 100 bytes, sets `pid` (0 of the 32-byte `struct
/// ringbuf_sample`) of the slice to 10 and hands the dynptr to `bpf_loop`,
/// whose callback adds `index` to `pid`; `test_skb_readonly`,
/// `test_dynptr_skb_data`, `test_dynptr_skb_no_buff`,
/// `test_dynptr_skb_strcmp` and `test_dynptr_skb_tp_btf` write, slice and
/// compare the read-only skb dynptrs of `cgroup_skb/egress` and
/// `tp_btf/kfree_skb` programs; `test_dynptr_skb_slice_non_linear`,
/// `test_dynptr_skb_meta_data` and `test_dynptr_skb_meta_flags` slice the
/// skb and its metadata dynptr of `tc` programs past `TEST_SKB_LINEAR_SIZE`
/// (34) and with the flags `~0ULL`; `test_adjust`, `test_adjust_err`,
/// `test_zero_size_dynptr`, `test_dynptr_is_null`, `test_dynptr_is_rdonly`
/// and `test_dynptr_clone` adjust, size, read, write, test and clone ring
/// buffer and skb dynptrs (the first five and `test_dynptr_clone` load with
/// every program, their sections free of `?`). `prog_tests/dynptr.c` states
/// `ASSERT_OK(err, "dynptr_success__load")` for each table row: the kernel
/// loads the programs.
const _: () = {
    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);
    static ARRAY_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn test_read_write(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid_tgid: u64,
        pid: &i32,
        err: &mut i32,
    ) -> u64 {
        let ringbuf = &RINGBUF;
        let mut write_data = [0_u8; 64];
        write_data[..20].copy_from_slice(b"hello there, world!!");
        let mut read_data = [0_u8; 64];
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        bpf_ringbuf_reserve_dynptr(ringbuf, 64, 0, ptr.as_mut_ptr().cast());
        *err = low32(
            bpf_dynptr_write(
                ptr.as_ptr().cast(),
                0,
                write_data.as_ptr(),
                64,
                0,
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        *err = or_else(*err, || {
            low32(
                bpf_dynptr_read(
                    read_data.as_mut_ptr(),
                    64,
                    ptr.as_ptr().cast(),
                    0,
                    0,
                )
                .cast_signed()
                .cast_unsigned(),
            )
            .cast_signed()
        });
        let mut i = 0;
        while i < 64 {
            if read_data[i] != write_data[i] {
                *err = 1;
                break;
            }
            i += 1;
        }
        bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn test_dynptr_data(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        map_val: Option<&mut [u8; 4]>,
        pid_tgid: u64,
        pid: &i32,
        err: &mut i32,
    ) -> u64 {
        let array_map = &ARRAY_MAP;
        let key: u32 = 0;
        let mut val: u32 = 235;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let map_val_size: u32 = 4;
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        bpf_map_update_elem(
            array_map,
            (&raw const key).cast(),
            (&raw const val).cast(),
            0,
        );
        let Some(map_val) = map_val else {
            *err = 1;
            return 0;
        };
        bpf_dynptr_from_mem(
            map_val.as_mut_ptr(),
            u64::from(map_val_size),
            0,
            ptr.as_mut_ptr().cast(),
        );
        let data = bpf_dynptr_data(
            ptr.as_ptr().cast(),
            u64::from(map_val_size + 1),
            1,
        );
        if !data.is_null() {
            *err = 2;
            return 0;
        }
        let data = bpf_dynptr_data(
            ptr.as_ptr().cast(),
            0,
            u64::from(map_val_size + 1),
        );
        if !data.is_null() {
            *err = 3;
            return 0;
        }
        let data = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 4);
        if data.is_null() {
            *err = 4;
            return 0;
        }
        store32(data, 0, 999);
        *err = low32(
            bpf_probe_read_kernel((&raw mut val).cast(), 4, data)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        if *err != 0 {
            return 0;
        }
        if val != low32(load32(data, 0)) {
            *err = 5;
        }
        0
    }

    static mut ERR: i32 = 0;

    extern "C" fn ringbuf_callback(index: u64, data: *mut u8) -> i64 {
        let sample = bpf_dynptr_data(data, 0, 32);
        if sample.is_null() {
            // SAFETY: the program runs on one CPU at a time.
            unsafe { *(&raw mut ERR) = 2 };
        } else {
            let pid = low32(load32(sample, 0)).wrapping_add(low32(index));
            store32(sample, 0, u64::from(pid));
        }
        0
    }

    #[inline(never)]
    fn test_ringbuf(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid_tgid: u64,
        pid: &i32,
        val: &mut i32,
    ) -> u64 {
        let ringbuf = &RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        *val = 100;
        let err = low32(
            bpf_ringbuf_reserve_dynptr(
                ringbuf,
                u64::from(val.cast_unsigned()),
                0,
                ptr.as_mut_ptr().cast(),
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        // SAFETY: the program runs on one CPU at a time.
        unsafe { *(&raw mut ERR) = err };
        'done: {
            let sample = if err != 0 {
                ptr::null_mut()
            } else {
                bpf_dynptr_data(ptr.as_ptr().cast(), 0, 32)
            };
            if sample.is_null() {
                // SAFETY: the program runs on one CPU at a time.
                unsafe { *(&raw mut ERR) = 1 };
                break 'done;
            }
            store32(sample, 0, 10);
            bpf_loop(10, ringbuf_callback, ptr.as_mut_ptr().cast(), 0);
            if load32(sample, 0) != 55 {
                // SAFETY: the program runs on one CPU at a time.
                unsafe { *(&raw mut ERR) = 2 };
            }
        }
        bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn test_skb_readonly(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
        err: &mut i32,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let write_data: [u8; 2] = [1, 2];
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        if low32(bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast()))
            .cast_signed()
            != 0
        {
            *err = 1;
            return bounded(1, 0, 1);
        }
        let ret =
            bpf_dynptr_write(ptr.as_ptr().cast(), 0, write_data.as_ptr(), 2, 0)
                .cast_signed();
        if ret != -22 {
            *err = 2;
            return bounded(1, 0, 1);
        }
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn test_dynptr_skb_data(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
        err: &mut i32,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        if low32(bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast()))
            .cast_signed()
            != 0
        {
            *err = 1;
            return bounded(1, 0, 1);
        }
        let data = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 1);
        if !data.is_null() {
            *err = 2;
            return bounded(1, 0, 1);
        }
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn test_dynptr_skb_slice_non_linear(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        err: &mut i32,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        if low32(bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast()))
            .cast_signed()
            != 0
        {
            *err = 1;
            return 1;
        }
        let data = bpf_dynptr_slice(
            ptr.as_ptr().cast(),
            14 + 20 + 1,
            ptr::null_mut(),
            1,
        );
        if !data.is_null() {
            *err = 2;
        }
        1
    }

    #[inline(never)]
    fn test_dynptr_skb_meta_data(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        err: &mut i32,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        *err = 1;
        let ret =
            low32(bpf_dynptr_from_skb_meta(skb, 0, meta.as_mut_ptr().cast()))
                .cast_signed();
        if ret != 0 {
            return 1;
        }
        *err = 2;
        let md = bpf_dynptr_data(meta.as_ptr().cast(), 0, 1);
        if !md.is_null() {
            return 1;
        }
        *err = 0;
        1
    }

    #[inline(never)]
    fn test_dynptr_skb_meta_flags(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        err: &mut i32,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        const INVALID_FLAGS: u64 = !0;
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        let mut buf = MaybeUninit::<u8>::uninit();
        *err = 1;
        let ret = low32(bpf_dynptr_from_skb_meta(
            skb,
            INVALID_FLAGS,
            meta.as_mut_ptr().cast(),
        ))
        .cast_signed();
        if ret != -22 {
            return 1;
        }
        *err = 2;
        let ret =
            low32(bpf_dynptr_from_skb_meta(skb, 0, meta.as_mut_ptr().cast()))
                .cast_signed();
        if ret != 0 {
            return 1;
        }
        *err = 3;
        let ret = bpf_dynptr_read(
            buf.as_mut_ptr(),
            0,
            meta.as_ptr().cast(),
            0,
            INVALID_FLAGS,
        )
        .cast_signed();
        if ret != -22 {
            return 1;
        }
        *err = 4;
        let ret = bpf_dynptr_write(
            meta.as_ptr().cast(),
            0,
            buf.as_ptr(),
            0,
            INVALID_FLAGS,
        )
        .cast_signed();
        if ret != -22 {
            return 1;
        }
        *err = 0;
        1
    }

    #[inline(never)]
    fn test_adjust(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid_tgid: u64,
        pid: &i32,
        err: &mut i32,
    ) -> u64 {
        let ringbuf = &RINGBUF;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let bytes: u32 = 64;
        let off: u32 = 10;
        let trim: u32 = 15;
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        'done: {
            *err = low32(
                bpf_ringbuf_reserve_dynptr(
                    ringbuf,
                    u64::from(bytes),
                    0,
                    ptr.as_mut_ptr().cast(),
                )
                .cast_signed()
                .cast_unsigned(),
            )
            .cast_signed();
            if *err != 0 {
                *err = 1;
                break 'done;
            }
            if bpf_dynptr_size(ptr.as_ptr().cast()) != u64::from(bytes) {
                *err = 2;
                break 'done;
            }
            *err = low32(bpf_dynptr_adjust(
                ptr.as_mut_ptr().cast(),
                u64::from(off),
                bpf_dynptr_size(ptr.as_ptr().cast()),
            ))
            .cast_signed();
            if *err != 0 {
                *err = 3;
                break 'done;
            }
            if bpf_dynptr_size(ptr.as_ptr().cast()) != u64::from(bytes - off) {
                *err = 4;
                break 'done;
            }
            *err = low32(bpf_dynptr_adjust(
                ptr.as_mut_ptr().cast(),
                u64::from(off),
                15,
            ))
            .cast_signed();
            if *err != 0 {
                *err = 5;
                break 'done;
            }
            if bpf_dynptr_size(ptr.as_ptr().cast()) != u64::from(trim - off) {
                *err = 6;
                break 'done;
            }
        }
        bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn test_adjust_err(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid_tgid: u64,
        pid: &i32,
        err: &mut i32,
    ) -> u64 {
        let ringbuf = &RINGBUF;
        let mut write_data = [0_u8; 45];
        write_data[..20].copy_from_slice(b"hello there, world!!");
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let size: u32 = 64;
        let off: u32 = 20;
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        'done: {
            if bpf_ringbuf_reserve_dynptr(
                ringbuf,
                u64::from(size),
                0,
                ptr.as_mut_ptr().cast(),
            )
            .cast_signed()
                != 0
            {
                *err = 1;
                break 'done;
            }
            if low32(bpf_dynptr_adjust(ptr.as_mut_ptr().cast(), 5, 1))
                .cast_signed()
                != -22
            {
                *err = 2;
                break 'done;
            }
            if low32(bpf_dynptr_adjust(
                ptr.as_mut_ptr().cast(),
                u64::from(size + 1),
                u64::from(size + 1),
            ))
            .cast_signed()
                != -34
            {
                *err = 3;
                break 'done;
            }
            if low32(bpf_dynptr_adjust(
                ptr.as_mut_ptr().cast(),
                0,
                u64::from(size + 1),
            ))
            .cast_signed()
                != -34
            {
                *err = 4;
                break 'done;
            }
            if low32(bpf_dynptr_adjust(
                ptr.as_mut_ptr().cast(),
                u64::from(off),
                u64::from(size),
            ))
            .cast_signed()
                != 0
            {
                *err = 5;
                break 'done;
            }
            if bpf_dynptr_write(
                ptr.as_ptr().cast(),
                0,
                write_data.as_ptr(),
                45,
                0,
            )
            .cast_signed()
                != -7
            {
                *err = 6;
                break 'done;
            }
            bpf_ringbuf_submit_dynptr(ptr.as_mut_ptr().cast(), 0);
            return 0;
        }
        bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn test_zero_size_dynptr(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid_tgid: u64,
        pid: &i32,
        err: &mut i32,
    ) -> u64 {
        let ringbuf = &RINGBUF;
        let write_data = b'x';
        let mut read_data = MaybeUninit::<u8>::uninit();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let size: u32 = 64;
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        'done: {
            if bpf_ringbuf_reserve_dynptr(
                ringbuf,
                u64::from(size),
                0,
                ptr.as_mut_ptr().cast(),
            )
            .cast_signed()
                != 0
            {
                *err = 1;
                break 'done;
            }
            if low32(bpf_dynptr_adjust(
                ptr.as_mut_ptr().cast(),
                u64::from(size),
                u64::from(size),
            ))
            .cast_signed()
                != 0
            {
                *err = 2;
                break 'done;
            }
            if bpf_dynptr_read(
                read_data.as_mut_ptr(),
                1,
                ptr.as_ptr().cast(),
                0,
                0,
            )
            .cast_signed()
                != -7
            {
                *err = 3;
                break 'done;
            }
            if bpf_dynptr_write(
                ptr.as_ptr().cast(),
                0,
                &raw const write_data,
                1,
                0,
            )
            .cast_signed()
                != -7
            {
                *err = 4;
                break 'done;
            }
            if bpf_dynptr_read(
                read_data.as_mut_ptr(),
                0,
                ptr.as_ptr().cast(),
                0,
                0,
            )
            .cast_signed()
                != 0
            {
                *err = 5;
                break 'done;
            }
            if bpf_dynptr_write(
                ptr.as_ptr().cast(),
                0,
                &raw const write_data,
                0,
                0,
            )
            .cast_signed()
                != 0
            {
                *err = 6;
                break 'done;
            }
            *err = 0;
        }
        bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn test_dynptr_is_null(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid_tgid: u64,
        pid: &i32,
        err: &mut i32,
    ) -> u64 {
        let ringbuf = &RINGBUF;
        let mut ptr1 = MaybeUninit::<[u8; 16]>::uninit();
        let mut ptr2 = MaybeUninit::<[u8; 16]>::uninit();
        let size: u64 = 4;
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        'exit_early: {
            if bpf_ringbuf_reserve_dynptr(
                ringbuf,
                u64::from(low32(size)),
                123,
                ptr1.as_mut_ptr().cast(),
            )
            .cast_signed()
                != -22
            {
                *err = 1;
                break 'exit_early;
            }
            if !(bpf_dynptr_is_null(ptr1.as_ptr().cast()) != 0) {
                *err = 2;
                break 'exit_early;
            }
            'exit: {
                if bpf_ringbuf_reserve_dynptr(
                    ringbuf,
                    u64::from(low32(size)),
                    0,
                    ptr2.as_mut_ptr().cast(),
                )
                .cast_signed()
                    != 0
                {
                    *err = 3;
                    break 'exit;
                }
                if bpf_dynptr_is_null(ptr2.as_ptr().cast()) != 0 {
                    *err = 4;
                    break 'exit;
                }
            }
            bpf_ringbuf_discard_dynptr(ptr2.as_mut_ptr().cast(), 0);
        }
        bpf_ringbuf_discard_dynptr(ptr1.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn test_dynptr_is_rdonly(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
        err: &mut i32,
    ) -> u64 {
        let ringbuf = &RINGBUF;
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut ptr1 = MaybeUninit::<[u8; 16]>::uninit();
        let mut ptr2 = MaybeUninit::<[u8; 16]>::uninit();
        let mut ptr3 = MaybeUninit::<[u8; 16]>::uninit();
        if low32(bpf_dynptr_from_skb(skb, 123, ptr1.as_mut_ptr().cast()))
            .cast_signed()
            != -22
        {
            *err = 1;
            return bounded(0, 0, 1);
        }
        if bpf_dynptr_is_rdonly(ptr1.as_ptr().cast()) != 0 {
            *err = 2;
            return bounded(0, 0, 1);
        }
        if low32(bpf_dynptr_from_skb(skb, 0, ptr2.as_mut_ptr().cast()))
            .cast_signed()
            != 0
        {
            *err = 3;
            return bounded(0, 0, 1);
        }
        if !(bpf_dynptr_is_rdonly(ptr2.as_ptr().cast()) != 0) {
            *err = 4;
            return bounded(0, 0, 1);
        }
        'done: {
            if bpf_ringbuf_reserve_dynptr(
                ringbuf,
                64,
                0,
                ptr3.as_mut_ptr().cast(),
            )
            .cast_signed()
                != 0
            {
                *err = 5;
                break 'done;
            }
            if bpf_dynptr_is_rdonly(ptr3.as_ptr().cast()) != 0 {
                *err = 6;
                break 'done;
            }
        }
        bpf_ringbuf_discard_dynptr(ptr3.as_mut_ptr().cast(), 0);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn test_dynptr_clone(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
        err: &mut i32,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut ptr1 = MaybeUninit::<[u8; 16]>::uninit();
        let mut ptr2 = MaybeUninit::<[u8; 16]>::uninit();
        let off: u32 = 2;
        if low32(bpf_dynptr_from_skb(skb, 0, ptr1.as_mut_ptr().cast()))
            .cast_signed()
            != 0
        {
            *err = 1;
            return bounded(0, 0, 1);
        }
        if low32(bpf_dynptr_adjust(
            ptr1.as_mut_ptr().cast(),
            u64::from(off),
            bpf_dynptr_size(ptr1.as_ptr().cast()),
        ))
        .cast_signed()
            != 0
        {
            *err = 2;
            return bounded(0, 0, 1);
        }
        if low32(bpf_dynptr_clone(
            ptr1.as_ptr().cast(),
            ptr2.as_mut_ptr().cast(),
        ))
        .cast_signed()
            != 0
        {
            *err = 3;
            return bounded(0, 0, 1);
        }
        let size = low32(bpf_dynptr_size(ptr1.as_ptr().cast()));
        if low32(bpf_dynptr_size(ptr2.as_ptr().cast())) != size {
            *err = 4;
            return bounded(0, 0, 1);
        }
        if (bpf_dynptr_is_rdonly(ptr2.as_ptr().cast()) != 0)
            != (bpf_dynptr_is_rdonly(ptr1.as_ptr().cast()) != 0)
        {
            *err = 5;
            return bounded(0, 0, 1);
        }
        bpf_dynptr_adjust(ptr1.as_mut_ptr().cast(), 5, 5);
        if low32(bpf_dynptr_size(ptr2.as_ptr().cast())) != size {
            *err = 6;
            return bounded(0, 0, 1);
        }
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn test_dynptr_skb_no_buff(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
        err: &mut i32,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        if low32(bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast()))
            .cast_signed()
            != 0
        {
            *err = 1;
            return bounded(1, 0, 1);
        }
        let data = bpf_dynptr_slice(ptr.as_ptr().cast(), 0, ptr::null_mut(), 1);
        bounded(u64::from(!data.is_null()), 0, 1)
    }

    #[inline(never)]
    fn test_dynptr_skb_strcmp(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
        err: &mut i32,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        if low32(bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast()))
            .cast_signed()
            != 0
        {
            *err = 1;
            return bounded(1, 0, 1);
        }
        let data =
            bpf_dynptr_slice(ptr.as_ptr().cast(), 0, ptr::null_mut(), 10);
        if !data.is_null() {
            bpf_strncmp(data, 10, b"foo\0".as_ptr());
            return bounded(1, 0, 1);
        }
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn test_dynptr_skb_tp_btf(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        err: &mut i32,
    ) -> u64 {
        let skb: *const u8 = trusted_argument::<kernel::SkBuff>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr()
        .cast::<u8>();
        let write_data: [u8; 2] = [1, 2];
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        if low32(bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast()))
            .cast_signed()
            != 0
        {
            *err = 1;
            return 1;
        }
        let ret =
            bpf_dynptr_write(ptr.as_ptr().cast(), 0, write_data.as_ptr(), 2, 0)
                .cast_signed();
        if ret != -22 {
            *err = 2;
            return 1;
        }
        1
    }

    holds!(test_ringbuf => [LinuxSafe, XDP]);
    pending!(test_read_write, test_dynptr_data, test_skb_readonly, test_dynptr_skb_data, test_dynptr_skb_slice_non_linear, test_dynptr_skb_meta_data, test_dynptr_skb_meta_flags, test_adjust, test_adjust_err, test_zero_size_dynptr, test_dynptr_is_null, test_dynptr_is_rdonly, test_dynptr_clone, test_dynptr_skb_no_buff, test_dynptr_skb_strcmp, test_dynptr_skb_tp_btf => [LinuxSafe, XDP]);
};

/// `progs/dynptr_success.c:647` to `:1157`, the remaining rows of the
/// `success_tests` table of `prog_tests/dynptr.c`: the static
/// `bpf_memcmp(a, b, size)` compares with `bpf_for(i, 0, size)` the way
/// `memcmp` does; `test_dynptr_copy` copies a 21-byte string between two
/// ring buffer dynptrs with `bpf_dynptr_copy` at offsets 0 and 3 from 5;
/// `test_dynptr_copy_xdp` writes 200 chunks of the 20-byte `data` into a
/// ring buffer dynptr, copies them into the xdp dynptr and back, compares
/// each chunk, copies the xdp dynptr onto itself from `len` to 2, and
/// expects `-E2BIG` (-7) from a copy at `xdp_data_size - 3000`;
/// `test_dynptr_memset_zero`, `test_dynptr_memset_notzero`,
/// `test_dynptr_memset_zero_offset`, `test_dynptr_memset_zero_adjusted`,
/// `test_dynptr_memset_overflow` and `test_dynptr_memset_overflow_offset`
/// fill local dynptrs over the `.data` strings (18, 23, 28, 28 and 21
/// bytes) with `bpf_dynptr_memset` and compare them;
/// `test_dynptr_memset_readonly` expects `-EINVAL` (-22) from a memset of a
/// read-only skb dynptr; `test_dynptr_memset_xdp_chunks` fills the xdp
/// dynptr with 42 and reads it back in 32-byte chunks; and the eight probe
/// programs run the `__always_inline` `test_dynptr_probe`,
/// `test_dynptr_probe_str`, `test_dynptr_probe_xdp` and
/// `test_dynptr_probe_str_xdp` (here local macros) with
/// `bpf_probe_read_user_dynptr`, `bpf_probe_read_kernel_dynptr`, their
/// `_str` forms, `bpf_copy_from_user_dynptr`, `bpf_copy_from_user_str_dynptr`
/// and the static `bpf_copy_data_from_user_task` and
/// `bpf_copy_data_from_user_task_str`, over the seven lengths of the `.data`
/// `test_len` (0, 0, 1, 2, 255, 256, 257), the 384 bytes of the `.bss`
/// `expected_str` and the `.bss` `user_ptr`, at the offset 3488 the global
/// `xdp_near_frag_end_offset` answers (`__PAGE_SIZE` 4096 minus the
/// headroom 256, the 320 bytes of `struct skb_shared_info` and 32).
/// `prog_tests/dynptr.c` states `ASSERT_OK(err, "dynptr_success__load")`
/// for each row: the kernel loads the eighteen programs.
const _: () = {
    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[inline(always)]
    fn at(i: i32) -> isize {
        isize::try_from(i).unwrap_or(isize::MAX)
    }

    #[inline(always)]
    fn bpf_memcmp(a: *const u8, b: *const u8, size: u32) -> i32 {
        let mut ret = 0;
        bpf_for!(i in 0, size.cast_signed() => {
            let ai = low8(load8(a, at(i))).cast_signed();
            let bi = low8(load8(b, at(i))).cast_signed();
            if ai != bi {
                ret = if ai < bi { -1 } else { 1 };
                break;
            }
        });
        ret
    }

    #[inline(always)]
    fn int(value: i64) -> i32 {
        low32(value.cast_unsigned()).cast_signed()
    }

    #[inline(never)]
    fn test_dynptr_copy(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        err: &mut i32,
    ) -> u64 {
        let ringbuf = &RINGBUF;
        let data = *b"hello there, world!!\0";
        let mut buf = [0_u8; 32];
        let sz: u32 = 21;
        let mut src = MaybeUninit::<[u8; 16]>::uninit();
        let mut dst = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            u64::from(sz),
            0,
            src.as_mut_ptr().cast(),
        );
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            u64::from(sz),
            0,
            dst.as_mut_ptr().cast(),
        );
        *err = int(bpf_dynptr_write(
            src.as_ptr().cast(),
            0,
            data.as_ptr(),
            u64::from(sz),
            0,
        )
        .cast_signed());
        *err = or_else(*err, || {
            low32(bpf_dynptr_copy(
                dst.as_ptr().cast(),
                0,
                src.as_ptr().cast(),
                0,
                u64::from(sz),
            ))
            .cast_signed()
        });
        *err = or_else(*err, || {
            int(bpf_dynptr_read(
                buf.as_mut_ptr(),
                u64::from(sz),
                dst.as_ptr().cast(),
                0,
                0,
            )
            .cast_signed())
        });
        *err = or_else(*err, || bpf_memcmp(data.as_ptr(), buf.as_ptr(), sz));
        *err = or_else(*err, || {
            low32(bpf_dynptr_copy(
                dst.as_ptr().cast(),
                3,
                src.as_ptr().cast(),
                5,
                u64::from(sz - 5),
            ))
            .cast_signed()
        });
        *err = or_else(*err, || {
            int(bpf_dynptr_read(
                buf.as_mut_ptr(),
                u64::from(sz - 5),
                dst.as_ptr().cast(),
                3,
                0,
            )
            .cast_signed())
        });
        *err = or_else(*err, || {
            bpf_memcmp(data.as_ptr().wrapping_add(5), buf.as_ptr(), sz - 5)
        });
        bpf_ringbuf_discard_dynptr(src.as_mut_ptr().cast(), 0);
        bpf_ringbuf_discard_dynptr(dst.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn test_dynptr_copy_xdp(
        xdp: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        err: &mut i32,
    ) -> u64 {
        let ringbuf = &RINGBUF;
        let xdp = ptr::from_ref(xdp).cast::<u8>();
        let mut ptr_buf = MaybeUninit::<[u8; 16]>::uninit();
        let mut ptr_xdp = MaybeUninit::<[u8; 16]>::uninit();
        let data = *b"qwertyuiopasdfghjkl\0";
        let mut buf: [u8; 32];
        let len: u32 = 20;
        let chunks: i32 = 200;
        bpf_dynptr_from_xdp(xdp, 0, ptr_xdp.as_mut_ptr().cast());
        let xdp_data_size = low32(bpf_dynptr_size(ptr_xdp.as_ptr().cast()));
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            u64::from(len.wrapping_mul(chunks.cast_unsigned())),
            0,
            ptr_buf.as_mut_ptr().cast(),
        );
        'out: {
            let mut failed = false;
            bpf_for!(i in 0, chunks => {
                *err = int(bpf_dynptr_write(
                    ptr_buf.as_ptr().cast(),
                    u64::from(i.cast_unsigned().wrapping_mul(len)),
                    data.as_ptr(),
                    u64::from(len),
                    0,
                ).cast_signed());
                if *err != 0 {
                    failed = true;
                    break;
                }
            });
            if failed {
                break 'out;
            }
            *err = low32(bpf_dynptr_copy(
                ptr_xdp.as_ptr().cast(),
                0,
                ptr_buf.as_ptr().cast(),
                0,
                u64::from(len.wrapping_mul(chunks.cast_unsigned())),
            ))
            .cast_signed();
            if *err != 0 {
                break 'out;
            }
            bpf_for!(i in 0, chunks => {
                buf = [0; 32];
                *err = int(bpf_dynptr_read(
                    buf.as_mut_ptr(),
                    u64::from(len),
                    ptr_xdp.as_ptr().cast(),
                    u64::from(i.cast_unsigned().wrapping_mul(len)),
                    0,
                ).cast_signed());
                if *err != 0 || bpf_memcmp(data.as_ptr(), buf.as_ptr(), len) != 0 {
                    failed = true;
                    break;
                }
            });
            if failed {
                break 'out;
            }
            buf = [0; 32];
            bpf_for!(i in 0, chunks => {
                *err = int(bpf_dynptr_write(
                    ptr_buf.as_ptr().cast(),
                    u64::from(i.cast_unsigned().wrapping_mul(len)),
                    buf.as_ptr(),
                    u64::from(len),
                    0,
                ).cast_signed());
                if *err != 0 {
                    failed = true;
                    break;
                }
            });
            if failed {
                break 'out;
            }
            *err = low32(bpf_dynptr_copy(
                ptr_buf.as_ptr().cast(),
                0,
                ptr_xdp.as_ptr().cast(),
                0,
                u64::from(len.wrapping_mul(chunks.cast_unsigned())),
            ))
            .cast_signed();
            if *err != 0 {
                break 'out;
            }
            bpf_for!(i in 0, chunks => {
                buf = [0; 32];
                *err = int(bpf_dynptr_read(
                    buf.as_mut_ptr(),
                    u64::from(len),
                    ptr_buf.as_ptr().cast(),
                    u64::from(i.cast_unsigned().wrapping_mul(len)),
                    0,
                ).cast_signed());
                if *err != 0 || bpf_memcmp(data.as_ptr(), buf.as_ptr(), len) != 0 {
                    failed = true;
                    break;
                }
            });
            if failed {
                break 'out;
            }
            *err = low32(bpf_dynptr_copy(
                ptr_xdp.as_ptr().cast(),
                2,
                ptr_xdp.as_ptr().cast(),
                u64::from(len),
                u64::from(len.wrapping_mul((chunks - 1).cast_unsigned())),
            ))
            .cast_signed();
            if *err != 0 {
                break 'out;
            }
            bpf_for!(i in 0, chunks - 1 => {
                buf = [0; 32];
                *err = int(bpf_dynptr_read(
                    buf.as_mut_ptr(),
                    u64::from(len),
                    ptr_xdp.as_ptr().cast(),
                    u64::from(2_u32.wrapping_add(i.cast_unsigned().wrapping_mul(len))),
                    0,
                ).cast_signed());
                if *err != 0 || bpf_memcmp(data.as_ptr(), buf.as_ptr(), len) != 0 {
                    failed = true;
                    break;
                }
            });
            if failed {
                break 'out;
            }
            if low32(bpf_dynptr_copy(
                ptr_xdp.as_ptr().cast(),
                u64::from(xdp_data_size.wrapping_sub(3000)),
                ptr_xdp.as_ptr().cast(),
                0,
                u64::from(len.wrapping_mul(chunks.cast_unsigned())),
            ))
            .cast_signed()
                != -7
            {
                *err = 1;
            }
        }
        bpf_ringbuf_discard_dynptr(ptr_buf.as_mut_ptr().cast(), 0);
        1
    }

    #[inline(never)]
    fn test_dynptr_memset_zero(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        memset_zero_data: &mut [u8; 18],
        err: &mut i32,
    ) -> u64 {
        let data_sz: u32 = 18;
        let zeroes = [0_u8; 32];
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        *err = int(bpf_dynptr_from_mem(
            memset_zero_data.as_mut_ptr(),
            u64::from(data_sz),
            0,
            ptr.as_mut_ptr().cast(),
        )
        .cast_signed());
        *err = or_else(*err, || {
            low32(bpf_dynptr_memset(
                ptr.as_ptr().cast(),
                0,
                u64::from(data_sz),
                0,
            ))
            .cast_signed()
        });
        *err = or_else(*err, || {
            bpf_memcmp(zeroes.as_ptr(), memset_zero_data.as_ptr(), data_sz)
        });
        0
    }

    #[inline(never)]
    fn test_dynptr_memset_notzero(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        memset_notzero_data: &mut [u8; 23],
        err: &mut i32,
    ) -> u64 {
        let data_sz: u32 = 23;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut expected = MaybeUninit::<[u8; 32]>::uninit();
        let expected = expected.as_mut_ptr().cast::<u8>();
        let mut i: isize = 0;
        while i < 23 {
            store8(expected, i, 42);
            i += 1;
        }
        *err = int(bpf_dynptr_from_mem(
            memset_notzero_data.as_mut_ptr(),
            u64::from(data_sz),
            0,
            ptr.as_mut_ptr().cast(),
        )
        .cast_signed());
        *err = or_else(*err, || {
            low32(bpf_dynptr_memset(
                ptr.as_ptr().cast(),
                0,
                u64::from(data_sz),
                42,
            ))
            .cast_signed()
        });
        *err = or_else(*err, || {
            bpf_memcmp(expected, memset_notzero_data.as_ptr(), data_sz)
        });
        0
    }

    #[inline(never)]
    fn test_dynptr_memset_zero_offset(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        memset_zero_offset_data: &mut [u8; 28],
        err: &mut i32,
    ) -> u64 {
        let expected = *b"data to \0\0\0\0eroed partially\0";
        let data_sz: u32 = 28;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        *err = int(bpf_dynptr_from_mem(
            memset_zero_offset_data.as_mut_ptr(),
            u64::from(data_sz),
            0,
            ptr.as_mut_ptr().cast(),
        )
        .cast_signed());
        *err = or_else(*err, || {
            low32(bpf_dynptr_memset(ptr.as_ptr().cast(), 8, 4, 0)).cast_signed()
        });
        *err = or_else(*err, || {
            bpf_memcmp(
                expected.as_ptr(),
                memset_zero_offset_data.as_ptr(),
                data_sz,
            )
        });
        0
    }

    #[inline(never)]
    fn test_dynptr_memset_zero_adjusted(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        memset_zero_adjusted_data: &mut [u8; 28],
        err: &mut i32,
    ) -> u64 {
        let expected = *b"data\0\0\0\0be zeroed partially\0";
        let data_sz: u32 = 28;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        *err = int(bpf_dynptr_from_mem(
            memset_zero_adjusted_data.as_mut_ptr(),
            u64::from(data_sz),
            0,
            ptr.as_mut_ptr().cast(),
        )
        .cast_signed());
        *err = or_else(*err, || {
            low32(bpf_dynptr_adjust(ptr.as_mut_ptr().cast(), 4, 8))
                .cast_signed()
        });
        *err = or_else(*err, || {
            low32(bpf_dynptr_memset(
                ptr.as_ptr().cast(),
                0,
                bpf_dynptr_size(ptr.as_ptr().cast()),
                0,
            ))
            .cast_signed()
        });
        *err = or_else(*err, || {
            bpf_memcmp(
                expected.as_ptr(),
                memset_zero_adjusted_data.as_ptr(),
                data_sz,
            )
        });
        0
    }

    #[inline(never)]
    fn test_dynptr_memset_overflow(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        memset_overflow_data: &mut [u8; 21],
        err: &mut i32,
    ) -> u64 {
        let data_sz: u32 = 21;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        *err = int(bpf_dynptr_from_mem(
            memset_overflow_data.as_mut_ptr(),
            u64::from(data_sz),
            0,
            ptr.as_mut_ptr().cast(),
        )
        .cast_signed());
        let ret = low32(bpf_dynptr_memset(
            ptr.as_ptr().cast(),
            0,
            u64::from(data_sz + 1),
            0,
        ))
        .cast_signed();
        if ret != -7 {
            *err = 1;
        }
        0
    }

    #[inline(never)]
    fn test_dynptr_memset_overflow_offset(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        memset_overflow_data: &mut [u8; 21],
        err: &mut i32,
    ) -> u64 {
        let data_sz: u32 = 21;
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        *err = int(bpf_dynptr_from_mem(
            memset_overflow_data.as_mut_ptr(),
            u64::from(data_sz),
            0,
            ptr.as_mut_ptr().cast(),
        )
        .cast_signed());
        let ret = low32(bpf_dynptr_memset(
            ptr.as_ptr().cast(),
            1,
            u64::from(data_sz),
            0,
        ))
        .cast_signed();
        if ret != -7 {
            *err = 1;
        }
        0
    }

    #[inline(never)]
    fn test_dynptr_memset_readonly(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
        err: &mut i32,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        *err = low32(bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast()))
            .cast_signed();
        let ret = low32(bpf_dynptr_memset(
            ptr.as_ptr().cast(),
            0,
            bpf_dynptr_size(ptr.as_ptr().cast()),
            0,
        ))
        .cast_signed();
        if ret != -22 {
            *err = 1;
        }
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn test_dynptr_memset_xdp_chunks(
        xdp: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        err: &mut i32,
    ) -> u64 {
        let xdp = ptr::from_ref(xdp).cast::<u8>();
        let max_chunks: i32 = 200;
        let mut ptr_xdp = MaybeUninit::<[u8; 16]>::uninit();
        let expected_buf = [42_u8; 32];
        let mut buf = MaybeUninit::<[u8; 32]>::uninit();
        bpf_dynptr_from_xdp(xdp, 0, ptr_xdp.as_mut_ptr().cast());
        let data_sz = low32(bpf_dynptr_size(ptr_xdp.as_ptr().cast()));
        'out: {
            *err = low32(bpf_dynptr_memset(
                ptr_xdp.as_ptr().cast(),
                0,
                u64::from(data_sz),
                42,
            ))
            .cast_signed();
            if *err != 0 {
                if data_sz >= 65536 {
                    *err = 0;
                }
                break 'out;
            }
            bpf_for!(i in 0, max_chunks => {
                let offset = i.cast_unsigned().wrapping_mul(32);
                if offset >= data_sz {
                    break;
                }
                let chunk_sz = 32_u32.min(data_sz - offset);
                *err = int(bpf_dynptr_read(
                    buf.as_mut_ptr().cast(),
                    u64::from(chunk_sz),
                    ptr_xdp.as_ptr().cast(),
                    u64::from(offset),
                    0,
                ).cast_signed());
                if *err != 0 {
                    break;
                }
                *err = bpf_memcmp(buf.as_ptr().cast(), expected_buf.as_ptr(), 32);
                if *err != 0 {
                    break;
                }
            });
        }
        1
    }

    #[inline(never)]
    fn xdp_near_frag_end_offset() -> u32 {
        global();
        let headroom: u32 = 256;
        let max_frag_size: u32 = 4096 - headroom - 320;
        max_frag_size - 32
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro test_dynptr_probe($ptr:expr, $read:expr, $ringbuf:ident, $test_len:ident, $expected_str:ident, $pid_tgid:ident, $pid:ident, $err:ident) {{
        let mut buf = MaybeUninit::<[u8; 384]>::uninit();
        let mut ptr_buf = MaybeUninit::<[u8; 16]>::uninit();
        if $pid_tgid >> 32 == i64::from(*$pid).cast_unsigned() {
            *$err = int(bpf_ringbuf_reserve_dynptr($ringbuf, 384, 0, ptr_buf.as_mut_ptr().cast()).cast_signed());
            bpf_for!(i in 0, 7 => {
                let len = $test_len[offset(i64::from(i).cast_unsigned())];
                *$err = or_else(*$err, || low32($read(ptr_buf.as_ptr().cast(), 0, u64::from(len), $ptr)).cast_signed());
                if len > 384 {
                    break;
                }
                *$err = or_else(*$err, || {
                    int(bpf_dynptr_read(buf.as_mut_ptr().cast(), u64::from(len), ptr_buf.as_ptr().cast(), 0, 0).cast_signed())
                });
                if *$err != 0 || bpf_memcmp($expected_str.as_ptr(), buf.as_ptr().cast(), len) != 0 {
                    *$err = 1;
                }
                buf = MaybeUninit::new([0; 384]);
                *$err = or_else(*$err, || {
                    int(bpf_dynptr_write(ptr_buf.as_ptr().cast(), 0, buf.as_ptr().cast(), u64::from(len), 0).cast_signed())
                });
            });
            bpf_ringbuf_discard_dynptr(ptr_buf.as_mut_ptr().cast(), 0);
        }
    }}

    #[rustc_macro_transparency = "semiopaque"]
    macro test_dynptr_probe_str($ptr:expr, $read:expr, $ringbuf:ident, $test_len:ident, $expected_str:ident, $pid_tgid:ident, $pid:ident, $err:ident) {{
        let mut buf = MaybeUninit::<[u8; 384]>::uninit();
        let mut ptr_buf = MaybeUninit::<[u8; 16]>::uninit();
        if $pid_tgid >> 32 == i64::from(*$pid).cast_unsigned() {
            bpf_ringbuf_reserve_dynptr($ringbuf, 384, 0, ptr_buf.as_mut_ptr().cast());
            bpf_for!(i in 0, 7 => {
                let len = $test_len[offset(i64::from(i).cast_unsigned())];
                let cnt = low32($read(ptr_buf.as_ptr().cast(), 0, u64::from(len), $ptr));
                if cnt != len {
                    *$err = 1;
                }
                if len > 384 {
                    continue;
                }
                *$err = or_else(*$err, || {
                    int(bpf_dynptr_read(buf.as_mut_ptr().cast(), u64::from(len), ptr_buf.as_ptr().cast(), 0, 0).cast_signed())
                });
                if len == 0 {
                    continue;
                }
                if *$err != 0
                    || bpf_memcmp($expected_str.as_ptr(), buf.as_ptr().cast(), len - 1) != 0
                    || load8(buf.as_ptr().cast(), offset(u64::from(len - 1)).cast_signed()) != 0
                {
                    *$err = 1;
                }
            });
            bpf_ringbuf_discard_dynptr(ptr_buf.as_mut_ptr().cast(), 0);
        }
    }}

    #[rustc_macro_transparency = "semiopaque"]
    macro test_dynptr_probe_xdp($xdp:ident, $ptr:expr, $read:expr, $test_len:ident, $expected_str:ident, $pid_tgid:ident, $pid:ident, $err:ident) {{
        let mut ptr_xdp = MaybeUninit::<[u8; 16]>::uninit();
        let mut buf = MaybeUninit::<[u8; 384]>::uninit();
        if $pid_tgid >> 32 == i64::from(*$pid).cast_unsigned() {
            let off = xdp_near_frag_end_offset();
            *$err = low32(bpf_dynptr_from_xdp($xdp, 0, ptr_xdp.as_mut_ptr().cast())).cast_signed();
            bpf_for!(i in 0, 7 => {
                let len = $test_len[offset(i64::from(i).cast_unsigned())];
                *$err = or_else(*$err, || low32($read(ptr_xdp.as_ptr().cast(), u64::from(off), u64::from(len), $ptr)).cast_signed());
                if len > 384 {
                    continue;
                }
                *$err = or_else(*$err, || {
                    int(bpf_dynptr_read(buf.as_mut_ptr().cast(), u64::from(len), ptr_xdp.as_ptr().cast(), u64::from(off), 0).cast_signed())
                });
                if *$err != 0 || bpf_memcmp($expected_str.as_ptr(), buf.as_ptr().cast(), len) != 0 {
                    *$err = 1;
                }
                buf = MaybeUninit::new([0; 384]);
                *$err = or_else(*$err, || {
                    int(bpf_dynptr_write(ptr_xdp.as_ptr().cast(), u64::from(off), buf.as_ptr().cast(), u64::from(len), 0).cast_signed())
                });
            });
        }
    }}

    #[rustc_macro_transparency = "semiopaque"]
    macro test_dynptr_probe_str_xdp($xdp:ident, $ptr:expr, $read:expr, $test_len:ident, $expected_str:ident, $pid_tgid:ident, $pid:ident, $err:ident) {{
        let mut ptr_xdp = MaybeUninit::<[u8; 16]>::uninit();
        let mut buf = MaybeUninit::<[u8; 384]>::uninit();
        if $pid_tgid >> 32 == i64::from(*$pid).cast_unsigned() {
            let off = xdp_near_frag_end_offset();
            *$err = low32(bpf_dynptr_from_xdp($xdp, 0, ptr_xdp.as_mut_ptr().cast())).cast_signed();
            if *$err == 0 {
                bpf_for!(i in 0, 7 => {
                    let len = $test_len[offset(i64::from(i).cast_unsigned())];
                    let cnt = low32($read(ptr_xdp.as_ptr().cast(), u64::from(off), u64::from(len), $ptr));
                    if cnt != len {
                        *$err = 1;
                    }
                    if len > 384 {
                        continue;
                    }
                    *$err = or_else(*$err, || {
                        int(bpf_dynptr_read(buf.as_mut_ptr().cast(), u64::from(len), ptr_xdp.as_ptr().cast(), u64::from(off), 0).cast_signed())
                    });
                    if len == 0 {
                        continue;
                    }
                    if *$err != 0
                        || bpf_memcmp($expected_str.as_ptr(), buf.as_ptr().cast(), len - 1) != 0
                        || load8(buf.as_ptr().cast(), offset(u64::from(len - 1)).cast_signed()) != 0
                    {
                        *$err = 1;
                    }
                    buf = MaybeUninit::new([0; 384]);
                    *$err = or_else(*$err, || {
                        int(bpf_dynptr_write(ptr_xdp.as_ptr().cast(), u64::from(off), buf.as_ptr().cast(), u64::from(len), 0).cast_signed())
                    });
                });
            }
        }
    }}

    #[inline(always)]
    fn bpf_copy_data_from_user_task(
        dptr: *const u8,
        off: u64,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> u64 {
        let task = bpf_get_current_task_btf();
        bpf_copy_from_user_task_dynptr(dptr, off, size, unsafe_ptr, task)
    }

    #[inline(always)]
    fn bpf_copy_data_from_user_task_str(
        dptr: *const u8,
        off: u64,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> u64 {
        let task = bpf_get_current_task_btf();
        bpf_copy_from_user_task_str_dynptr(dptr, off, size, unsafe_ptr, task)
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro probes($(
        $name:ident($probe:ident, $probe_xdp:ident, $read:ident, $source:ident, $xdp_ret:literal);
    )+) {
        $(
            #[inline(never)]
            #[allow(clippy::too_many_arguments)]
            fn $name(
                xdp: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
                test_len: &[u32; 7],
                expected_str: &[u8; 384],
                user_ptr: &u64,
                pid_tgid: u64,
                pid: &i32,
                err: &mut i32,
            ) -> u64 {
                let xdp = ptr::from_ref(xdp).cast::<u8>();
                let ringbuf = &raw const RINGBUF;
                let user_ptr: *const u8 = ptr::with_exposed_provenance(offset(*user_ptr));
                let source = $source!(user_ptr, expected_str);
                $probe!(source, $read, ringbuf, test_len, expected_str, pid_tgid, pid, err);
                if *err == 0 {
                    $probe_xdp!(xdp, source, $read, test_len, expected_str, pid_tgid, pid, err);
                }
                $xdp_ret
            }
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro user($user_ptr:ident, $expected_str:ident) {
        $user_ptr
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro kernel($user_ptr:ident, $expected_str:ident) {{
        let _ = $user_ptr;
        $expected_str.as_ptr()
    }}

    probes! {
        test_probe_read_user_dynptr(
            test_dynptr_probe, test_dynptr_probe_xdp, bpf_probe_read_user_dynptr, user, 2
        );
        test_probe_read_kernel_dynptr(
            test_dynptr_probe, test_dynptr_probe_xdp, bpf_probe_read_kernel_dynptr, kernel, 2
        );
        test_probe_read_user_str_dynptr(
            test_dynptr_probe_str, test_dynptr_probe_str_xdp, bpf_probe_read_user_str_dynptr,
            user, 2
        );
        test_probe_read_kernel_str_dynptr(
            test_dynptr_probe_str, test_dynptr_probe_str_xdp, bpf_probe_read_kernel_str_dynptr,
            kernel, 2
        );
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro copies($($name:ident($probe:ident, $read:ident);)+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
                test_len: &[u32; 7],
                expected_str: &[u8; 384],
                user_ptr: &u64,
                pid_tgid: u64,
                pid: &i32,
                err: &mut i32,
            ) -> u64 {
                sleepable();
                let ringbuf = &raw const RINGBUF;
                let user_ptr: *const u8 = ptr::with_exposed_provenance(offset(*user_ptr));
                $probe!(user_ptr, $read, ringbuf, test_len, expected_str, pid_tgid, pid, err);
                0
            }
        )+
    }

    copies! {
        test_copy_from_user_dynptr(test_dynptr_probe, bpf_copy_from_user_dynptr);
        test_copy_from_user_str_dynptr(test_dynptr_probe_str, bpf_copy_from_user_str_dynptr);
        test_copy_from_user_task_dynptr(test_dynptr_probe, bpf_copy_data_from_user_task);
        test_copy_from_user_task_str_dynptr(
            test_dynptr_probe_str,
            bpf_copy_data_from_user_task_str
        );
    }

    pending!(
        test_dynptr_copy,
        test_dynptr_copy_xdp,
        test_dynptr_memset_zero,
        test_dynptr_memset_notzero,
        test_dynptr_memset_zero_offset,
        test_dynptr_memset_zero_adjusted,
        test_dynptr_memset_overflow,
        test_dynptr_memset_overflow_offset,
        test_dynptr_memset_readonly,
        test_dynptr_memset_xdp_chunks,
        test_probe_read_user_dynptr,
        test_probe_read_kernel_dynptr,
        test_probe_read_user_str_dynptr,
        test_probe_read_kernel_str_dynptr,
        test_copy_from_user_dynptr,
        test_copy_from_user_str_dynptr,
        test_copy_from_user_task_dynptr,
        test_copy_from_user_task_str_dynptr,
        => [LinuxSafe, XDP]
    );
};

/// `progs/user_ringbuf_success.c:19` to `:212` with
/// `progs/test_user_ringbuf.h` (`struct sample`: `pid` 0, `seq` 4, `value`
/// 8, `comm` 16; `struct test_msg`: `msg_op` 0, `operand_64` and
/// `operand_32` 8; `TEST_OP_64` 4, `TEST_OP_32` 2, the four operations
/// `TEST_MSG_OP_INC64` to `TEST_MSG_OP_MUL32`), the `fentry` programs over
/// `user_ringbuf` and `kernel_ringbuf` and the `.bss` globals `pid`, `err`,
/// `read`, `kern_mutated`, `user_mutated` and `expected_user_mutated`:
/// `test_user_ringbuf` drains the user ring buffer through `record_sample`,
/// which reads every other sample with `bpf_dynptr_read` and the others
/// through `bpf_dynptr_data` (the static `num_calls` counting the calls), and
/// adds 1 to `read`; `test_user_ringbuf_protocol` drains it through
/// `read_protocol_msg`, which applies each message to `kern_mutated`, then
/// publishes eight messages into `kernel_ringbuf` with `bpf_loop` where
/// `expected_user_mutated` equals `user_mutated`; and
/// `test_user_ringbuf_epoll` drains it through `do_nothing_cb`. The globals
/// the callbacks reach read as `static mut` items of the block.
/// `prog_tests/user_ringbuf.c` sets `max_entries` of both ring buffers to
/// `c_ringbuf_size`, one 4096-byte page (`getpagesize()`), through
/// `bpf_map__set_max_entries` and states `ASSERT_OK(err, "skel_load")` on
/// `user_ringbuf_success__load`: the kernel loads the three programs.
const _: () = {
    static USER_RINGBUF: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_USER_RINGBUF, 0, 0, 4096, 0);

    static mut ERR: i32 = 0;
    static mut READ: i32 = 0;
    static mut KERN_MUTATED: u64 = 0;
    static mut EXPECTED_USER_MUTATED: u64 = 0;
    static mut NUM_CALLS: i32 = 0;
    static KERNEL_RINGBUF: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[inline(always)]
    fn set_err(value: i32) {
        // SAFETY: the program runs on one CPU at a time.
        unsafe { *(&raw mut ERR) = value };
    }

    #[inline(always)]
    fn add_read() {
        // SAFETY: `READ` names the 4-byte `.bss` global `read`.
        unsafe { core::sync::atomic::AtomicI32::from_ptr(&raw mut READ) }
            .fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    }

    #[inline(never)]
    fn is_test_process(pid_tgid: u64, pid: &i32) -> i32 {
        let cur_pid = low32(pid_tgid >> 32).cast_signed();
        i32::from(cur_pid == *pid)
    }

    extern "C" fn record_sample(dynptr: *const u8, _context: *mut u8) -> i64 {
        let mut stack_sample = MaybeUninit::<[u8; 32]>::uninit();
        // SAFETY: the program runs on one CPU at a time.
        let num_calls = unsafe { *(&raw const NUM_CALLS) };
        // SAFETY: the program runs on one CPU at a time.
        unsafe { *(&raw mut NUM_CALLS) = num_calls.wrapping_add(1) };
        if num_calls % 2 == 0 {
            let status = bpf_dynptr_read(
                stack_sample.as_mut_ptr().cast(),
                32,
                dynptr,
                0,
                0,
            )
            .cast_signed();
            if status != 0 {
                let _status = status;
                bpf_trace_printk(
                    b"bpf_dynptr_read() failed: %d\n\0".as_ptr(),
                    30,
                );
                set_err(1);
                return 1;
            }
        } else {
            let sample = bpf_dynptr_data(dynptr, 0, 32);
            if sample.is_null() {
                bpf_trace_printk(
                    b"Unexpectedly failed to get sample\n\0".as_ptr(),
                    35,
                );
                set_err(2);
                return 1;
            }
            let stack_sample = stack_sample.as_mut_ptr().cast::<u8>();
            store64(stack_sample, 0, load64(sample, 0));
            store64(stack_sample, 8, load64(sample, 8));
            store64(stack_sample, 16, load64(sample, 16));
            store64(stack_sample, 24, load64(sample, 24));
        }
        add_read();
        0
    }

    #[inline(never)]
    fn handle_sample_msg(msg: *const u8) {
        // SAFETY: the program runs on one CPU at a time.
        let kern_mutated = unsafe { &mut *(&raw mut KERN_MUTATED) };
        match low32(load32(msg, 0)) {
            0 => *kern_mutated = kern_mutated.wrapping_add(load64(msg, 8)),
            1 => {
                *kern_mutated = kern_mutated.wrapping_add(sext(load32(msg, 8)));
            }
            2 => *kern_mutated = kern_mutated.wrapping_mul(load64(msg, 8)),
            3 => {
                *kern_mutated = kern_mutated.wrapping_mul(sext(load32(msg, 8)));
            }
            _ => {
                bpf_trace_printk(b"Unrecognized op %d\n\0".as_ptr(), 20);
                set_err(2);
            }
        }
    }

    #[inline(always)]
    fn sext(value: u64) -> u64 {
        i64::from(low32(value).cast_signed()).cast_unsigned()
    }

    extern "C" fn read_protocol_msg(
        dynptr: *const u8,
        _context: *mut u8,
    ) -> i64 {
        let msg = bpf_dynptr_data(dynptr, 0, 16);
        if msg.is_null() {
            set_err(1);
            bpf_trace_printk(
                b"Unexpectedly failed to get msg\n\0".as_ptr(),
                32,
            );
            return 0;
        }
        handle_sample_msg(msg);
        0
    }

    extern "C" fn publish_next_kern_msg(index: u64, _context: *mut u8) -> i64 {
        let operand_64: i32 = 4;
        let operand_32: i32 = 2;
        // SAFETY: the program runs on one CPU at a time.
        let expected = unsafe { &mut *(&raw mut EXPECTED_USER_MUTATED) };
        let msg = bpf_ringbuf_reserve(&raw const KERNEL_RINGBUF, 16, 0);
        if msg.is_null() {
            set_err(4);
            return 1;
        }
        match low32(index) % 4 {
            0 => {
                store64(msg, 8, i64::from(operand_64).cast_unsigned());
                store32(msg, 0, 0);
                *expected = expected
                    .wrapping_add(i64::from(operand_64).cast_unsigned());
            }
            1 => {
                store32(msg, 8, u64::from(operand_32.cast_unsigned()));
                store32(msg, 0, 1);
                *expected = expected
                    .wrapping_add(i64::from(operand_32).cast_unsigned());
            }
            2 => {
                store64(msg, 8, i64::from(operand_64).cast_unsigned());
                store32(msg, 0, 2);
                *expected = expected
                    .wrapping_mul(i64::from(operand_64).cast_unsigned());
            }
            3 => {
                store32(msg, 8, u64::from(operand_32.cast_unsigned()));
                store32(msg, 0, 3);
                *expected = expected
                    .wrapping_mul(i64::from(operand_32).cast_unsigned());
            }
            _ => {
                bpf_ringbuf_discard(msg, 0);
                set_err(5);
                return 1;
            }
        }
        bpf_ringbuf_submit(msg, 0);
        0
    }

    #[inline(never)]
    fn publish_kern_messages(user_mutated: &u64) {
        // SAFETY: the program runs on one CPU at a time.
        if unsafe { *(&raw const EXPECTED_USER_MUTATED) } != *user_mutated {
            bpf_trace_printk(b"%lu != %lu\n\0".as_ptr(), 12);
            set_err(3);
            return;
        }
        bpf_loop(8, publish_next_kern_msg, ptr::null_mut(), 0);
    }

    #[inline(never)]
    fn test_user_ringbuf_protocol(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid_tgid: u64,
        pid: &i32,
        user_mutated: &u64,
    ) -> u64 {
        let user_ringbuf = &raw const USER_RINGBUF;
        if is_test_process(pid_tgid, pid) == 0 {
            return 0;
        }
        let status = bpf_user_ringbuf_drain(
            user_ringbuf,
            read_protocol_msg,
            ptr::null_mut(),
            0,
        )
        .cast_signed();
        if status < 0 {
            bpf_trace_printk(b"Drain returned: %ld\n\0".as_ptr(), 21);
            set_err(1);
            return 0;
        }
        publish_kern_messages(user_mutated);
        0
    }

    #[inline(never)]
    fn test_user_ringbuf(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid_tgid: u64,
        pid: &i32,
    ) -> u64 {
        let user_ringbuf = &raw const USER_RINGBUF;
        if is_test_process(pid_tgid, pid) == 0 {
            return 0;
        }
        let status = bpf_user_ringbuf_drain(
            user_ringbuf,
            record_sample,
            ptr::null_mut(),
            0,
        )
        .cast_signed();
        set_err(low32(status.cast_unsigned()).cast_signed());
        0
    }

    extern "C" fn do_nothing_cb(_dynptr: *const u8, _context: *mut u8) -> i64 {
        add_read();
        0
    }

    #[inline(never)]
    fn test_user_ringbuf_epoll(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid_tgid: u64,
        pid: &i32,
    ) -> u64 {
        let user_ringbuf = &raw const USER_RINGBUF;
        if is_test_process(pid_tgid, pid) == 0 {
            return 0;
        }
        let num_samples = bpf_user_ringbuf_drain(
            user_ringbuf,
            do_nothing_cb,
            ptr::null_mut(),
            0,
        )
        .cast_signed();
        if num_samples <= 0 {
            set_err(1);
        }
        0
    }

    pending!(
        test_user_ringbuf_protocol,
        test_user_ringbuf,
        test_user_ringbuf_epoll,
        => [LinuxSafe, XDP]
    );
};

/// `progs/file_reader.c:13` to `:145`, the `lsm/file_open` programs
/// `prog_tests/file_reader.c` loads one at a time through
/// `bpf_program__set_autoload`, over `arrmap` (one 16-byte `struct elem`:
/// `file` 0, `tw` 8) and the `.bss` buffers `user_buf` and `tmp_buf`
/// (256000 bytes each) and globals `pid`, `err` and `run_success`:
/// `on_open_expect_fault` reads 256000 bytes at 256000 of a file dynptr of
/// `bpf_get_task_exe_file(current)` into `tmp_buf`, counting `-EFAULT`
/// (-14) or 0 as success; and `on_open_validate_file_read` schedules
/// `task_work_callback` with `bpf_task_work_schedule_signal` on the `tw`
/// of `arrmap`, which reads the executable through the static
/// `validate_file_read` and `verify_dynptr_read` (the dynptr read into
/// `tmp_buf` compared with `user_buf` byte by byte through `bpf_for`) at the
/// offsets 0, 1, 255999 and 4097 and past `bpf_dynptr_adjust`. The globals
/// the callback reaches read as `static mut` items of the block. The
/// subtests `on_open_expect_fault` and `on_open_validate_file_read` state
/// `ASSERT_OK(err, "file_reader__load")`: the kernel loads both programs.
const _: () = {
    /// `struct elem` (`progs/file_reader.c`, 16 bytes): `file` 0, `tw` 8.
    #[repr(C)]
    struct Elem {
        file: u64,
        tw: BpfTaskWork,
    }

    static ARRMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<Elem>();

    static mut USER_BUF: [u8; 256_000] = [0; 256_000];
    static mut TMP_BUF: [u8; 256_000] = [0; 256_000];
    static mut ERR: i32 = 0;
    static mut RUN_SUCCESS: i32 = 0;

    #[inline(never)]
    fn on_open_expect_fault(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileOpen,
        >,
        pid_tgid: u64,
        pid: &i32,
        tmp_buf: &mut [u8; 256_000],
        err: &mut i32,
        run_success: &mut i32,
    ) -> u64 {
        let mut dynptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut local_err: i32 = 1;
        let user_buf_sz: u32 = 256_000;
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return bounded(0, -4095, 0);
        }
        let Some(file) = bpf_get_task_exe_file(bpf_get_current_task_btf())
        else {
            return bounded(0, -4095, 0);
        };
        'out: {
            if low32(bpf_dynptr_from_file(&file, 0, dynptr.as_mut_ptr().cast()))
                .cast_signed()
                != 0
            {
                break 'out;
            }
            local_err = low32(
                bpf_dynptr_read(
                    tmp_buf.as_mut_ptr(),
                    u64::from(user_buf_sz),
                    dynptr.as_ptr().cast(),
                    u64::from(user_buf_sz),
                    0,
                )
                .cast_signed()
                .cast_unsigned(),
            )
            .cast_signed();
            if local_err == -14 || local_err == 0 {
                local_err = 0;
                *run_success = 1;
            }
        }
        bpf_dynptr_file_discard(dynptr.as_mut_ptr().cast());
        if local_err != 0 {
            *err = local_err;
        }
        bpf_put_file(file);
        bounded(0, -4095, 0)
    }

    #[inline(never)]
    fn verify_dynptr_read(
        ptr: *const u8,
        off: u32,
        user_buf: *const u8,
        len: u32,
    ) -> i32 {
        let tmp_buf = (&raw mut TMP_BUF).cast::<u8>();
        if bpf_dynptr_read(tmp_buf, u64::from(len), ptr, u64::from(off), 0)
            .cast_signed()
            != 0
        {
            return 1;
        }
        let mut ret = 0;
        bpf_for!(i in 0, len.cast_signed() => {
            let i = isize::try_from(i).unwrap_or(isize::MAX);
            if load8(tmp_buf, i) != load8(user_buf, i) {
                ret = 1;
                break;
            }
        });
        ret
    }

    #[inline(never)]
    fn validate_file_read(file: &kernel::File) -> i32 {
        let mut dynptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut loc_err: i32 = 1;
        let user_buf_sz: u32 = 256_000;
        let user_buf = (&raw const USER_BUF).cast::<u8>();
        let ptr = dynptr.as_ptr().cast::<u8>();
        'cleanup: {
            if low32(bpf_dynptr_from_file(file, 0, dynptr.as_mut_ptr().cast()))
                .cast_signed()
                != 0
            {
                break 'cleanup;
            }
            loc_err = verify_dynptr_read(ptr, 0, user_buf, user_buf_sz);
            let off: i32 = 1;
            loc_err = or_else(loc_err, || {
                verify_dynptr_read(
                    ptr,
                    off.cast_unsigned(),
                    user_buf.wrapping_add(1),
                    user_buf_sz - off.cast_unsigned(),
                )
            });
            let off = (user_buf_sz - 1).cast_signed();
            loc_err = or_else(loc_err, || {
                verify_dynptr_read(
                    ptr,
                    off.cast_unsigned(),
                    user_buf.wrapping_add(255_999),
                    user_buf_sz - off.cast_unsigned(),
                )
            });
            let off: i32 = 4097;
            loc_err = or_else(loc_err, || {
                verify_dynptr_read(
                    ptr,
                    off.cast_unsigned(),
                    user_buf.wrapping_add(4097),
                    100,
                )
            });
            loc_err = or_else(loc_err, || {
                low32(bpf_dynptr_adjust(
                    dynptr.as_mut_ptr().cast(),
                    i64::from(off).cast_unsigned(),
                    i64::from(off + 1).cast_unsigned(),
                ))
                .cast_signed()
            });
            loc_err = or_else(loc_err, || {
                verify_dynptr_read(ptr, 0, user_buf.wrapping_add(4097), 1)
            });
            loc_err = or_else(loc_err, || {
                i32::from(
                    verify_dynptr_read(ptr, 0, user_buf.wrapping_add(4097), 2)
                        == 0,
                )
            });
            loc_err = or_else(loc_err, || {
                i32::from(
                    verify_dynptr_read(ptr, 1, user_buf.wrapping_add(4097), 1)
                        == 0,
                )
            });
        }
        bpf_dynptr_file_discard(dynptr.as_mut_ptr().cast());
        loc_err
    }

    extern "C" fn task_work_callback(
        _map: *const BpfMap,
        _key: *mut u8,
        _value: *mut u8,
    ) -> i32 {
        let task = bpf_get_current_task_btf();
        let Some(file) = bpf_get_task_exe_file(task) else {
            return 0;
        };
        let err = validate_file_read(&file);
        // SAFETY: the program runs on one CPU at a time.
        unsafe { *(&raw mut ERR) = err };
        if err == 0 {
            // SAFETY: the program runs on one CPU at a time.
            unsafe { *(&raw mut RUN_SUCCESS) = 1 };
        }
        bpf_put_file(file);
        0
    }

    #[inline(never)]
    fn on_open_validate_file_read(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::FileOpen,
        >,
        work: Option<&mut [u8; 16]>,
        pid_tgid: u64,
        pid: &i32,
        err: &mut i32,
    ) -> u64 {
        let arrmap = &raw const ARRMAP;
        let task = bpf_get_current_task_btf();
        let _key: i32 = 0;
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return bounded(0, -4095, 0);
        }
        let Some(work) = work else {
            *err = 1;
            return bounded(0, -4095, 0);
        };
        bpf_task_work_schedule_signal(
            task,
            work.as_mut_ptr().wrapping_add(8),
            arrmap,
            task_work_callback,
        );
        bounded(0, -4095, 0)
    }

    pending!(
        on_open_expect_fault,
        on_open_validate_file_read,
        => [LinuxSafe, XDP]
    );
};
