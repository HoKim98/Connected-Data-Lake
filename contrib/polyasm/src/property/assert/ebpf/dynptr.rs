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
fn get_map_val_dynptr(array_map3: *const u8, val: &i32, ptr: *mut u8) -> i32 {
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
    static RINGBUF: u8 = 0;
    static mut VAL: i32 = 0;

    #[inline(never)]
    fn ringbuf_missing_release1(ringbuf: *const u8, val: &i32) -> u64 {
        let mut ptr = [0_u8; 16];
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            (*val).cast_unsigned(),
            0,
            ptr.as_mut_ptr(),
        );
        0
    }

    #[inline(never)]
    fn ringbuf_missing_release2(ringbuf: *const u8) -> u64 {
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
            size,
            0,
            ptr.as_mut_ptr().cast(),
        );
        0
    }

    #[inline(never)]
    fn ringbuf_missing_release_callback() -> u64 {
        bpf_loop(10, missing_release_callback_fn, ptr::null_mut(), 0);
        0
    }

    #[inline(never)]
    fn ringbuf_release_uninit_dynptr() -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_submit_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn use_after_invalid(ringbuf: *const u8) -> u64 {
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
    fn ringbuf_invalid_api(ringbuf: *const u8) -> u64 {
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
    #[inline(never)]
    fn add_dynptr_to_map1(
        ringbuf: *const u8,
        array_map1: *const u8,
        val: &i32,
    ) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let key: i32 = 0;
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            (*val).cast_unsigned(),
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
        ringbuf: *const u8,
        array_map2: *const u8,
        val: &i32,
    ) -> u64 {
        let mut x = MaybeUninit::<[u8; 24]>::uninit();
        let key: i32 = 0;
        let x_ptr = x.as_mut_ptr().cast::<u8>().wrapping_add(8);
        bpf_ringbuf_reserve_dynptr(ringbuf, (*val).cast_unsigned(), 0, x_ptr);
        let _r1 = array_map2;
        let _r2 = ptr::from_ref(&key);
        ended();
        bpf_ringbuf_submit_dynptr(x_ptr, 0);
        0
    }

    #[inline(never)]
    fn data_slice_out_of_bounds_ringbuf(
        ringbuf: *const u8,
        val: &mut i32,
    ) -> u64 {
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
    fn data_slice_out_of_bounds_skb(skb: *const u8) -> u64 {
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
    fn data_slice_out_of_bounds_skb_meta(skb: *const u8) -> u64 {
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
        array_map3: *const u8,
        val: &mut i32,
    ) -> u64 {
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
    fn data_slice_use_after_release1(ringbuf: *const u8, val: &mut i32) -> u64 {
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
    fn data_slice_use_after_release2(ringbuf: *const u8) -> u64 {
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
    fn data_slice_missing_null_check1(ringbuf: *const u8) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 8, 0, ptr.as_mut_ptr().cast());
        let data = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 8);
        store8(data, 0, 3);
        bpf_ringbuf_submit_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn data_slice_missing_null_check2(ringbuf: *const u8) -> u64 {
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
    #[inline(never)]
    fn invalid_helper1(array_map3: *const u8, val: &i32) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        get_map_val_dynptr(array_map3, val, ptr.as_mut_ptr().cast());
        ended();
        0
    }

    #[inline(never)]
    fn invalid_helper2(array_map3: *const u8, val: &i32) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let _read_data = MaybeUninit::<[u8; 64]>::uninit();
        get_map_val_dynptr(array_map3, val, ptr.as_mut_ptr().cast());
        ended();
        0
    }

    #[inline(never)]
    fn invalid_write1(array_map3: *const u8, val: &i32) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let x: u8 = 0;
        get_map_val_dynptr(array_map3, val, ptr.as_mut_ptr().cast());
        store8(ptr.as_mut_ptr().cast(), 0, u64::from(x));
        let _data = bpf_dynptr_data(ptr.as_ptr().cast(), 0, 1);
        0
    }

    #[inline(never)]
    fn invalid_write2(ringbuf: *const u8) -> u64 {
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
    fn invalid_write3(ringbuf: *const u8, val: &i32) -> u64 {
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
    fn global(ringbuf: *const u8, global_dynptr: &mut [u8; 16]) -> u64 {
        let _r1 = ringbuf;
        let _r4 = global_dynptr.as_mut_ptr();
        ended();
        bpf_ringbuf_discard_dynptr(global_dynptr.as_mut_ptr(), 0);
        0
    }

    #[inline(never)]
    fn invalid_read1(ringbuf: *const u8, val: &mut i32) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 64, 0, ptr.as_mut_ptr().cast());
        *val = low32(ended()).cast_signed();
        bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn invalid_read2(array_map3: *const u8, val: &i32) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let _read_data = MaybeUninit::<[u8; 64]>::uninit();
        get_map_val_dynptr(array_map3, val, ptr.as_mut_ptr().cast());
        ended();
        0
    }

    #[inline(never)]
    fn invalid_read3(ringbuf: *const u8, val: &mut i32) -> u64 {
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
    fn invalid_offset(ringbuf: *const u8) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let _r1 = ringbuf;
        ended();
        bpf_ringbuf_discard_dynptr(ptr.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn release_twice(ringbuf: *const u8) -> u64 {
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
    static mut VAL: i32 = 0;

    #[inline(never)]
    extern "C" fn invalid_write4_callback(_index: u64, data: *mut u8) -> i64 {
        let _data = data;
        ended();
        0
    }

    #[inline(never)]
    fn invalid_write4(ringbuf: *const u8) -> u64 {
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
    fn invalid_read4(ringbuf: *const u8) -> u64 {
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
    fn release_twice_callback(ringbuf: *const u8) -> u64 {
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
    #[inline(never)]
    fn dynptr_from_mem_invalid_api() -> u64 {
        let _ptr = MaybeUninit::<[u8; 16]>::uninit();
        let x: i32 = 0;
        let _r1 = ptr::from_ref(&x);
        ended();
        0
    }

    #[inline(never)]
    fn dynptr_from_dynptr_data(array_map3: *const u8, val: &i32) -> u64 {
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
    fn dynptr_from_dynptr_slice(skb: *const u8) -> u64 {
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
    #[inline(never)]
    fn dynptr_pruning_overwrite(ringbuf: *const u8) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let _r9: u64 = 0xeB9F;
        let r6 = ringbuf;
        let r0 = bpf_ringbuf_reserve_dynptr(r6, 8, 0, r10.wrapping_offset(-16));
        if r0 == 0 {
            ended();
        }
        bpf_ringbuf_discard_dynptr(r10.wrapping_offset(-16), 0);
        0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn dynptr_pruning_stacksafe(ringbuf: *const u8) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let mut r9: u64 = 0xeB9F;
        let r6 = ringbuf;
        let r0 = bpf_ringbuf_reserve_dynptr(r6, 8, 0, r10.wrapping_offset(-16));
        if r0 == 0 {
            r9 = identity(r9);
        }
        bpf_ringbuf_discard_dynptr(r10.wrapping_offset(-16), 0);
        0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn dynptr_pruning_type_confusion(
        array_map4: *const u8,
        ringbuf: *const u8,
    ) -> u64 {
        let mut frame = [0_u8; 24];
        let r10 = frame.as_mut_ptr().wrapping_add(24);
        let r6 = array_map4;
        let r7 = ringbuf;
        let r2 = r10.wrapping_offset(-8);
        let r9: u64 = 0;
        store64(r2, 0, r9);
        let r3 = r10.wrapping_offset(-24);
        let r9: u64 = 0xeB9FeB9F;
        store64(r10, -16, r9);
        store64(r10, -24, r9);
        let r9: u64 = 0;
        let r4: u64 = 0;
        let r8 = r2;
        bpf_map_update_elem(r6, r2, r3, r4);
        let r0 = bpf_map_lookup_elem(r6, r8);
        if r0.is_null() {
            return 0;
        }
        let mut r8 = r0;
        let _r0 = load64(r0, 0);
        let r0 = bpf_ringbuf_reserve_dynptr(r7, 8, 0, r10.wrapping_offset(-16));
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
    fn dynptr_var_off_overwrite(ringbuf: *const u8) -> u64 {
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
        ringbuf: *const u8,
        array_map4: *const u8,
    ) -> u64 {
        let mut frame = [0_u8; 512];
        let r10 = frame.as_mut_ptr().wrapping_add(512);
        let r6 = ringbuf;
        let r7 = array_map4;
        let r2 = r10.wrapping_offset(-8);
        let r9: u64 = 0;
        store64(r2, 0, r9);
        let r8 = r2;
        bpf_map_update_elem(r7, r2, r2, 0);
        let r0 = bpf_map_lookup_elem(r7, r8);
        if r0.is_null() {
            return 0;
        }
        let r7 = r0;
        bpf_ringbuf_reserve_dynptr(r6, 8, 0, r10.wrapping_offset(-24));
        ended();
        bpf_dynptr_from_mem(r7, 8, 0, r10.wrapping_offset(-16));
        let r0 = bpf_dynptr_read(
            r10.wrapping_offset(-512),
            488,
            r10.wrapping_offset(-24),
            0,
            0,
        );
        let _r8 = u64::from(r0 != 0);
        bpf_ringbuf_discard_dynptr(r10.wrapping_offset(-24), 0);
        0
    }

    holds!(dynptr_pruning_stacksafe => [LinuxSafe, XDP]);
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
    #[inline(never)]
    fn dynptr_overwrite_unref(array_map3: *const u8, val: &i32) -> u64 {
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
    fn dynptr_invalidate_slice_reinit(array_map3: *const u8, val: &i32) -> u64 {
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
        array_map3: *const u8,
        val: &i32,
    ) -> u64 {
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
        array_map3: *const u8,
        val: &i32,
    ) -> u64 {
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
        array_map3: *const u8,
        val: &i32,
    ) -> u64 {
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
        ringbuf: *const u8,
        array_map3: *const u8,
        val: &i32,
    ) -> u64 {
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
    fn dynptr_read_into_slot(ringbuf: *const u8) -> u64 {
        let mut data = MaybeUninit::<[u8; 64]>::uninit();
        let data_ptr = data.as_mut_ptr().cast::<u8>().wrapping_add(48);
        bpf_ringbuf_reserve_dynptr(ringbuf, 64, 0, data_ptr);
        ended();
        0
    }

    holds!(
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
    fn skb_invalid_slice_write(skb: *const u8) -> u64 {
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
    fn skb_meta_invalid_slice_write(skb: *const u8) -> u64 {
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
    fn skb_invalid_data_slice1(skb: &[u8; 192], val: &mut i32) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut buffer = [0_u8; 14];
        bpf_dynptr_from_skb(skb.as_ptr(), 0, ptr.as_mut_ptr().cast());
        let hdr =
            bpf_dynptr_slice(ptr.as_ptr().cast(), 0, buffer.as_mut_ptr(), 14);
        if hdr.is_null() {
            return 0;
        }
        *val = low32(load16(hdr, 12)).cast_signed();
        if bpf_skb_pull_data(skb.as_ptr(), low32(load32(skb.as_ptr(), 0))) != 0
        {
            return 0;
        }
        *val = low32(load16(hdr, 12)).cast_signed();
        1
    }

    #[inline(never)]
    fn skb_invalid_data_slice2(skb: &[u8; 192]) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut buffer = [0_u8; 14];
        bpf_dynptr_from_skb(skb.as_ptr(), 0, ptr.as_mut_ptr().cast());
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
        if bpf_skb_pull_data(skb.as_ptr(), low32(load32(skb.as_ptr(), 0))) != 0
        {
            return 0;
        }
        store16(hdr, 12, 1);
        1
    }

    #[inline(never)]
    fn skb_invalid_data_slice3(skb: *const u8, val: &mut i32) -> u64 {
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
    fn skb_invalid_data_slice4(skb: *const u8) -> u64 {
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
        skb: *const u8,
        val: &mut i32,
    ) -> u64 {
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
    fn rw_skb_slice_invalid_after_metadata_write(skb: *const u8) -> u64 {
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
        skb: *const u8,
        val: &mut i32,
    ) -> u64 {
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
    fn rw_skb_meta_slice_invalid_after_payload_write(skb: *const u8) -> u64 {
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
        skb: &[u8; 192],
        val: &mut i32,
    ) -> u64 {
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb_meta(skb.as_ptr(), 0, meta.as_mut_ptr().cast());
        let md = bpf_dynptr_slice(meta.as_ptr().cast(), 0, ptr::null_mut(), 1);
        if md.is_null() {
            return 0;
        }
        if bpf_skb_pull_data(skb.as_ptr(), low32(load32(skb.as_ptr(), 0))) != 0
        {
            return 0;
        }
        *val = low32(load8(md, 0)).cast_signed();
        1
    }

    #[inline(never)]
    fn rw_skb_meta_slice_invalid_after_payload_helper(skb: &[u8; 192]) -> u64 {
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb_meta(skb.as_ptr(), 0, meta.as_mut_ptr().cast());
        let md =
            bpf_dynptr_slice_rdwr(meta.as_ptr().cast(), 0, ptr::null_mut(), 1);
        if md.is_null() {
            return 0;
        }
        if bpf_skb_pull_data(skb.as_ptr(), low32(load32(skb.as_ptr(), 0))) != 0
        {
            return 0;
        }
        store8(md, 0, 42);
        1
    }

    #[inline(never)]
    fn ro_skb_meta_slice_invalid_after_metadata_write(
        skb: *const u8,
        val: &mut i32,
    ) -> u64 {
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
    fn rw_skb_meta_slice_invalid_after_metadata_write(skb: *const u8) -> u64 {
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
    fn xdp_invalid_data_slice1(xdp: *const u8, val: &mut i32) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut buffer = [0_u8; 14];
        bpf_dynptr_from_xdp(xdp, 0, ptr.as_mut_ptr().cast());
        let hdr =
            bpf_dynptr_slice(ptr.as_ptr().cast(), 0, buffer.as_mut_ptr(), 14);
        if hdr.is_null() {
            return 0;
        }
        *val = low32(load16(hdr, 12)).cast_signed();
        if bpf_xdp_adjust_head(xdp, 0 - 14) != 0 {
            return 1;
        }
        *val = low32(load16(hdr, 12)).cast_signed();
        2
    }

    #[inline(never)]
    fn xdp_invalid_data_slice2(xdp: *const u8) -> u64 {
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
        if bpf_xdp_adjust_head(xdp, 0 - 14) != 0 {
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
    #[inline(never)]
    fn skb_invalid_ctx(context: *const u8) -> u64 {
        let _ptr = MaybeUninit::<[u8; 16]>::uninit();
        let _r1 = context;
        ended();
        0
    }

    #[inline(never)]
    fn skb_meta_invalid_ctx(context: *const u8) -> u64 {
        let _meta = MaybeUninit::<[u8; 16]>::uninit();
        let _r1 = context;
        ended();
        0
    }

    #[inline(never)]
    fn skb_invalid_ctx_fentry(skb: *const u8) -> u64 {
        let _ptr = MaybeUninit::<[u8; 16]>::uninit();
        let _r1 = skb;
        ended();
        0
    }

    #[inline(never)]
    fn skb_invalid_ctx_fexit(skb: *const u8) -> u64 {
        let _ptr = MaybeUninit::<[u8; 16]>::uninit();
        let _r1 = skb;
        ended();
        0
    }

    #[inline(never)]
    fn uninit_write_into_slot(ringbuf: *const u8) -> u64 {
        let mut data = MaybeUninit::<[u8; 80]>::uninit();
        let data_ptr = data.as_mut_ptr().cast::<u8>().wrapping_add(64);
        bpf_ringbuf_reserve_dynptr(ringbuf, 80, 0, data_ptr);
        let _r1 = data.as_mut_ptr().cast::<u8>();
        ended();
        0
    }

    #[inline(never)]
    fn xdp_invalid_ctx(context: *const u8) -> u64 {
        let _ptr = MaybeUninit::<[u8; 16]>::uninit();
        let _r1 = context;
        ended();
        0
    }

    #[inline(never)]
    fn dynptr_slice_var_len1(skb: *const u8, hdr_size: &u32) -> u64 {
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
    fn dynptr_slice_var_len2(skb: *const u8, hdr_size: &u32) -> u64 {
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
    #[inline(never)]
    extern "C" fn callback(_index: u64, data: *mut u8) -> i64 {
        store32(data, 0, 123);
        0
    }

    #[inline(never)]
    fn dynptr_slice_commuted_invalidate(
        ringbuf: *const u8,
        val: &mut i32,
    ) -> u64 {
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
    fn invalid_data_slices(array_map3: *const u8, val: &i32) -> u64 {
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
    fn invalid_slice_rdwr_rdonly(skb: *const u8) -> u64 {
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
    #[inline(never)]
    fn dynptr_adjust_invalid() -> u64 {
        let mut ptr = [0_u8; 16];
        bpf_dynptr_adjust(ptr.as_mut_ptr(), 1, 2);
        0
    }

    #[inline(never)]
    fn dynptr_is_null_invalid() -> u64 {
        let ptr = [0_u8; 16];
        bpf_dynptr_is_null(ptr.as_ptr());
        0
    }

    #[inline(never)]
    fn dynptr_is_rdonly_invalid() -> u64 {
        let ptr = [0_u8; 16];
        bpf_dynptr_is_rdonly(ptr.as_ptr());
        0
    }

    #[inline(never)]
    fn dynptr_size_invalid() -> u64 {
        let ptr = [0_u8; 16];
        bpf_dynptr_size(ptr.as_ptr());
        0
    }

    #[inline(never)]
    fn clone_invalid1() -> u64 {
        let ptr1 = [0_u8; 16];
        let mut ptr2 = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_clone(ptr1.as_ptr(), ptr2.as_mut_ptr().cast());
        0
    }

    #[inline(never)]
    fn clone_invalid2(xdp: *const u8, ringbuf: *const u8) -> u64 {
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
    #[inline(never)]
    fn clone_invalidate1(ringbuf: *const u8, val: &i32) -> u64 {
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut read_data = MaybeUninit::<[u8; 64]>::uninit();
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            (*val).cast_unsigned(),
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
    fn clone_invalidate2(ringbuf: *const u8, val: &i32) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        let mut read_data = MaybeUninit::<[u8; 64]>::uninit();
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            (*val).cast_unsigned(),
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
    fn clone_invalidate3(ringbuf: *const u8, val: &i32) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone1 = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone2 = MaybeUninit::<[u8; 16]>::uninit();
        let mut read_data = MaybeUninit::<[u8; 64]>::uninit();
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            (*val).cast_unsigned(),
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
    fn clone_invalidate4(ringbuf: *const u8, val: &i32) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            (*val).cast_unsigned(),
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
    fn clone_invalidate5(ringbuf: *const u8, val: &i32) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            (*val).cast_unsigned(),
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
    fn clone_invalidate6(ringbuf: *const u8, val: &i32) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone1 = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone2 = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            (*val).cast_unsigned(),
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
    fn clone_skb_packet_data(skb: &[u8; 192]) -> u64 {
        let mut buffer = [0_u8; 4];
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb.as_ptr(), 0, ptr.as_mut_ptr().cast());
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
        if bpf_skb_pull_data(skb.as_ptr(), low32(load32(skb.as_ptr(), 0))) != 0
        {
            return 0;
        }
        store32(data, 0, 123);
        0
    }

    #[inline(never)]
    fn clone_skb_packet_meta(skb: &[u8; 192]) -> u64 {
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb_meta(skb.as_ptr(), 0, meta.as_mut_ptr().cast());
        bpf_dynptr_clone(meta.as_ptr().cast(), clone.as_mut_ptr().cast());
        let md =
            bpf_dynptr_slice_rdwr(clone.as_ptr().cast(), 0, ptr::null_mut(), 1);
        if md.is_null() {
            return 0;
        }
        if bpf_skb_pull_data(skb.as_ptr(), low32(load32(skb.as_ptr(), 0))) != 0
        {
            return 0;
        }
        store8(md, 0, 42);
        0
    }

    #[inline(never)]
    fn clone_xdp_packet_data(xdp: *const u8) -> u64 {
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
        if bpf_xdp_adjust_head(xdp, 0 - 14) != 0 {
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
    #[inline(never)]
    fn test_dynptr_skb_small_buff(skb: *const u8, err: &mut i32) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut buffer = [0_u8; 8];
        if bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast()) != 0 {
            *err = 1;
            return 1;
        }
        let data =
            bpf_dynptr_slice(ptr.as_ptr().cast(), 0, buffer.as_mut_ptr(), 9);
        u64::from(!data.is_null())
    }

    #[inline(never)]
    fn global_call_bpf_dynptr(_dynptr: *const u8) -> i64 {
        let ret: i64 = 0;
        ret
    }

    #[inline(never)]
    fn test_dynptr_reg_type() -> u64 {
        let current = ptr::null::<u8>();
        ended();
        global_call_bpf_dynptr(current);
        0
    }

    #[inline(never)]
    fn dynptr_overwrite_ref_with_clone(ringbuf: *const u8) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 64, 0, ptr.as_mut_ptr().cast());
        bpf_dynptr_clone(ptr.as_ptr().cast(), clone.as_mut_ptr().cast());
        store8(ptr.as_mut_ptr().cast(), 0, 0);
        bpf_ringbuf_discard_dynptr(clone.as_mut_ptr().cast(), 0);
        0
    }

    #[inline(never)]
    fn dynptr_overwrite_ref_last_clone(ringbuf: *const u8) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(ringbuf, 64, 0, ptr.as_mut_ptr().cast());
        bpf_dynptr_clone(ptr.as_ptr().cast(), clone.as_mut_ptr().cast());
        store8(ptr.as_mut_ptr().cast(), 0, 0);
        ended();
        0
    }

    #[inline(never)]
    fn dynptr_overwrite_clone_with_original(ringbuf: *const u8) -> u64 {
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
        ringbuf: *const u8,
        val: &i32,
    ) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            (*val).cast_unsigned(),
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
        ringbuf: *const u8,
        val: &i32,
    ) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut clone = MaybeUninit::<[u8; 16]>::uninit();
        bpf_ringbuf_reserve_dynptr(
            ringbuf,
            (*val).cast_unsigned(),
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

    holds!(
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
/// `bpf_user_ringbuf_drain(&user_ringbuf, ...)`, each taking the drained
/// sample as a `CONST_PTR_TO_DYNPTR`: `bpf_dynptr_data` of the dynptr moved
/// back and forward by one `struct bpf_dynptr`; a store of 8 bytes into the
/// dynptr; a store into and a load from the null `context`; the dynptr
/// discarded and submitted; a return of 2; `bpf_dynptr_from_mem(&map_value,
/// 4, 0, dynptr)` and `bpf_ringbuf_reserve_dynptr(&ringbuf, 8, 0, dynptr)`;
/// and the global function `global_call_bpf_dynptr_data`, which takes
/// `bpf_dynptr_data(dynptr, 0xA, 0xA)`, called on the dynptr moved by 1024
/// of them. `SEC("?raw_tp")` with `__failure` and `__msg("negative offset
/// dynptr_ptr ptr")`, `__msg("dereference of modified dynptr_ptr ptr")`,
/// `__msg("invalid mem access 'dynptr_ptr'")`, `__msg("invalid mem access
/// 'scalar'")` (twice), `__msg("CONST_PTR_TO_DYNPTR cannot be released")`
/// (twice), `__msg("At callback return the register R0 has ")`,
/// `__msg("Dynptr has to be an uninitialized dynptr")` (twice) and
/// `__msg("dereference of modified dynptr_ptr ptr R1 off=16384
/// disallowed")`: the kernel ends the eleven loads.
const _: () = {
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
            fn $name(user_ringbuf: *const u8) -> u64 {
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
    fn not_valid_dynptr() -> u64 {
        let val: u64 = 0;
        let _r1 = ptr::from_ref(&val);
        ended()
    }

    #[inline(never)]
    fn not_ptr_to_stack(val: &mut [u8; 16]) -> u64 {
        let _r1 = val.as_mut_ptr();
        ended()
    }

    #[inline(never)]
    fn dynptr_data_null(
        pid_tgid: u64,
        pid: &i32,
        value: Option<&mut [u8; 4]>,
        err: &mut i32,
    ) -> u64 {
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
        );
        if ret != -22 {
            return 0;
        }
        let trusted_keyring = bpf_lookup_system_key(0);
        if trusted_keyring.is_null() {
            return 0;
        }
        *err = bpf_verify_pkcs7_signature(
            ptr.as_ptr().cast(),
            ptr.as_ptr().cast(),
            trusted_keyring,
        );
        bpf_key_put(trusted_keyring);
        0
    }

    breaks!(not_valid_dynptr, not_ptr_to_stack, => [LinuxSafe, XDP]);
    holds!(dynptr_data_null => [LinuxSafe, XDP]);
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
    fn on_nanosleep_unreleased_ref(err: &mut i32) -> u64 {
        let task = bpf_get_current_task_btf();
        let file = bpf_get_task_exe_file(task);
        let mut dynptr = MaybeUninit::<[u8; 16]>::uninit();
        if file.is_null() {
            return 0;
        }
        *err = bpf_dynptr_from_file(file, 0, dynptr.as_mut_ptr().cast());
        u64::from(*err != 0)
    }

    #[inline(never)]
    fn xdp_wrong_dynptr_type(xdp: *const u8) -> u64 {
        let mut dynptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_xdp(xdp, 0, dynptr.as_mut_ptr().cast());
        ended();
        0
    }

    #[inline(never)]
    fn xdp_no_dynptr_type() -> u64 {
        let mut dynptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_file_discard(dynptr.as_mut_ptr().cast());
        0
    }

    #[inline(never)]
    fn use_file_dynptr_after_put_file() -> u64 {
        let task = bpf_get_current_task_btf();
        let file = bpf_get_task_exe_file(task);
        let mut dynptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut buf = MaybeUninit::<[u8; 64]>::uninit();
        if file.is_null() {
            return 0;
        }
        if bpf_dynptr_from_file(file, 0, dynptr.as_mut_ptr().cast()) != 0 {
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
    fn use_file_dynptr_slice_after_put_file() -> u64 {
        let task = bpf_get_current_task_btf();
        let file = bpf_get_task_exe_file(task);
        let mut dynptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut buf = MaybeUninit::<[u8; 1]>::uninit();
        if file.is_null() {
            return 0;
        }
        'out: {
            if bpf_dynptr_from_file(file, 0, dynptr.as_mut_ptr().cast()) != 0 {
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
    fn bpf_qdisc_test_dequeue(_sch: *const u8) -> u64 {
        0
    }

    #[inline(never)]
    fn bpf_qdisc_test_init(_sch: *const u8) -> u64 {
        0
    }

    #[inline(never)]
    fn bpf_qdisc_test_reset(_sch: *const u8) {}

    #[inline(never)]
    fn bpf_qdisc_test_destroy(_sch: *const u8) {}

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
    fn free_skb(skb: *mut u8) -> i32 {
        bpf_kfree_skb(skb);
        0
    }

    #[inline(never)]
    fn dynptr_use_after_invalidate_clone(
        skb: *mut u8,
        to_free: *mut u8,
        proto: &mut i32,
    ) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut ptr_clone = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast());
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
    fn invalid_dynptr(skb: *mut u8, to_free: *mut u8, proto: &mut i32) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast());
        bpf_qdisc_skb_drop(skb, to_free);
        let hdr = bpf_dynptr_slice(ptr.as_ptr().cast(), 0, ptr::null_mut(), 14);
        if hdr.is_null() {
            return 1;
        }
        *proto = low32(load16(hdr, 12)).cast_signed();
        1
    }

    #[inline(never)]
    fn invalid_dynptr_cross_frame(skb: *mut u8, proto: &mut i32) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast());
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
        skb: *mut u8,
        to_free: *mut u8,
        proto: &mut i32,
    ) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast());
        let hdr = bpf_dynptr_slice(ptr.as_ptr().cast(), 0, ptr::null_mut(), 14);
        if hdr.is_null() {
            bpf_qdisc_skb_drop(skb, to_free);
            return 1;
        }
        bpf_qdisc_skb_drop(skb, to_free);
        *proto = low32(load16(hdr, 12)).cast_signed();
        1
    }

    holds!(dynptr_use_after_invalidate_clone => [LinuxSafe, XDP]);
    breaks!(
        invalid_dynptr,
        invalid_dynptr_cross_frame,
        invalid_dynptr_slice,
        => [LinuxSafe, XDP]
    );
};
