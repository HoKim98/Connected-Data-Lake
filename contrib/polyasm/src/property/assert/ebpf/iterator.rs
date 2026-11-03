use super::*;
/// A signed half-open range preserves the lower and upper integer boundaries.
#[rustc_macro_transparency = "semiopaque"]
macro bpf_for($i:ident in $start:expr, $end:expr => $body:block) {{
    let mut numbers: core::ops::Range<i32> = $start..$end;
    while let Some($i) = numbers.next() {
        $body
    }
}}

/// Each body invocation consumes one element of the signed range.
#[rustc_macro_transparency = "semiopaque"]
macro repeat($n:expr => $body:block) {{
    let mut numbers: core::ops::Range<i32> = 0..$n;
    while numbers.next().is_some() {
        $body
    }
}}

/// Set bits are visited from the low bit of the first word to the high bit
/// of the last word, matching the ascending index order in Linux helpers.c.
struct SetBits<'a> {
    words: &'a [u64],
    word_index: usize,
    remaining: u64,
}

impl<'a> SetBits<'a> {
    fn new(words: &'a [u64]) -> Self {
        Self {
            words,
            word_index: 0,
            remaining: 0,
        }
    }

    fn next(&mut self) -> Option<usize> {
        loop {
            if self.remaining != 0 {
                let bit = self.remaining.trailing_zeros() as usize;
                self.remaining &= self.remaining - 1;
                return Some((self.word_index - 1) * 64 + bit);
            }
            if self.word_index == self.words.len() {
                return None;
            }
            self.remaining = self.words[self.word_index];
            self.word_index += 1;
        }
    }
}

/// The supplied slice remains borrowed throughout the bit walk.
#[rustc_macro_transparency = "semiopaque"]
macro for_each_bits($bit:ident in $words:expr, $nr_words:expr => $body:block) {{
    let words: &[u64] = $words;
    let mut bits = SetBits::new(&words[..$nr_words]);
    while let Some(bit_index) = bits.next() {
        let $bit = bit_index as i32;
        $body
    }
}}

/// Signed ranges, memory accesses and independent scalar steps from
/// progs/verifier_bits_iter.c:55.
const _: () = {
    #[inline(never)]
    fn bits_copy() -> u64 {
        let data: u64 = 0xf7310;
        let mut nr: i32 = 0;
        for_each_bits!(_bit in core::slice::from_ref(&data), 1 => {
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    #[inline(never)]
    fn bits_two_words() -> u64 {
        let data = [0xf0f0_f0f0_f0f0_f0f0_u64; 2];
        let mut nr: i32 = 0;
        for_each_bits!(_bit in &data, 2 => {
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    #[inline(never)]
    fn bit_index() -> u64 {
        let data: u64 = 0x100;
        let mut bit_idx: i32 = 0;
        for_each_bits!(bit in core::slice::from_ref(&data), 1 => {
            if bit as u32 == 0 {
                continue;
            }
            bit_idx = bit;
        });
        i64::from(bit_idx).cast_unsigned()
    }

    #[inline(never)]
    fn fewer_words() -> u64 {
        let data: [u64; 2] = [0x1, 0xff];
        let mut nr: i32 = 0;
        for_each_bits!(_bit in &data, 1 => {
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    #[inline(never)]
    fn zero_words() -> u64 {
        let data: [u64; 2] = [0x1, 0xff];
        let mut nr: i32 = 0;
        for_each_bits!(_bit in &data, 0 => {
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    #[inline(never)]
    fn max_words(bits_array: &mut [u64; 511]) -> u64 {
        let mut nr: i32 = 0;
        bits_array[0] = (1_u64 << 63) | 1;
        bits_array[510] = (1_u64 << 33) | (1_u64 << 32);
        for_each_bits!(bit in &*bits_array, 511 => {
            if nr == 0 && bit != 0 {
                break;
            }
            if nr == 2 && bit != 32672 {
                break;
            }
            nr = nr.wrapping_add(1);
        });
        i64::from(nr).cast_unsigned()
    }

    holds!(bits_copy, bits_two_words, bit_index, fewer_words, zero_words, max_words => [LinuxSafe, XDP]);
};

/// Signed ranges, memory accesses and independent scalar steps from
/// progs/iters.c:29.
const _: () = {
    #[inline(never)]
    fn iter_err_unsafe_c_loop(zero: &i32, small_arr: &mut [i32; 16]) -> u64 {
        let mut i = *zero;
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(1000).cast_signed();
        let mut numbers_0_value: i32 = 0;
        loop {
            let v = next_number(&mut numbers_0, &mut numbers_0_value);
            if v.is_null() {
                break;
            }
            i = i.wrapping_add(1);
        }

        small_arr[offset(i64::from(i).cast_unsigned())] = 123;
        0
    }

    #[inline(never)]
    fn iter_err_unsafe_asm_loop(zero: &i32, small_arr: &mut [i32; 16]) -> u64 {
        let mut r6 = u64::from((*zero).cast_unsigned());
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(1000).cast_signed();
        let mut numbers_0_value: i32 = 0;
        loop {
            let r0 = next_number(&mut numbers_0, &mut numbers_0_value);
            if r0.is_null() {
                break;
            }
            r6 = r6.wrapping_add(1);
        }

        let mut r1 = small_arr.as_mut_ptr().cast::<u8>();
        let mut r2 = r6;
        r2 <<= 2;
        r1 = r1.wrapping_add(offset(r2));
        store32(r1, 0, r6);
        0
    }

    breaks!(iter_err_unsafe_c_loop, iter_err_unsafe_asm_loop => [LinuxSafe, XDP]);
};

/// Signed ranges, memory accesses and independent scalar steps from
/// progs/iters.c:91.
const _: () = {
    #[inline(never)]
    fn iter_num_new_inlined(r0: u64) -> u64 {
        let mut r3 = r0;
        r3 &= 0xffff;
        let mut numbers_0: core::ops::Range<i32> = low32(0).cast_signed()
            ..low32(i64::from(low32(r3).cast_signed()).cast_unsigned())
                .cast_signed();
        let mut numbers_0_value: i32 = 0;
        loop {
            if next_number(&mut numbers_0, &mut numbers_0_value).is_null() {
                break;
            }
        }

        0
    }

    holds!(iter_num_new_inlined => [LinuxSafe, XDP]);
};

/// Signed ranges, memory accesses and independent scalar steps from
/// progs/iters.c:473.
const _: () = {
    #[inline(never)]
    fn iter_nested_deeply_iters() -> u64 {
        let mut sum: i32 = 0;
        repeat!(10 => {
            repeat!(10 => {
                repeat!(10 => {
                    repeat!(10 => {
                        repeat!(10 => {
                            sum = sum.wrapping_add(1);
                        });
                    });
                });
            });
            break;
        });
        i64::from(sum).cast_unsigned()
    }

    holds!(iter_nested_deeply_iters => [LinuxSafe, XDP]);
};

/// Signed ranges, memory accesses and independent scalar steps from
/// progs/iters.c:808.
const _: () = {
    #[inline(never)]
    fn delayed_precision_mark(r0: u64, scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u64; 2];
        let base = frame.as_mut_ptr().cast::<u8>();
        let r10 = base.wrapping_add(16);
        let mut r8: u64 = 0;
        store64(r10, -16, r8);
        let mut r7 = i64::from(-16_i32).cast_unsigned();
        let mut r6 = r0;
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(10).cast_signed();
        let mut numbers_0_value: i32 = 0;
        loop {
            if next_number(&mut numbers_0, &mut numbers_0_value).is_null() {
                break;
            }
            if r6 == 42 {
                r7 = i64::from(-33_i32).cast_unsigned();
                r6 = next_scalar(scalars);
                continue;
            }
            let r0 = base.wrapping_add(offset(16_u64.wrapping_add(r7)));
            r8 = load64(r0, 0);
            r6 = next_scalar(scalars);
        }

        r8
    }

    breaks!(delayed_precision_mark => [LinuxSafe, XDP]);
};

/// Signed ranges, memory accesses and independent scalar steps from
/// progs/iters.c:958.
const _: () = {
    #[inline(never)]
    #[allow(unused_assignments)]
    fn loop_state_deps1(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u64; 3];
        let base = frame.as_mut_ptr().cast::<u8>();
        let r10 = base.wrapping_add(24);
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(10).cast_signed();
        let mut numbers_0_value: i32 = 0;
        let mut r6: u64 = 0;
        let mut r7: u64 = 0;
        let mut r8 = i64::from(-24_i32).cast_unsigned();
        loop {
            if next_number(&mut numbers_0, &mut numbers_0_value).is_null() {
                break;
            }
            let mut numbers_1: core::ops::Range<i32> =
                low32(0).cast_signed()..low32(10).cast_signed();
            let mut numbers_1_value: i32 = 0;
            r6 = 0;
            r7 = 0;
            loop {
                if next_number(&mut numbers_1, &mut numbers_1_value).is_null() {
                    break;
                }
                if r6 == 1 {
                    r6 = 0;
                    r7 = 1;
                    continue;
                }
                if r6 != 0 {
                    continue;
                }
                r6 = 1;
                if next_scalar(scalars) == 42 {
                    continue;
                }
                if r7 != 1 {
                    continue;
                }
                let r0 = base.wrapping_add(offset(24_u64.wrapping_add(r8)));
                store64(r0, 0, 7);

                return 0;
            }

            r6 = 0;
            r7 = 0;
            r8 = i64::from(-25_i32).cast_unsigned();
        }

        0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn loop_state_deps2(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u64; 3];
        let base = frame.as_mut_ptr().cast::<u8>();
        let r10 = base.wrapping_add(24);
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(10).cast_signed();
        let mut numbers_0_value: i32 = 0;
        let mut r6: u64 = 0;
        let mut r7: u64 = 0;
        let mut r8 = i64::from(-24_i32).cast_unsigned();
        loop {
            if next_number(&mut numbers_0, &mut numbers_0_value).is_null() {
                break;
            }
            let mut numbers_1: core::ops::Range<i32> =
                low32(0).cast_signed()..low32(10).cast_signed();
            let mut numbers_1_value: i32 = 0;
            r6 = 0;
            r7 = 0;
            loop {
                if next_number(&mut numbers_1, &mut numbers_1_value).is_null() {
                    break;
                }
                if r6 == 1 {
                    r6 = 0;
                    r7 = 1;
                    continue;
                }
                if r6 != 0 {
                    continue;
                }
                r6 = 1;
                if next_scalar(scalars) == 42 {
                    continue;
                }
                if r7 != 1 {
                    continue;
                }
                let r0 = base.wrapping_add(offset(24_u64.wrapping_add(r8)));
                store64(r0, 0, 7);

                return 0;
            }

            let mut numbers_1: core::ops::Range<i32> =
                low32(0).cast_signed()..low32(10).cast_signed();
            let mut numbers_1_value: i32 = 0;
            r6 = 0;
            r7 = 0;
            loop {
                if next_number(&mut numbers_1, &mut numbers_1_value).is_null() {
                    break;
                }
                if r6 == 1 {
                    r6 = 0;
                    r7 = 1;
                    continue;
                }
                if r6 != 0 {
                    continue;
                }
                r6 = 1;
                if next_scalar(scalars) == 42 {
                    continue;
                }
                if r7 != 1 {
                    continue;
                }
                r6 = 0;
                r8 = i64::from(-25_i32).cast_unsigned();
            }
        }

        0
    }

    #[inline(never)]
    fn loop_state_deps3(r0: u64, scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u64; 3];
        let base = frame.as_mut_ptr().cast::<u8>();
        let r10 = base.wrapping_add(24);
        if r0 != 24 {
            let mut numbers_0: core::ops::Range<i32> =
                low32(0).cast_signed()..low32(5).cast_signed();
            let mut numbers_0_value: i32 = 0;
            while !next_number(&mut numbers_0, &mut numbers_0_value).is_null() {
            }

            return 0;
        }
        let mut r0: u64 = 10;
        loop {
            r0 -= 1;
            if r0 == 0 {
                break;
            }
        }
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(10).cast_signed();
        let mut numbers_0_value: i32 = 0;
        let mut r8 = i64::from(-24_i32).cast_unsigned();
        loop {
            if next_number(&mut numbers_0, &mut numbers_0_value).is_null() {
                break;
            }
            if next_scalar(scalars) == 77 {
                let r0 = base.wrapping_add(offset(24_u64.wrapping_add(r8)));
                store64(r0, 0, 7);
                break;
            }
            if next_scalar(scalars) == 42 {
                r8 = i64::from(-25_i32).cast_unsigned();
            }
        }

        0
    }

    breaks!(loop_state_deps1, loop_state_deps2, loop_state_deps3 => [LinuxSafe, XDP]);
};

/// Signed ranges, memory accesses and independent scalar steps from
/// progs/iters.c:1376.
const _: () = {
    #[inline(never)]
    fn triple_continue(scalars: &mut &[u64]) -> u64 {
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(10).cast_signed();
        let mut numbers_0_value: i32 = 0;
        loop {
            if next_number(&mut numbers_0, &mut numbers_0_value).is_null() {
                break;
            }
            if next_scalar(scalars) != 42 {
                continue;
            }
            if next_scalar(scalars) != 42 {
                continue;
            }
            if next_scalar(scalars) != 42 {
                continue;
            }
        }

        0
    }

    #[inline(never)]
    fn widen_spill() -> u64 {
        let mut frame = [0_u64; 2];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        store64(r10, -16, 0);
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(10).cast_signed();
        let mut numbers_0_value: i32 = 0;
        loop {
            if next_number(&mut numbers_0, &mut numbers_0_value).is_null() {
                break;
            }
            let mut r0 = load64(r10, -16);
            r0 = r0.wrapping_add(1);
            store64(r10, -16, r0);
        }

        0
    }

    holds!(triple_continue, widen_spill => [LinuxSafe, XDP]);
};

/// An eight-byte typed store at the signed offset from the end of the frame.
/// Both the object extent and the address alignment constrain this operation.
#[inline(always)]
fn frame_store64(base: *mut u8, len: u64, off: u64, value: u64) {
    let address = base
        .wrapping_add(offset(len.wrapping_add(off)))
        .cast::<u64>();
    // The typed store carries its eight-byte alignment and extent requirement.
    unsafe { core::ptr::write(address, value) };
}

/// Signed ranges, memory accesses and independent scalar steps from
/// progs/iters.c:1612.
const _: () = {
    /// A borrowed array with an independently supplied element count.
    #[repr(C)]
    struct LoopData {
        data: [i32; 32],
        n: i32,
    }

    #[inline(never)]
    fn iter_arr_with_actual_elem_count(loop_data: &LoopData) -> u64 {
        let n = loop_data.n;
        let mut sum: i32 = 0;
        if i64::from(n).cast_unsigned() > 32 {
            return 0;
        }
        bpf_for!(i in 0, n => {
            let index = offset(u64::from(i.cast_unsigned()));
            sum = sum.wrapping_add(loop_data.data[index]);
        });
        i64::from(sum).cast_unsigned()
    }

    holds!(iter_arr_with_actual_elem_count => [LinuxSafe, XDP]);
};

/// Signed ranges, memory accesses and independent scalar steps from
/// progs/iters.c:1735.
const _: () = {
    #[repr(C)]
    struct CounterState {
        index: u64,
        values: [i32; 16],
    }

    #[inline(never)]
    fn noop() -> u64 {
        0
    }

    #[inline(never)]
    fn absent_mark_in_the_middle_state(
        r8: u64,
        r0: u64,
        scalars: &mut &[u64],
    ) -> u64 {
        let mut frame = [0_u64; 4];
        let base = frame.as_mut_ptr().cast::<u8>();
        let r10 = base.wrapping_add(32);
        let _r7: u64 = 0;
        let mut r6 = i64::from(-32_i32).cast_unsigned();
        store64(r10, -16, 0);
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(10).cast_signed();
        let mut numbers_0_value: i32 = 0;
        if r0 == r8 {
            r6 = i64::from(-31_i32).cast_unsigned();
        }
        loop {
            noop();
            if next_number(&mut numbers_0, &mut numbers_0_value).is_null() {
                break;
            }
            if next_scalar(scalars) == r8 {
                frame_store64(base, 32, r6, 7);
            }
        }

        0
    }

    #[inline(never)]
    fn absent_mark_in_the_middle_state2(
        r8: u64,
        r0: u64,
        r0_2: u64,
        scalars: &mut &[u64],
    ) -> u64 {
        let mut frame = [0_u64; 4];
        let base = frame.as_mut_ptr().cast::<u8>();
        let r10 = base.wrapping_add(32);
        let _r7: u64 = 0;
        let mut r6 = i64::from(-32_i32).cast_unsigned();
        store64(r10, -16, 0);
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(10).cast_signed();
        let mut numbers_0_value: i32 = 0;
        'jump_into_loop: {
            if r0 == r8 {
                r6 = i64::from(-31_i32).cast_unsigned();
                break 'jump_into_loop;
            }
            if r0_2 == r8 {
                break 'jump_into_loop;
            }
        }
        loop {
            if next_number(&mut numbers_0, &mut numbers_0_value).is_null() {
                break;
            }
            if next_scalar(scalars) == r8 {
                frame_store64(base, 32, r6, 7);
            }
        }

        0
    }

    #[inline(never)]
    fn loop1(
        num: u64,
        iter: &mut core::ops::Range<i32>,
        scalars: &mut &[u64],
    ) -> u64 {
        let mut current_value = 0_i32;
        let mut frame = [0_u64; 4];
        let base = frame.as_mut_ptr().cast::<u8>();
        let r6 = num;
        let r7 = iter;
        let r8 = next_scalar(scalars);
        loop {
            if next_number(r7, &mut current_value).is_null() {
                break;
            }
            if next_scalar(scalars) == r8 {
                frame_store64(base, 32, r6, 7);
            }
        }
        0
    }

    #[inline(never)]
    fn loop1_wrapper(
        iter: &mut core::ops::Range<i32>,
        scalars: &mut &[u64],
    ) -> u64 {
        let mut r6 = i64::from(-32_i32).cast_unsigned();
        let r7 = iter;
        let r8 = next_scalar(scalars);
        if next_scalar(scalars) == r8 {
            r6 = i64::from(-31_i32).cast_unsigned();
        }
        loop1(r6, r7, scalars);
        0
    }

    #[inline(never)]
    fn absent_mark_in_the_middle_state3(scalars: &mut &[u64]) -> u64 {
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(10).cast_signed();
        loop1(i64::from(-32_i32).cast_unsigned(), &mut numbers_0, scalars);

        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(10).cast_signed();
        loop1_wrapper(&mut numbers_0, scalars);

        0
    }

    #[inline(never)]
    fn loop_cb4_with_scalars(
        _index: u64,
        ctx: *mut u8,
        scalars: &mut &[u64],
    ) -> i64 {
        let mut frame = [0_u64; 4];
        let base = frame.as_mut_ptr().cast::<u8>();
        let r9 = ctx;
        let r8 = load64(r9, -8);
        let r6 = load64(r9, -16);
        if next_scalar(scalars) > r8 {
            frame_store64(base, 32, r6, 42);
        }
        if next_scalar(scalars) > r8 {
            store64(r9, -16, i64::from(-31_i32).cast_unsigned());
        }
        0
    }

    #[inline(never)]
    extern "C" fn loop_cb4(index: u64, data: *mut u8) -> i64 {
        unsafe {
            let call = &mut *data.cast::<ScalarCall<'_, '_>>();
            loop_cb4_with_scalars(index, call.memory, call.scalars)
        }
    }

    #[inline(never)]
    fn absent_mark_in_the_middle_state4(r0: u64, scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u64; 2];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let _r8 = r0;
        store64(r10, -8, r0);
        store64(r10, -16, i64::from(-32_i32).cast_unsigned());
        scalar_loop(7, loop_cb4, r10, 0, scalars);
        0
    }

    /// `maybe_change_stack_slot(off)`: an 8-byte store of the answer of
    /// `bpf_get_prandom_u32()` at `r10 + off` where it stands at 42.
    #[rustc_macro_transparency = "semiopaque"]
    macro maybe_change_stack_slot($scalars:ident; $r10:ident, $off:expr) {
        let r0 = next_scalar($scalars);
        if r0 == 42 {
            store64($r10, $off, r0);
        }
    }

    #[inline(never)]
    fn stack_misc_vs_scalar_in_a_loop(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u64; 10];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(80);
        store8(r10, -15, 1);
        store8(r10, -23, 1);
        store8(r10, -31, 1);
        store8(r10, -39, 1);
        store8(r10, -47, 1);
        store8(r10, -55, 1);
        store8(r10, -63, 1);
        store8(r10, -71, 1);
        store8(r10, -79, 1);
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(10).cast_signed();
        let mut numbers_0_value: i32 = 0;
        loop {
            if next_number(&mut numbers_0, &mut numbers_0_value).is_null() {
                break;
            }
            maybe_change_stack_slot!(scalars; r10, -16);
            maybe_change_stack_slot!(scalars; r10, -24);
            maybe_change_stack_slot!(scalars; r10, -32);
            maybe_change_stack_slot!(scalars; r10, -40);
            maybe_change_stack_slot!(scalars; r10, -48);
            maybe_change_stack_slot!(scalars; r10, -56);
            maybe_change_stack_slot!(scalars; r10, -64);
            maybe_change_stack_slot!(scalars; r10, -72);
            maybe_change_stack_slot!(scalars; r10, -80);
        }

        0
    }

    #[inline(never)]
    fn loop_cb5_with_scalars(
        i: u64,
        ctx: *mut u8,
        scalars: &mut &[u64],
    ) -> i64 {
        let state = unsafe { &mut *ctx.cast::<CounterState>() };
        let index = offset(state.index);
        state.values[index] = low32(i).cast_signed();
        state.index = 100500;
        0
    }

    #[inline(never)]
    extern "C" fn loop_cb5(index: u64, data: *mut u8) -> i64 {
        unsafe {
            let call = &mut *data.cast::<ScalarCall<'_, '_>>();
            loop_cb5_with_scalars(index, call.memory, call.scalars)
        }
    }

    #[inline(never)]
    fn loop_counter_precision_2nd_iter(r0: u64, scalars: &mut &[u64]) -> u64 {
        let mut state = CounterState {
            index: 0,
            values: [0; 16],
        };
        let r1: u32 = if r0 == 42 { 2 } else { 1 };
        scalar_loop(
            u64::from(r1),
            loop_cb5,
            core::ptr::from_mut(&mut state).cast::<u8>(),
            0,
            scalars,
        );
        0
    }

    holds!(stack_misc_vs_scalar_in_a_loop => [LinuxSafe, XDP]);
    breaks!(absent_mark_in_the_middle_state, absent_mark_in_the_middle_state2, absent_mark_in_the_middle_state3, absent_mark_in_the_middle_state4, loop_counter_precision_2nd_iter => [LinuxSafe, XDP]);
};

/// Signed ranges, memory accesses and independent scalar steps from
/// progs/iters_looping.c:17.
const _: () = {
    #[inline(never)]
    fn consume_first_item_only() -> u64 {
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(1000).cast_signed();
        let mut numbers_0_value: i32 = 0;
        let r0 = next_number(&mut numbers_0, &mut numbers_0_value);
        if !r0.is_null() {
            let _r0 = load32(r0, 0);
        }

        0
    }

    // An end at or below zero yields null on the first step.
    #[inline(never)]
    fn missing_null_check_fail(end: i32) -> u64 {
        let mut numbers_0: core::ops::Range<i32> = low32(0).cast_signed()
            ..low32(i64::from(end).cast_unsigned()).cast_signed();
        let mut numbers_0_value: i32 = 0;
        let r0 = next_number(&mut numbers_0, &mut numbers_0_value);
        let _r1 = load32(r0, 0);

        0
    }

    #[inline(never)]
    fn wrong_sized_read_fail() -> u64 {
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(1000).cast_signed();
        let mut numbers_0_value: i32 = 0;
        let r0 = next_number(&mut numbers_0, &mut numbers_0_value);
        if !r0.is_null() {
            let _r0 = load64(r0, 0);
        }

        0
    }

    #[inline(never)]
    fn simplest_loop() -> u64 {
        let mut r6: u64 = 0;
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(10).cast_signed();
        let mut numbers_0_value: i32 = 0;
        loop {
            let r0 = next_number(&mut numbers_0, &mut numbers_0_value);
            if r0.is_null() {
                break;
            }
            r6 = r6.wrapping_add(load32(r0, 0));
        }

        let _r6 = r6;
        0
    }

    #[inline(never)]
    fn iterator_with_diff_stack_depth(x: i32) {
        let mut frame = [0_u64; 16];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        if x != 42 {
            store64(r10, -128, 0);
        }
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(10).cast_signed();
        let mut numbers_0_value: i32 = 0;
        while !next_number(&mut numbers_0, &mut numbers_0_value).is_null() {}
    }

    #[inline(never)]
    fn widening_stack_size_bug() -> u64 {
        let mut r6: u64 = 0;
        let mut r1: u64 = 0;
        loop {
            iterator_with_diff_stack_depth(low32(r1).cast_signed());
            r1 = 42;
            r6 += 1;
            if r6 >= 2 {
                break;
            }
        }
        0
    }

    holds!(consume_first_item_only, simplest_loop, widening_stack_size_bug => [LinuxSafe, XDP]);
    breaks!(missing_null_check_fail, wrong_sized_read_fail => [LinuxSafe, XDP]);
};

/// Signed ranges, memory accesses and independent scalar steps from
/// progs/bpf_iter_test_kern3.c:8.
const _: () = {
    #[inline(never)]
    fn read_before_slice(value_sum: &mut u32, value: Option<&[u8]>) -> u64 {
        let Some(value) = value else {
            return 0;
        };
        let v = low32(load32(value.as_ptr().wrapping_sub(4), 0));
        *value_sum = value_sum.wrapping_add(v);
        0
    }

    breaks!(read_before_slice => [LinuxSafe, XDP]);
};

/// Signed ranges, memory accesses and independent scalar steps from
/// progs/iters_num.c:9.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro sum($($name:ident($start:expr, $end:expr) => $add:literal;)+) {
        $(
            #[inline(never)]
            fn $name(
                res: &mut i64,) -> u64 {
                let mut sum: i64 = 0;
                bpf_for!(i in $start, $end => {
                    sum = sum.wrapping_add(i64::from(i));
                });
                *res = sum.wrapping_add($add);
                0
            }
        )+

        holds!($($name, )+ => [LinuxSafe, XDP]);
    }

    sum!(
        num_empty_zero(0, 0) => 1;
        num_empty_int_min(i32::MIN, i32::MIN) => 2;
        num_empty_int_max(i32::MAX, i32::MAX) => 3;
        num_empty_minus_one(-1, -1) => 4;
        num_simple_sum(0, 10) => 0;
        num_neg_sum(-10, 0) => 0;
        num_very_neg_sum(i32::MIN, i32::MIN + 2) => 0;
        num_very_big_sum(i32::MAX - 2, i32::MAX) => 0;
        num_neg_pos_sum(-3, 3) => 0;
    );
};

/// Signed ranges, memory accesses and independent scalar steps from
/// progs/iters_num.c:93.
const _: () = {
    #[inline(never)]
    fn num_succ_elem_cnt(res_succ_elem_cnt: &mut i64) -> u64 {
        let mut cnt: i32 = 0;
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(10).cast_signed();
        let mut numbers_0_value: i32 = 0;
        while !next_number(&mut numbers_0, &mut numbers_0_value).is_null() {
            cnt += 1;
        }

        *res_succ_elem_cnt = i64::from(cnt);
        0
    }

    #[inline(never)]
    fn num_overfetched_elem_cnt(res_overfetched_elem_cnt: &mut i64) -> u64 {
        let mut cnt: i32 = 0;
        let mut numbers_0: core::ops::Range<i32> =
            low32(0).cast_signed()..low32(5).cast_signed();
        let mut numbers_0_value: i32 = 0;
        for _i in 0..10 {
            if !next_number(&mut numbers_0, &mut numbers_0_value).is_null() {
                cnt += 1;
            }
        }

        *res_overfetched_elem_cnt = i64::from(cnt);
        0
    }

    #[inline(never)]
    fn num_fail_elem_cnt(res_fail_elem_cnt: &mut i64) -> u64 {
        let mut cnt: i32 = 0;
        let mut numbers_0: core::ops::Range<i32> =
            low32(100).cast_signed()..low32(10).cast_signed();
        let mut numbers_0_value: i32 = 0;
        for _i in 0..10 {
            if !next_number(&mut numbers_0, &mut numbers_0_value).is_null() {
                cnt += 1;
            }
        }

        *res_fail_elem_cnt = 20 + i64::from(cnt);
        0
    }

    holds!(num_succ_elem_cnt, num_overfetched_elem_cnt, num_fail_elem_cnt => [LinuxSafe, XDP]);
};
