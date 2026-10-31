//! Types: the typedefs, packed structs and unions, enumerations, size
//! casts, signed and unsigned casts, packed and unpacked arrays of
//! SystemVerilog, their member selects, part selects past either end,
//! assignment patterns and the queries of their geometry (`$bits`,
//! `$size`, `$dimensions`, `$left`, `$right`, `$high`, `$low`,
//! `$increment`), each design the shifts and masks the machine spells over
//! the integer that holds the packed value.
//!
//! The family gathers, below `tests`:
//!
//! - `svtypes/struct_simple.sv`, `svtypes/struct_array.sv`,
//!   `svtypes/struct_sizebits.sv`, `svtypes/union_simple.sv`,
//!   `svtypes/typedef_simple.sv`, `svtypes/typedef_package.sv`,
//!   `svtypes/typedef_param.sv`, `svtypes/typedef_struct.sv`,
//!   `svtypes/typedef_scopes.sv`, `svtypes/multirange_array.sv`,
//!   `svtypes/static_cast_simple.sv`, `svtypes/array_assign.sv`, each under the
//!   script `svtypes/generate_mk.py` writes for each `.sv` source beside which
//!   `svtypes` keeps zero `.ys` scripts (`prep -top top; async2sync; sat
//!   -enable_undef -verify -prove-asserts`): `top`, and `other` of
//!   `typedef_scopes.sv`.
//! - `svtypes/typedef_initial_and_assign.ys`: `top`.
//! - `svtypes/typedef_struct_port.ys`: `foo1` to `foo4`, `test_parser`, `top`.
//! - `svtypes/typedef_struct_global.ys`: `top`.
//! - `svtypes/typedef_memory.ys`, `svtypes/typedef_memory_2.ys`: `top`.
//! - `svtypes/logic_rom.ys`: `top`.
//! - `svtypes/enum_simple.ys`: `enum_simple`.
//! - `svtypes/struct_dynamic_range.ys`: `range_shift_mask`, `range_case`,
//!   `top`.
//! - `svtypes/multirange_subarray_access.ys`: `foo`.
//! - `svtypes/static_cast_negative.ys`, `svtypes/static_cast_nonconst.ys`,
//!   `svtypes/static_cast_verilog.ys`, `svtypes/static_cast_zero.ys`: `top`.
//! - `svtypes/array_assign_const_pattern_init.ys`,
//!   `svtypes/array_assign_flat_multidim_pattern.ys`,
//!   `svtypes/array_assign_packed_subpattern_init.ys`,
//!   `svtypes/array_assign_pattern_signed.ys`: `top`.
//! - `verilog/typedef_across_files.ys`: `top`.
//! - `verilog/typedef_const_shadow.ys` (`typedef_const_shadow.sv`): `top`.
//! - `verilog/typedef_legacy_conflict.ys`: `example`, `top`.
//! - `verilog/struct_access.ys` (`struct_access.sv`): `top`.
//! - `various/struct_access.ys` (`struct_access.sv`): `dut`.
//! - `various/param_struct.ys`: `dut`.
//! - `verilog/net_types.ys` (`net_types.sv`): `top`.
//! - `verilog/wire_and_var.ys` (`wire_and_var.sv`): `top`.
//! - `verilog/sign_array_query.ys`: its three designs `top`.
//! - `verilog/upto.ys`: `top`.
//! - `simple/arrays03.sv`: `pcktest1` to `pcktest4`.
//! - `various/signed.ys`: its first two designs `test_signed`;
//!   `various/rand_const.ys` (`various/rand_const.sv`): `top`.
//! - `verific/bounds.ys`: `test` of `verific/bounds.vhd` under `read -vhdl` and
//!   `read -vhdl2019`, and `test` of `verific/bounds.sv`;
//!   `verific/enum_values.ys` (`verific/enum_values.sv`): `top`.
//!
//! A packed struct, union or array reads as the unsigned integer of its
//! width, `u128` here, its last member at bit 0 and each member above the
//! members after it; a member reads through [`field`] and writes through
//! [`with`]. An index of a packed dimension `[left:right]` lands at the
//! position [`position`] gives, counted from `right`, and an index past
//! either end reads `x` and writes nowhere, bit by bit. An enumeration
//! reads as `const` items of its base type. A static assertion of the
//! source (`if (!(x)) $error(...)` at elaboration) reads as [`ended`] under
//! the failed condition. A system query of a declaration (`$bits`,
//! `$size`, ...) reads as the constant its declaration gives. A value a
//! design compares with `===` reads as its value bits and its `x` bits.

use super::*;

/// The mask of the low `width` bits of a packed value, for a `width` from 0
/// to 128.
const fn ones(width: u32) -> u128 {
    if width >= 128 {
        u128::MAX
    } else {
        1_u128.wrapping_shl(width).wrapping_sub(1)
    }
}

/// The `width` bits of the packed `value` from bit `offset` up.
const fn field(value: u128, offset: u32, width: u32) -> u128 {
    value.wrapping_shr(offset) & ones(width)
}

/// The packed `value` with its `width` bits from bit `offset` up replaced by
/// the low bits of `bits`.
const fn with(value: u128, offset: u32, width: u32, bits: u128) -> u128 {
    let mask = ones(width).wrapping_shl(offset);
    (value & !mask) | (bits.wrapping_shl(offset) & mask)
}

/// The position of `index` within the packed dimension `[left:right]`,
/// counted in elements from `right`, or `None` for an index past either
/// end.
const fn position(range: (i32, i32), index: i32) -> Option<u32> {
    let (left, right) = range;
    let distance = if left >= right {
        index.wrapping_sub(right)
    } else {
        right.wrapping_sub(index)
    };
    let length = left.abs_diff(right).wrapping_add(1);
    if distance >= 0 && distance.cast_unsigned() < length {
        Some(distance.cast_unsigned())
    } else {
        None
    }
}

/// The offset and width of the elements `[high:low]` of the dimension
/// `range` whose elements hold `element` bits each from bit `base` up, or
/// `None` where either end lies past the dimension.
const fn slice(
    range: (i32, i32),
    element: u32,
    base: u32,
    select: (i32, i32),
) -> Option<(u32, u32)> {
    match (position(range, select.0), position(range, select.1)) {
        (Some(_), Some(low)) => Some((
            base.wrapping_add(low.wrapping_mul(element)),
            select
                .0
                .abs_diff(select.1)
                .wrapping_add(1)
                .wrapping_mul(element),
        )),
        _ => None,
    }
}

/// `value` with the elements `slot` names replaced by `bits`, and unchanged
/// where the select lies past the dimension.
const fn put(value: u128, slot: Option<(u32, u32)>, bits: u128) -> u128 {
    match slot {
        Some((offset, width)) => with(value, offset, width, bits),
        None => value,
    }
}

/// `value` with the bits `[high:low]` of the one-bit dimension `range` from
/// bit `base` up replaced by `bits`, each bit past the dimension landing
/// nowhere.
const fn put_bits(
    value: u128,
    base: u32,
    range: (i32, i32),
    select: (i32, i32),
    bits: u128,
) -> u128 {
    let (high, low) = select;
    let step: i32 = if high >= low { 1 } else { -1 };
    let count = high.abs_diff(low).wrapping_add(1);
    let mut value = value;
    let mut k = 0_u32;
    while k < count {
        let index = low.wrapping_add(step.wrapping_mul(k.cast_signed()));
        if let Some(at) = position(range, index) {
            value = with(value, base.wrapping_add(at), 1, bits.wrapping_shr(k));
        }
        k = k.wrapping_add(1);
    }
    value
}

/// The bits `[high:low]` of the one-bit dimension `range` from bit `base`
/// up, as the value bits and the `x` bits of the select, each bit past the
/// dimension reading `x`.
const fn peek(
    value: u128,
    base: u32,
    range: (i32, i32),
    select: (i32, i32),
) -> (u128, u128) {
    let (high, low) = select;
    let step: i32 = if high >= low { 1 } else { -1 };
    let count = high.abs_diff(low).wrapping_add(1);
    let mut bits = 0_u128;
    let mut unknown = 0_u128;
    let mut k = 0_u32;
    while k < count {
        let index = low.wrapping_add(step.wrapping_mul(k.cast_signed()));
        match position(range, index) {
            Some(at) => {
                bits |= field(value, base.wrapping_add(at), 1).wrapping_shl(k);
            }
            None => unknown |= 1_u128.wrapping_shl(k),
        }
        k = k.wrapping_add(1);
    }
    (bits, unknown)
}

/// `svtypes/struct_simple.sv:1`, `top` (`BITS = 8`): the packed struct `s`
/// of `a`, `b` (`BITS` bits), the `byte c`, `x` and `y` (19 bits), the
/// signed `pack1` of the `integer a`, `b`, `c` and `d` (64 bits), and `s2`
/// of the `byte a` and the nested struct `b` of the bytes `x` and `y`; the
/// continuous assignments set members, `t = s.b`, and ten assertions state
/// the members, `pack1[15:8] == 8'hFF` among them. `sat -enable_undef
/// -verify -prove-asserts` proves them after `prep -top top` and
/// `async2sync`: the design holds.
const _: () = {
    const BITS: u32 = 8;
    const C_AT: u32 = 2;
    const B_AT: u32 = C_AT + 8;
    const A_AT: u32 = B_AT + BITS;

    #[inline(never)]
    fn top() {
        let mut s = 0_u128;
        s = with(s, A_AT, 1, ones(1));
        s = with(s, B_AT, BITS, ones(BITS));
        s = with(s, C_AT, 8, 0xAA);
        s = with(s, 1, 1, ones(1));
        let t = field(s, B_AT, BITS);
        let mut pack1 = 0_u128;
        pack1 = with(pack1, 32, 32, 42);
        pack1 = with(pack1, 16, 16, 0xAAAA);
        pack1 = with(pack1, 8, 8, ones(8));
        pack1 = with(pack1, 0, 8, 0x55);
        let mut s2 = 0_u128;
        s2 = with(s2, 8, 8, 0x42);
        asserted(field(s, A_AT, 1) == 0b1);
        asserted(field(s, C_AT, 8) == 0xAA);
        asserted(field(s, 1, 1) == 0b1);
        asserted(t == 0xFF);
        asserted(field(pack1, 32, 32) == 42);
        asserted(field(pack1, 16, 16) == 0xAAAA);
        asserted(field(pack1, 8, 8) == 0xFF);
        asserted(field(pack1, 8, 8) == 0xFF);
        asserted(field(pack1, 0, 8) == 0x55);
        asserted(field(s2, 8, 8) == 0x42);
    }

    holds!(top => [Verilog]);
};

/// `svtypes/struct_array.sv:3`, `top`: the packed structs `s` and `s_s` of
/// the 6-byte array `a` (`bit [5:0] [7:0]`, and `bit8_t [5:0]`) above the
/// 16-bit `b`, whose `initial` blocks write `a[2:1] = 16'h1234`, `a[5] =
/// 8'h42`, the index `a[-1]` past the end, which lands nowhere, `b = '1` and
/// `b[1:0] = '0`; the assertions state `64'h4200_0012_3400_FFFC`, the `x`
/// bits of `a[0][3:-4] === 8'h0x`, `b[23:16] === 8'hxx` and `b[19:12] ===
/// 8'hxf`. `sat -enable_undef -verify -prove-asserts` proves them after
/// `prep -top top` and `async2sync`: the design holds.
const _: () = {
    const A: (i32, i32) = (5, 0);
    const BYTE: (i32, i32) = (7, 0);
    const B: (i32, i32) = (15, 0);

    const S: u128 = {
        let mut s = 0_u128;
        s = put(s, slice(A, 8, 16, (2, 1)), 0x1234);
        s = put(s, slice(A, 8, 16, (5, 5)), 0x42);
        s = put(s, slice(A, 8, 16, (-1, -1)), 0);
        s = put(s, slice(B, 1, 0, (15, 0)), ones(16));
        put(s, slice(B, 1, 0, (1, 0)), 0)
    };

    const S_S: u128 = {
        let mut s_s = 0_u128;
        s_s = put(s_s, slice(A, 8, 16, (2, 1)), 0x1234);
        s_s = put(s_s, slice(A, 8, 16, (5, 5)), 0x42);
        s_s = put(s_s, slice(A, 8, 16, (-1, -1)), 0);
        s_s = put(s_s, slice(B, 1, 0, (15, 0)), ones(16));
        put(s_s, slice(B, 1, 0, (1, 0)), 0)
    };

    #[inline(always)]
    fn element(index: i32) -> u32 {
        match position(A, index) {
            Some(at) => at.wrapping_mul(8).wrapping_add(16),
            None => 0,
        }
    }

    #[inline(never)]
    fn top() {
        let mut k = 0_usize;
        while k < 2 {
            let value = if k == 0 { S } else { S_S };
            asserted(value == 0x4200_0012_3400_FFFC);
            asserted(peek(value, element(0), BYTE, (3, -4)) == (0x00, 0x0F));
            asserted(peek(value, 0, B, (23, 16)) == (0x00, 0xFF));
            asserted(peek(value, 0, B, (19, 12)) == (0x0F, 0xF0));
            k = k.wrapping_add(1);
        }
    }

    pending!(top => [Verilog]);
};

/// `svtypes/struct_array.sv:49` to `:110`, the 8-byte arrays above a 16-bit
/// `b`: `s2` (`bit [7:0] [7:0] a`, `bit [15:0] b`) writes `a[2:1] =
/// 16'h1234`, `a[5] = 8'h42`, `a[7] = '1`, `a[7][1:0] = '0`, `b = '1` and
/// `b[1:0] = '0`; `s3` (`bit [0:7] [7:0] a`, `bit [0:15] b`) and `s3_b`
/// (`bit [0:7] [0:7] a`) write the same bits through the ascending indices
/// `a[5:6]`, `a[2]`, `a[0]`, `a[0][1:0]` (`a[0][6:7]` for `s3_b`) and
/// `b[14:15]`. Each assertion states `80'hFC00_4200_0012_3400_FFFC`, which
/// `sat -enable_undef -verify -prove-asserts` proves after `prep -top top`
/// and `async2sync`: the design holds.
const _: () = {
    const VALUE: u128 = 0xFC00_4200_0012_3400_FFFC;

    const S2: u128 = {
        let a = (7, 0);
        let mut s2 = 0_u128;
        s2 = put(s2, slice(a, 8, 16, (2, 1)), 0x1234);
        s2 = put(s2, slice(a, 8, 16, (5, 5)), 0x42);
        s2 = put(s2, slice(a, 8, 16, (7, 7)), ones(8));
        s2 = put_bits(s2, 16 + 7 * 8, (7, 0), (1, 0), 0);
        s2 = put(s2, slice((15, 0), 1, 0, (15, 0)), ones(16));
        put(s2, slice((15, 0), 1, 0, (1, 0)), 0)
    };

    const S3: u128 = {
        let a = (0, 7);
        let mut s3 = 0_u128;
        s3 = put(s3, slice(a, 8, 16, (5, 6)), 0x1234);
        s3 = put(s3, slice(a, 8, 16, (2, 2)), 0x42);
        s3 = put(s3, slice(a, 8, 16, (0, 0)), ones(8));
        s3 = put_bits(s3, 16 + 7 * 8, (7, 0), (1, 0), 0);
        s3 = put(s3, slice((0, 15), 1, 0, (0, 15)), ones(16));
        put(s3, slice((0, 15), 1, 0, (14, 15)), 0)
    };

    const S3_B: u128 = {
        let a = (0, 7);
        let mut s3_b = 0_u128;
        s3_b = put(s3_b, slice(a, 8, 16, (5, 6)), 0x1234);
        s3_b = put(s3_b, slice(a, 8, 16, (2, 2)), 0x42);
        s3_b = put(s3_b, slice(a, 8, 16, (0, 0)), ones(8));
        s3_b = put_bits(s3_b, 16 + 7 * 8, (0, 7), (6, 7), 0);
        s3_b = put(s3_b, slice((0, 15), 1, 0, (0, 15)), ones(16));
        put(s3_b, slice((0, 15), 1, 0, (14, 15)), 0)
    };

    #[inline(never)]
    fn top() {
        asserted(S2 == VALUE);
        asserted(S3 == VALUE);
        asserted(S3_B == VALUE);
    }

    holds!(top => [Verilog]);
};

/// `svtypes/struct_array.sv:111` to `:212`, the three-dimensional arrays:
/// `s3_lll` (`bit [0:7] [0:1] [0:3] a`), `s3_lbl` (`[0:7] [1:0] [0:3]`),
/// `s3_lbl_s` (the same through `bit3l_t [0:7] [1:0]`), `s3_llb` (`[0:7]
/// [0:1] [3:0]`) and `s3_off` (`[-10:-3] [-2:-1] [5:2]`) write the bytes
/// through `a[5:6]`, `a[2]` and `a[0]` (`a[-5:-4]`, `a[-8]`, `a[-10]`) and
/// clear the two low bits of `a[0]` through `a[0][1][2:3]`, `a[0][0][2:3]`,
/// `a[0][1][1:0]` and `a[-10][-1][3:0]`, whose bits 1 and 0 lie past `[5:2]`
/// and land nowhere. Each assertion states `80'hFC00_4200_0012_3400_FFFC`,
/// which `sat -enable_undef -verify -prove-asserts` proves after `prep -top
/// top` and `async2sync`: the design holds.
const _: () = {
    const VALUE: u128 = 0xFC00_4200_0012_3400_FFFC;

    /// The struct of the outer dimension `outer` of bytes, the middle
    /// dimension `middle` of nibbles and the inner dimension `inner`, whose
    /// last write clears `[high:low]` of `a[first][second]`.
    const fn three(
        outer: (i32, i32),
        middle: (i32, i32),
        inner: (i32, i32),
        writes: [(i32, i32); 3],
        last: (i32, i32, (i32, i32)),
    ) -> u128 {
        let mut s = 0_u128;
        s = put(s, slice(outer, 8, 16, writes[0]), 0x1234);
        s = put(s, slice(outer, 8, 16, writes[1]), 0x42);
        s = put(s, slice(outer, 8, 16, writes[2]), ones(8));
        let (first, second, bits) = last;
        if let Some((byte, _)) = slice(outer, 8, 16, (first, first)) {
            if let Some((nibble, _)) = slice(middle, 4, byte, (second, second))
            {
                s = put_bits(s, nibble, inner, bits, 0);
            }
        }
        s = put(s, slice((0, 15), 1, 0, (0, 15)), ones(16));
        put(s, slice((0, 15), 1, 0, (14, 15)), 0)
    }

    const LADDER: [(i32, i32); 3] = [(5, 6), (2, 2), (0, 0)];
    const S3_LLL: u128 = three((0, 7), (0, 1), (0, 3), LADDER, (0, 1, (2, 3)));
    const S3_LBL: u128 = three((0, 7), (1, 0), (0, 3), LADDER, (0, 0, (2, 3)));
    const S3_LBL_S: u128 =
        three((0, 7), (1, 0), (0, 3), LADDER, (0, 0, (2, 3)));
    const S3_LLB: u128 = three((0, 7), (0, 1), (3, 0), LADDER, (0, 1, (1, 0)));
    const S3_OFF: u128 = three(
        (-10, -3),
        (-2, -1),
        (5, 2),
        [(-5, -4), (-8, -8), (-10, -10)],
        (-10, -1, (3, 0)),
    );

    #[inline(never)]
    fn top() {
        asserted(S3_LLL == VALUE);
        asserted(S3_LBL == VALUE);
        asserted(S3_LBL_S == VALUE);
        asserted(S3_LLB == VALUE);
        asserted(S3_OFF == VALUE);
    }

    holds!(top => [Verilog]);
};

/// `svtypes/struct_array.sv:214` to `:298`, the unpacked arrays within
/// packed structs, which Yosys packs: `s4` (`bit [7:0] a [7:0]`, the
/// descending writes of `s2`), `s5` (`bit [7:0] a [0:7]`), `s5_b` (`bit
/// [0:7] a [0:7]`, clearing `a[0][6:7]`) and `s6` (`bit [7:0] a [8]`, the
/// ascending range `[0:7]`). Each assertion states
/// `80'hFC00_4200_0012_3400_FFFC`, which `sat -enable_undef -verify
/// -prove-asserts` proves after `prep -top top` and `async2sync`: the design
/// holds.
const _: () = {
    const VALUE: u128 = 0xFC00_4200_0012_3400_FFFC;

    const fn bytes(
        a: (i32, i32),
        bits: (i32, i32),
        writes: [(i32, i32); 3],
        clear: (i32, i32),
        b: (i32, i32),
        b_clear: (i32, i32),
    ) -> u128 {
        let mut s = 0_u128;
        s = put(s, slice(a, 8, 16, writes[0]), 0x1234);
        s = put(s, slice(a, 8, 16, writes[1]), 0x42);
        s = put(s, slice(a, 8, 16, writes[2]), ones(8));
        if let Some((byte, _)) = slice(a, 8, 16, writes[2]) {
            s = put_bits(s, byte, bits, clear, 0);
        }
        s = put(s, slice(b, 1, 0, b), ones(16));
        put(s, slice(b, 1, 0, b_clear), 0)
    }

    const S4: u128 = bytes(
        (7, 0),
        (7, 0),
        [(2, 1), (5, 5), (7, 7)],
        (1, 0),
        (15, 0),
        (1, 0),
    );
    const S5: u128 = bytes(
        (0, 7),
        (7, 0),
        [(5, 6), (2, 2), (0, 0)],
        (1, 0),
        (0, 15),
        (14, 15),
    );
    const S5_B: u128 = bytes(
        (0, 7),
        (0, 7),
        [(5, 6), (2, 2), (0, 0)],
        (6, 7),
        (0, 15),
        (14, 15),
    );
    const S6: u128 = bytes(
        (0, 7),
        (7, 0),
        [(5, 6), (2, 2), (0, 0)],
        (1, 0),
        (0, 15),
        (14, 15),
    );

    #[inline(never)]
    fn top() {
        asserted(S4 == VALUE);
        asserted(S5 == VALUE);
        asserted(S5_B == VALUE);
        asserted(S6 == VALUE);
    }

    holds!(top => [Verilog]);
};

/// `svtypes/struct_sizebits.sv:3`, `top` (from `tests/sat/sizebits.sv`): the
/// packed struct `s` of `t`, `x` (`[5:2]`), `sy` (`sy_t`, `logic [2:7]
/// [3:0] y`) and the union `sz` of `z` (`[7:2] [2:9] [1:4]`) and `z2`, 221
/// bits in all; the assertions state `$dimensions`, `$size`, `$bits`,
/// `$high`, `$low`, `$left`, `$right` and `$increment` of each member and
/// select, with the dimension argument and with its default. `sat
/// -enable_undef
/// -verify -prove-asserts` proves them after `prep -top top` and
/// `async2sync`: the design holds.
const _: () = {
    const X: [(i32, i32); 1] = [(5, 2)];
    const Y: [(i32, i32); 2] = [(2, 7), (3, 0)];
    const Z: [(i32, i32); 3] = [(7, 2), (2, 9), (1, 4)];

    const fn size(dims: &[(i32, i32)], dimension: usize) -> i32 {
        let (left, right) = dims[dimension.wrapping_sub(1)];
        left.abs_diff(right).cast_signed().wrapping_add(1)
    }

    const fn high(dims: &[(i32, i32)], dimension: usize) -> i32 {
        let (left, right) = dims[dimension.wrapping_sub(1)];
        if left > right { left } else { right }
    }

    const fn low(dims: &[(i32, i32)], dimension: usize) -> i32 {
        let (left, right) = dims[dimension.wrapping_sub(1)];
        if left < right { left } else { right }
    }

    const fn left(dims: &[(i32, i32)], dimension: usize) -> i32 {
        dims[dimension.wrapping_sub(1)].0
    }

    const fn right(dims: &[(i32, i32)], dimension: usize) -> i32 {
        dims[dimension.wrapping_sub(1)].1
    }

    const fn increment(dims: &[(i32, i32)], dimension: usize) -> i32 {
        let (left, right) = dims[dimension.wrapping_sub(1)];
        if left >= right { 1 } else { -1 }
    }

    const fn bits(dims: &[(i32, i32)]) -> i32 {
        let mut product = 1_i32;
        let mut k = 0_usize;
        while k < dims.len() {
            product = product.wrapping_mul(size(dims, k.wrapping_add(1)));
            k = k.wrapping_add(1);
        }
        product
    }

    const fn after(dims: &[(i32, i32)]) -> &[(i32, i32)] {
        dims.split_at(1).1
    }

    const S_SIZE: i32 = 1 + bits(&X) + bits(&Y) + bits(&Z);

    #[inline(never)]
    fn top() {
        let (y, z) = (&Y[..], &Z[..]);
        let (y2, z3, z33) = (after(y), after(z), after(after(z)));
        let (s_dimensions, t_dimensions, xxx_dimensions) = (1, 1, 1);
        asserted(s_dimensions == 1);
        asserted(X.len() == 1);
        asserted(t_dimensions == 1);
        asserted(xxx_dimensions == 1);
        asserted(Y.len() == 2);
        asserted(y2.len() == 1);
        asserted(Z.len() == 3);
        asserted(z3.len() == 2);
        asserted(z33.len() == 1);
        asserted(S_SIZE == 1 + size(&X, 1) + bits(y) + bits(z));
        asserted(S_SIZE == 1 + 4 + 6 * 4 + 6 * 8 * 4);
        asserted(size(&X, 1) == 4);
        asserted(size(&X, 1) * 3 == 3 * 4);
        asserted(size(y, 1) == 6);
        asserted(size(y, 1) == 6);
        asserted(size(y, 1 + 1) == 4);
        asserted(size(y2, 1) == 4);
        asserted(size(z, 1) == 6);
        asserted(size(z, 1) == 6);
        asserted(size(z, 2) == 8);
        asserted(size(z, 3) == 4);
        asserted(size(z3, 1) == 8);
        asserted(size(z33, 1) == 4);
        asserted(bits(&X) == 4);
        asserted(bits(y) == 4 * 6);
        asserted(bits(z) == 4 * 6 * 8);
        asserted(high(&X, 1) == 5);
        asserted(high(y, 1) == 7);
        asserted(high(y, 1) == 7);
        asserted(high(y, 1 + 1) == 3);
        asserted(high(z, 1) == 7);
        asserted(high(z, 1) == 7);
        asserted(high(z, 2) == 9);
        asserted(high(z, 3) == 4);
        asserted(high(z3, 1) == 9);
        asserted(high(z33, 1) == 4);
        asserted(high(z3, 2) == 4);
        asserted(low(&X, 1) == 2);
        asserted(low(y, 1) == 2);
        asserted(low(y, 1) == 2);
        asserted(low(y, 1 + 1) == 0);
        asserted(low(z, 1) == 2);
        asserted(low(z, 1) == 2);
        asserted(low(z, 2) == 2);
        asserted(low(z, 3) == 1);
        asserted(low(z3, 1) == 2);
        asserted(low(z33, 1) == 1);
        asserted(low(z3, 2) == 1);
        asserted(left(&X, 1) == 5);
        asserted(left(y, 1) == 2);
        asserted(left(y, 1) == 2);
        asserted(left(y, 1 + 1) == 3);
        asserted(left(z, 1) == 7);
        asserted(left(z, 1) == 7);
        asserted(left(z, 2) == 2);
        asserted(left(z, 3) == 1);
        asserted(left(z3, 1) == 2);
        asserted(left(z33, 1) == 1);
        asserted(left(z3, 2) == 1);
        asserted(right(&X, 1) == 2);
        asserted(right(y, 1) == 7);
        asserted(right(y, 1) == 7);
        asserted(right(y, 1 + 1) == 0);
        asserted(right(z, 1) == 2);
        asserted(right(z, 1) == 2);
        asserted(right(z, 2) == 9);
        asserted(right(z, 3) == 4);
        asserted(right(z3, 1) == 9);
        asserted(right(z33, 1) == 4);
        asserted(right(z3, 2) == 4);
        asserted(increment(&X, 1) == 1);
        asserted(increment(y, 1) == -1);
        asserted(increment(y, 1) == -1);
        asserted(increment(y, 1 + 1) == 1);
        asserted(increment(z, 1) == 1);
        asserted(increment(z, 1) == 1);
        asserted(increment(z, 2) == -1);
        asserted(increment(z, 3) == -1);
        asserted(increment(z3, 1) == -1);
        asserted(increment(z33, 1) == -1);
        asserted(increment(z3, 2) == -1);
    }

    pending!(top => [Verilog]);
};

/// `svtypes/union_simple.sv:1`, `top`: the packed union `w_t` of the `int
/// x` and the struct `byte4_t y` takes `w.x = 'h42`, read back as `w.y.d`;
/// the union `instruction_t` of the RISC-V formats `R_t`, `I_t` and `U_t`
/// holds `ir1 = 32'h0AA01EB7` (`lui t4,0xAA01`), whose `opcode`, `rd` and
/// `imm` read the same through each format and through the struct `s1` of
/// `ir` and `state = '1`; the anonymous union `u` takes `u.word = 'h42`,
/// read back as `u.byte4.d`. `sat -enable_undef -verify -prove-asserts`
/// proves the thirteen assertions after `prep -top top` and `async2sync`:
/// the design holds.
const _: () = {
    #[inline(never)]
    fn top() {
        let w = with(0, 0, 32, 0x42);
        asserted(field(w, 0, 8) == 0x42);
        let ir1 = with(0, 0, 32, 0x0AA0_1EB7);
        let s1 = with(with(0, 4, 32, ir1), 0, 4, ones(4));
        asserted(field(ir1, 0, 7) == 0x37);
        asserted(field(ir1, 0, 7) == 0x37);
        asserted(field(ir1, 7, 5) == 29);
        asserted(field(ir1, 7, 5) == 29);
        asserted(field(ir1, 12, 20) == 0xAA01);
        asserted(field(s1, 4, 7) == 0x37);
        asserted(field(s1, 4, 7) == 0x37);
        asserted(field(s1, 11, 5) == 29);
        asserted(field(s1, 11, 5) == 29);
        asserted(field(s1, 16, 20) == 0xAA01);
        asserted(field(s1, 0, 4) == 0b1111);
        let u = with(0, 0, 32, 0x42);
        asserted(field(u, 0, 8) == 0x42);
    }

    holds!(top => [Verilog]);
};

/// `svtypes/typedef_simple.sv:1`, `top`: the typedefs `uint2_t`, `int4_t`,
/// `int8_t` and `char_t` hold `int2 = 2'b10`, `int4 = -1`, `int8 = int4`
/// and `ch = int8`, the last two extending the sign of `int4`.
/// `svtypes/typedef_param.sv:1`, `top`: the same values as a parameter and
/// three localparams, each checked by a static assertion that `$error`s at
/// elaboration where it fails. `svtypes/typedef_package.sv:7`, `top`: the
/// package types `pkg::uint8_t` and `pkg::enum8_t` hold `a = 8'hAA` and
/// `b_enum = pkg::bb`, and `pkg::PCONST` and `pkg::PCONST_COPY` take
/// `pkg::cc`. `sat -enable_undef -verify -prove-asserts` proves the
/// assertions after `prep -top top` and `async2sync`: each design holds.
const _: () = {
    #[inline(never)]
    fn typedef_simple() {
        let int2 = 0b10_u8;
        let int4 = low((-1_i64).cast_unsigned(), 4);
        let int8 = low(sext(int4, 4), 8);
        let ch = int8;
        asserted(int2 == 0b10);
        asserted(int4 == 0b1111);
        asserted(int8 == 0b1111_1111);
        asserted(ch == 0b1111_1111);
    }

    const INT2: u8 = 0b10;
    const INT4: i8 = -1;
    const INT8: i8 = INT4;
    const CH: i8 = INT8;

    #[inline(never)]
    fn typedef_param() {
        if !(INT2 == 0b10) {
            ended();
        }
        if !(INT4.cast_unsigned() & 0xF == 0b1111) {
            ended();
        }
        if !(INT8.cast_unsigned() == 0b1111_1111) {
            ended();
        }
        if !(CH.cast_unsigned() == 0b1111_1111) {
            ended();
        }
    }

    const BB: u8 = 0xBB;
    const CC: u8 = 0xCC;
    const PCONST: u8 = CC;
    const PCONST_COPY: u8 = PCONST;

    #[inline(never)]
    fn typedef_package() {
        let a = 0xAA_u8;
        let b_enum = BB;
        asserted(a == 0xAA);
        asserted(b_enum == 0xBB);
        asserted(PCONST == CC);
        asserted(PCONST_COPY == CC);
    }

    holds!(typedef_simple, typedef_param, typedef_package => [Verilog]);
};

/// `svtypes/typedef_struct.sv:7`, `top`: the struct `s_t` of `bit a`,
/// `logic[7:0] b`, `t_t t` and the package struct `p::p_t ps` (33 bits),
/// its alias `s1_t`, and `ps` of the bytes `a` and `b`; `s.a = '1`, `s.b =
/// '1`, `s.t = 8'h55`, `s1 = s`, `ps = {8'hAA, 8'h55}` and `s.ps = ps`, and
/// eight assertions state the members. `sat -enable_undef -verify
/// -prove-asserts` proves them after `prep -top top` and `async2sync`: the
/// design holds.
const _: () = {
    #[inline(never)]
    fn top() {
        let mut ps = 0_u128;
        ps = with(ps, 8, 8, 0xAA);
        ps = with(ps, 0, 8, 0x55);
        let mut s = 0_u128;
        s = with(s, 32, 1, ones(1));
        s = with(s, 24, 8, ones(8));
        s = with(s, 16, 8, 0x55);
        s = with(s, 0, 16, ps);
        let s1 = s;
        asserted(field(s, 32, 1) == 0b1);
        asserted(field(s, 24, 8) == 0xFF);
        asserted(field(s, 16, 8) == 0x55);
        asserted(field(s1, 16, 8) == 0x55);
        asserted(field(ps, 8, 8) == 0xAA);
        asserted(field(ps, 0, 8) == 0x55);
        asserted(field(s, 8, 8) == 0xAA);
        asserted(field(s, 0, 8) == 0x55);
    }

    holds!(top => [Verilog]);
};

/// `svtypes/typedef_scopes.sv:5`, `top`: the global typedefs truncate
/// `u4_i = 8'hA5` to `4'h5` and hold `enum4_i = s0`; the module typedefs
/// truncate `inner_i1 = 8'h5A` to `4'hA` and number `s2 = 2`, `s3`, `s4`;
/// `T` of `W = 5` holds 5 bits; the block `genblock` shadows `inner_type`
/// with 8 bits (`inner_gb_i = 8'hA5`), `inner_enum_t` with `s5 = 5` to `s7`,
/// copies `outer_uint4_t` into `mystruct_t` (4 bits), and its `W = 10`
/// widens `x` and `z` of `shadow_t` to 10 bits beside the 5 bits of `y`
/// (`typedef T U`); past the block, `inner_i2 = 8'h42` truncates to `4'h2`
/// and `inner_enum2 = s4`. `svtypes/typedef_scopes.sv:68`, `other`: the
/// typedef `between_t` holds `a = 8'h42`. `sat -enable_undef -verify
/// -prove-asserts` proves every assertion of `top` after `prep -top top`
/// and `async2sync`: each design holds.
const _: () = {
    const S0: u8 = 0;
    const S3: u8 = 3;
    const S4: u8 = 4;
    const W: u32 = 5;

    #[inline(never)]
    fn top() {
        let u4_i = low(0xA5, 4);
        let enum4_i = S0;
        asserted(u4_i == 0x5);
        asserted(enum4_i == 0b0);
        let inner_i1 = low(0x5A, 4);
        let inner_enum1 = S3;
        asserted(inner_i1 == 0xA);
        asserted(inner_enum1 == 0x3);
        let x_bits = W;
        asserted(x_bits == 5);
        {
            const S7: u8 = 7;
            const INNER_CONST: u64 = 0xA5;
            let inner_gb_i = low(INNER_CONST, 8);
            let inner_gb_enum1 = S7;
            asserted(inner_gb_i == 0xA5);
            asserted(inner_gb_enum1 == 0x7);
            let mystruct_bits = 4;
            asserted(mystruct_bits == 4);
            const W: u32 = 10;
            let (shadow_x, shadow_y, shadow_z) = (W, x_bits, W);
            asserted(shadow_x == 10);
            asserted(shadow_y == 5);
            asserted(shadow_z == 10);
        }
        let inner_i2 = low(0x42, 4);
        let inner_enum2 = S4;
        asserted(inner_i2 == 0x2);
        asserted(inner_enum2 == 0x4);
    }

    #[inline(never)]
    fn other() {
        let a = 0x42_u8;
        asserted(a == 0x42);
    }

    holds!(top, other => [Verilog]);
};

/// `svtypes/typedef_initial_and_assign.ys`, `top`: the variables `var_1` to
/// `var_11` of `user_t` and `pkg::pkg_user_t`, plain and under `var`, take
/// `0` through a continuous assignment, a declaration value or an `initial`
/// block, the nets `wire_1` to `wire_4` take `0`, and the module asserts each
/// (the source asserts `wire_3` beside `wire_1`); `var_12` to `var_19` take
/// both a procedural value and `assign var = 1`, and `read_verilog` logs the
/// eight warnings the script expects (`reg '\var_12' is assigned in a
/// continuous assignment` and its twins). `sat -verify -tempinduct
/// -prove-asserts -show-all` proves the assertions after `hierarchy`,
/// `proc`, `opt` and `async2sync`: the design holds.
const _: () = {
    #[inline(never)]
    fn top() {
        let vars = [false; 11];
        let mut k = 0_usize;
        while k < 11 {
            asserted(!vars[k]);
            k = k.wrapping_add(1);
        }
        let (_wire_1, wire_2, wire_3, wire_4) = (false, false, false, false);
        asserted(!wire_3);
        asserted(!wire_2);
        asserted(!wire_3);
        asserted(!wire_4);
        let _assigned = [true; 8];
    }

    holds!(top => [Verilog]);
};

/// `svtypes/typedef_struct_port.ys`, `top`: the package struct `p::p_t`
/// passes `ps` and `body` into the input ports of `foo1` and `foo2`, which
/// copy them to their outputs, the package typedef `p::l_t` and the local
/// aliases `local_alias`, `sl_t` and `local_alias_st` pass `l_s`, `sl_s` and
/// `lsl_s` into `foo3` and `foo4`, and `const logic j = 1'b1`; the
/// assertions state each value. `test_parser`: the ports take their
/// signedness from the port or the net declaration, so `8'b10001111` reads
/// as `143` through `a`, `e`, `f` and `i` and as `-113` through `b`, `c`,
/// `d`, `g` and `h`. `sat -verify -tempinduct -prove-asserts -show-all`
/// proves the assertions of each module after `hierarchy`, `proc`, `opt`
/// and `async2sync`: the design holds.
const _: () = {
    #[inline(always)]
    fn foo1(p: u16) -> u16 {
        p
    }

    #[inline(always)]
    fn foo2(p: u16) -> u16 {
        p
    }

    #[inline(always)]
    fn foo3(p: u32) -> u32 {
        p
    }

    #[inline(always)]
    fn foo4(p: u16) -> u16 {
        p
    }

    #[inline(never)]
    fn top() {
        let ps = with(with(0, 8, 8, 0xAA), 0, 8, 0x55);
        let _ = foo1(u16::from_le_bytes([0x55, 0xAA]));
        let body = with(with(0, 8, 8, 0xBB), 0, 8, 0x66);
        let _ = foo2(u16::from_le_bytes([0x66, 0xBB]));
        let l_s = 0xAAAA_AAAA_u32;
        let _ = foo3(l_s);
        let sl_s = 0xBBBB_u16;
        let _ = foo4(sl_s);
        let lsl_s = 0xCCCC_u16;
        let _ = foo4(lsl_s);
        let j = true;
        asserted(0xAA == field(ps, 8, 8));
        asserted(0x55 == field(ps, 0, 8));
        asserted(0xBB == field(body, 8, 8));
        asserted(0x66 == field(body, 0, 8));
        asserted(0xAAAA_AAAA == l_s);
        asserted(0xBBBB == sl_s);
        asserted(0xCCCC == lsl_s);
        asserted(j);
    }

    #[inline(never)]
    fn test_parser() {
        let value = 0b1000_1111_u64;
        let unsigned = i64::from(value.to_le_bytes()[0]);
        let signed = sext(value, 8).cast_signed();
        let [a, e, f, i] = [unsigned; 4];
        let [b, c, d, g, h] = [signed; 5];
        asserted(143 == a);
        asserted(-113 == b);
        asserted(-113 == c);
        asserted(-113 == d);
        asserted(143 == e);
        asserted(143 == f);
        asserted(-113 == g);
        asserted(-113 == h);
        asserted(143 == i);
    }

    holds!(top, test_parser => [Verilog]);
};

/// `svtypes/typedef_struct_global.ys`, `top`: the global packed struct
/// `Vec_2_B` of `y` and `x` types `two_dee`, and `wire foo = two_dee.x`
/// reads its undriven bit 0; `read_verilog -sv` reads the design: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top() -> bool {
        let two_dee = 0_u128;
        field(two_dee, 0, 1) != 0
    }

    holds!(top => [Verilog]);
};

/// `svtypes/typedef_memory.ys` (`ram16x4_t`, an unpacked typedef of 16
/// nibbles) and `svtypes/typedef_memory_2.ys` (`nibble mem[0:15]`), `top`:
/// one clocked process writes `mem[addr] <= wdata` under `wen` and reads
/// `rdata <= mem[addr]`, the contents before the edge; `select -assert-count
/// 1 t:$mem_v2 r:SIZE=16 %i r:WIDTH=4 %i` finds one memory after `prep -top
/// top`: each design holds.
const _: () = {
    #[inline(never)]
    fn typedef_memory(
        addr: u8,
        wdata: u8,
        wen: bool,
        mem: &mut [u8; 16],
    ) -> u8 {
        let rdata = mem[usize::from(addr & 0xF)];
        if wen {
            mem[usize::from(addr & 0xF)] = wdata & 0xF;
        }
        rdata
    }

    #[inline(never)]
    fn typedef_memory_2(
        addr: u8,
        wdata: u8,
        wen: bool,
        mem: &mut [u8; 16],
    ) -> u8 {
        let rdata = mem[usize::from(addr & 0xF)];
        if wen {
            mem[usize::from(addr & 0xF)] = wdata & 0xF;
        }
        rdata
    }

    holds!(typedef_memory, typedef_memory_2 => [Verilog]);
};

/// `svtypes/logic_rom.ys` (`logic_rom.sv`), `top`: an `initial` loop fills
/// the 16 bytes of `mem` with their indices, and `data = mem[addr]`; `select
/// -assert-count 1 t:$mem_v2 r:SIZE=16 %i r:WIDTH=8 %i` finds one memory
/// after `prep -top top`: the design holds.
const _: () = {
    #[inline(never)]
    fn top(addr: u8) -> u8 {
        let mut mem = [0_u8; 16];
        let mut i = 0_u8;
        while i < 16 {
            mem[usize::from(i)] = i;
            i = i.wrapping_add(1);
        }
        mem[usize::from(addr & 0xF)]
    }

    holds!(top => [Verilog]);
};

/// `svtypes/enum_simple.ys` (`enum_simple.sv`), `enum_simple`: the clocked
/// process walks the `int` enumeration `test_enum` through `s0` to `s3` and
/// the 2-bit `states_t state` through `ts0`, `ts1`, `ts2`, both reset by
/// `rst` (`s3`, `ts0`), each with `assert(1'b0)` in its unreachable `else`,
/// and the combinational process asserts `state != 2'h3`, `s0 == '0`, `ts0
/// == '0` and `enum_const == ts1`. `sat -verify -seq 1 -set-at 1 rst 1
/// -tempinduct -prove-asserts -show-all` proves the assertions from the
/// reset after `hierarchy`, `proc`, `opt` and `async2sync`: the reset step
/// lands on values the assertions admit, and a step from such values lands
/// on such values: the design holds.
const _: () = {
    const S0: u32 = 0;
    const S1: u32 = 1;
    const S2: u32 = 2;
    const S3: u32 = 3;
    const TS0: u8 = 0;
    const TS1: u8 = 1;
    const TS2: u8 = 2;
    const ENUM_CONST: u8 = TS1;

    #[inline(always)]
    fn admitted(test_enum: u32, state: u8) -> bool {
        test_enum <= S3 && state != 0x3
    }

    #[inline(always)]
    fn step(rst: bool, test_enum: u32, state: u8) -> (u32, u8) {
        if rst {
            return (S3, TS0);
        }
        let test_enum = match test_enum {
            S0 => S1,
            S1 => S2,
            S2 => S3,
            S3 => S0,
            _ => test_enum,
        };
        let state = match state {
            TS0 => TS1,
            TS1 => TS2,
            TS2 => TS0,
            _ => state,
        };
        (test_enum, state)
    }

    #[inline(never)]
    fn enum_simple(rst: bool, test_enum: u32, state: u8) -> (u32, u8) {
        let state = state & 3;
        let next = step(rst, test_enum, state);
        let reset = step(true, test_enum, state);
        asserted(admitted(reset.0, reset.1));
        if admitted(test_enum, state) {
            asserted(admitted(next.0, next.1));
        }
        asserted(S0 == 0);
        asserted(TS0 == 0);
        asserted(ENUM_CONST == TS1);
        next
    }

    holds!(enum_simple => [Verilog]);
};

/// `svtypes/multirange_array.sv:3`, `top`: the static assertions state the
/// `$bits` of the unpacked, packed and mixed arrays `a` to `i`, `3`, `15`,
/// `105`, `3`, `15`, `105`, `9`, `225` and `11025`, each `$error`ing at
/// elaboration where it fails; `prep -top top` and `sat -enable_undef
/// -verify -prove-asserts` pass: the design holds.
const _: () = {
    #[inline(never)]
    fn top() {
        let bits = [
            (3, 3),
            (3 * 5, 15),
            (3 * 5 * 7, 105),
            (3, 3),
            (3 * 5, 15),
            (3 * 5 * 7, 105),
            (3 * 3, 9),
            (3 * 5 * 3 * 5, 225),
            (3 * 5 * 7 * 3 * 5 * 7, 11025),
        ];
        let mut k = 0_usize;
        while k < bits.len() {
            if !(bits[k].0 == bits[k].1) {
                ended();
            }
            k = k.wrapping_add(1);
        }
    }

    holds!(top => [Verilog]);
};

/// `svtypes/multirange_subarray_access.ys`, `foo`: `assign b = a[0][0]`
/// reads two indices of the three-dimensional unpacked `a` into the
/// unpacked `b`. Yosys ends the design at the assignment (`Insufficient
/// number of array indices for a.`, `logger -expect error`): the design
/// breaks.
const _: () = {
    #[inline(never)]
    fn foo() -> [bool; 2] {
        let mut a = [[[false; 2]; 5]; 7];
        a[0][0][0] = false;
        a[0][0][1] = true;
        ended();
        a[0][0]
    }

    breaks!(foo => [Verilog]);
};

/// `svtypes/static_cast_simple.sv:1`, `top`: `(a * b) >> 8` of the 8-bit
/// `16` overflows into `0`, while `16'(a) * b` widens into `1`; `(P +
/// 1)'(a)` and `(P + 1)'(d - 2)` cast into 17 bits; the size casts `4'(s0)`
/// and `9'(s1)` keep the sign of a signed operand and the casts
/// `unsigned'()` and `signed'()` set it, so the outputs extend with ones or
/// zeros as the assertions state. `sat -enable_undef -verify -prove-asserts`
/// proves them after `prep -top top` and `async2sync`: the design holds.
const _: () = {
    const P: u32 = 16;

    #[inline(never)]
    fn top() {
        let (a, b) = (16_u64, 16_u64);
        let c = low(a.wrapping_mul(b), 8) >> 8;
        let d = low(low(a, 16).wrapping_mul(b), 16) >> 8;
        asserted(c == 0b0000_0000);
        asserted(d == 0b0000_0001);
        asserted(low(a, P + 1) == 0b0_0000_0000_0001_0000);
        asserted(low(d.wrapping_sub(2), P + 1) == 0b1_1111_1111_1111_1111);
        let s0 = low(1_u64.wrapping_neg(), 8);
        let s1 = low(sext(low(s0, 4), 4), 8);
        let s2 = low(low(s0, 4), 8);
        let u0 = low(1_u64.wrapping_neg(), 8);
        let u1 = low(low(u0, 4), 8);
        let u2 = low(sext(low(u0, 4), 4), 8);
        let u3 = low(sext(low(s0, 4), 4), 8);
        let u4 = low(low(u0, 4), 8);
        let u5 = low(sext(low(1_u64.wrapping_neg(), 4), 4), 8);
        let u6 = low(low(1_u64.wrapping_neg(), 4), 8);
        asserted(s0 == 0b1111_1111);
        asserted(s1 == 0b1111_1111);
        asserted(s2 == 0b0000_1111);
        asserted(u0 == 0b1111_1111);
        asserted(u1 == 0b0000_1111);
        asserted(u2 == 0b1111_1111);
        asserted(u3 == 0b1111_1111);
        asserted(u4 == 0b0000_1111);
        asserted(u5 == 0b1111_1111);
        asserted(u6 == 0b0000_1111);
        let n0 = low(sext(s1, 8), 9);
        let n1 = low(sext(s2, 8), 9);
        let n2 = low(sext(s1, 8), 9);
        let n3 = low(sext(s2, 8), 9);
        let n4 = low(s1, 9);
        let n5 = low(s2, 9);
        let n6 = low(u0, 9);
        let n7 = low(u1, 9);
        let n8 = low(sext(u0, 8), 9);
        let n9 = low(sext(u1, 8), 9);
        asserted(n0 == 0b1_1111_1111);
        asserted(n1 == 0b0_0000_1111);
        asserted(n2 == 0b1_1111_1111);
        asserted(n3 == 0b0_0000_1111);
        asserted(n4 == 0b0_1111_1111);
        asserted(n5 == 0b0_0000_1111);
        asserted(n6 == 0b0_1111_1111);
        asserted(n7 == 0b0_0000_1111);
        asserted(n8 == 0b1_1111_1111);
        asserted(n9 == 0b0_0000_1111);
    }

    holds!(top => [Verilog]);
};

/// `svtypes/static_cast_negative.ys` and `svtypes/static_cast_zero.ys`,
/// `top`: the size casts `(-1)'(a)` and `0'(a)`. Yosys ends each design at
/// the cast (`Static cast with zero or negative size`, `logger -expect
/// error`). `svtypes/static_cast_nonconst.ys`, `top`: the size cast
/// `(a)'(0)` over a wire. Yosys ends the design at the cast (`Static cast
/// with non constant expression`). `svtypes/static_cast_verilog.ys`, `top`:
/// the size cast `1'(a)` outside SystemVerilog mode. Yosys ends the design
/// at the cast (`Static cast is only supported in SystemVerilog mode`): each
/// design breaks.
const _: () = {
    #[inline(never)]
    fn static_cast_negative() -> u64 {
        ended()
    }

    #[inline(never)]
    fn static_cast_nonconst() -> u64 {
        ended()
    }

    #[inline(never)]
    fn static_cast_verilog() -> u64 {
        ended()
    }

    #[inline(never)]
    fn static_cast_zero() -> u64 {
        ended()
    }

    breaks!(
        static_cast_negative,
        static_cast_nonconst,
        static_cast_verilog,
        static_cast_zero
        => [Verilog]
    );
};

/// `svtypes/struct_dynamic_range.ys` (`struct_dynamic_range.sv`):
/// `range_shift_mask` (`nowrshmsk = 0`) and `range_case` (`nowrshmsk = 1`)
/// fill the struct `s` of `msb`, the ascending byte array `data [0:3]` and
/// `lsb` with ones, write `s.data[addr_i] = data_i` and read `data_o =
/// s.data[addr_o]`, an index past `[0:3]` writing nowhere and reading `x`;
/// `top` asserts `8'h7e`, `8'hff` and `8'hxx` for the read indices 1, 2 and
/// 4 after a write of `8'h7e` at 1. The `select -assert-count` checks find 4
/// `$mul`, 2 `$shift` and 2 `$shiftx` cells, and `sat -enable_undef -verify
/// -prove-asserts` proves the assertions after `prep -top top`, `flatten`
/// and `async2sync`: the design holds.
const _: () = {
    const DATA: (i32, i32) = (0, 3);

    #[inline(always)]
    fn select(addr_i: u8, data_i: u8, addr_o: u8) -> (u128, u128) {
        let mut s = ones(48);
        s = put(
            s,
            slice(DATA, 8, 8, (i32::from(addr_i & 7), i32::from(addr_i & 7))),
            u128::from(data_i),
        );
        match slice(DATA, 8, 8, (i32::from(addr_o & 7), i32::from(addr_o & 7)))
        {
            Some((offset, width)) => (field(s, offset, width), 0),
            None => (0, ones(8)),
        }
    }

    #[inline(always)]
    fn range_shift_mask(addr_i: u8, data_i: u8, addr_o: u8) -> (u128, u128) {
        select(addr_i, data_i, addr_o)
    }

    #[inline(always)]
    fn range_case(addr_i: u8, data_i: u8, addr_o: u8) -> (u128, u128) {
        select(addr_i, data_i, addr_o)
    }

    #[inline(never)]
    fn top() {
        asserted(range_shift_mask(1, 0x7e, 1) == (0x7e, 0));
        asserted(range_shift_mask(1, 0x7e, 2) == (0xff, 0));
        asserted(range_shift_mask(1, 0x7e, 4) == (0, 0xff));
        asserted(range_case(1, 0x7e, 1) == (0x7e, 0));
        asserted(range_case(1, 0x7e, 2) == (0xff, 0));
        asserted(range_case(1, 0x7e, 4) == (0, 0xff));
    }

    pending!(top => [Verilog]);
};

/// `svtypes/array_assign.sv:6`, `top`: the array ternaries and copies of
/// the first six groups (`out1 = sel1 ? a1 : b1` to `b6 = a6`), whose
/// static assertions state the `$bits` 32, 32, 8, 48, 32 and 48; the
/// procedural copy `pb = pa` across the ranges `[1:0][1:0]` and
/// `[1:0][0:1]`, which matches the elements by position; the procedural
/// ternary `pt_o = pt_sel ? pt_a : pt_b`; and the assignment patterns
/// `'{1'h1}`, `'{1'b0, 1'b1}`, `'{ap_identity(ap_runtime_in), 1'b0}`, the
/// nested `'{'{1'b1, 1'b0}, '{1'b0, 1'b1}}`, the rows `'{ap_row0,
/// ap_row1}`, the swap `'{ap_swap[1], ap_swap[0]}` and `'{4'hf + 4'h1}` at
/// the 5 bits of the element. `sat -enable_undef -verify -prove-asserts`
/// proves every assertion after `prep -top top` and `async2sync`: the
/// design holds.
const _: () = {
    #[inline(always)]
    fn ap_identity(value: bool) -> bool {
        value
    }

    #[inline(never)]
    fn top() {
        let widths = [(8 * 4, 32), (8 * 4, 32), (8, 8), (8 * 2 * 3, 48)];
        let mut k = 0_usize;
        while k < widths.len() {
            if !(widths[k].0 == widths[k].1) {
                ended();
            }
            k = k.wrapping_add(1);
        }
        if !(8 * 4 == 32) {
            ended();
        }
        if !(8 * 2 * 3 == 48) {
            ended();
        }
        let mut pa = [[false; 2]; 2];
        pa[0][0] = false;
        pa[0][1] = true;
        pa[1][0] = true;
        pa[1][1] = true;
        let pb = [[pa[0][1], pa[0][0]], [pa[1][1], pa[1][0]]];
        asserted(!pb[0][1]);
        asserted(pb[0][0]);
        asserted(pb[1][1]);
        asserted(pb[1][0]);
        let pt_a = [false, true];
        let pt_b = [true, false];
        let pt_sel = true;
        let pt_o = if pt_sel { pt_a } else { pt_b };
        asserted(!pt_o[0]);
        asserted(pt_o[1]);
        let ap_table = [true];
        let ap_i = 0_usize;
        let ap_out = ap_table[if ap_i > 0 { 0 } else { ap_i }];
        asserted(ap_out);
        let ap_order = [false, true];
        asserted(!ap_order[0]);
        asserted(ap_order[1]);
        let ap_runtime_in = true;
        let ap_runtime = [ap_identity(ap_runtime_in), false];
        asserted(ap_runtime[0]);
        asserted(!ap_runtime[1]);
        let ap_nested = [[true, false], [false, true]];
        asserted(ap_nested[0][0]);
        asserted(!ap_nested[0][1]);
        asserted(!ap_nested[1][0]);
        asserted(ap_nested[1][1]);
        let ap_row0 = [true, false];
        let ap_row1 = [false, true];
        let ap_rows = [ap_row0, ap_row1];
        asserted(ap_rows[0][0]);
        asserted(!ap_rows[0][1]);
        asserted(!ap_rows[1][0]);
        asserted(ap_rows[1][1]);
        let mut ap_swap = [false, true];
        ap_swap = [ap_swap[1], ap_swap[0]];
        asserted(ap_swap[0]);
        asserted(!ap_swap[1]);
        let ap_width_ctx = [low(0xf + 0x1, 5)];
        asserted(ap_width_ctx[0] == 0x10);
        let ap_nested_width_ctx = [[low(0xf + 0x1, 5)]];
        asserted(ap_nested_width_ctx[0][0] == 0x10);
    }

    holds!(top => [Verilog]);
};

/// `svtypes/array_assign_const_pattern_init.ys`, `top`: an `initial` block
/// fills `a [0:5]` and `b [5:0]` with `'{8'd1 + 8'd2, 4 << 1, -3, 2**3, 1 ?
/// 8'h5a : 8'ha5, 2.5}`, the real `2.5` rounding to `3` and the leftmost
/// item landing at the left index, and `c` to `f` (`[0:1][0:1]`,
/// `[0:1][1:0]`, `[1:0][0:1]`, `[1:0][1:0]`) with `'{'{4'hf & 4'h3, {2'b10,
/// 2'b01}}, '{{2{2'b11}}, ~4'd1}}`. The six `sat -verify -prove` runs prove
/// every output after `proc`, `memory` and `opt -full`: the design holds.
const _: () = {
    const ITEMS: [u8; 6] =
        [1 + 2, 4 << 1, 3_u8.wrapping_neg(), 2_u8.pow(3), 0x5a, 3];
    const NIBBLES: [[u8; 2]; 2] =
        [[0xf & 0x3, (0b10 << 2) | 0b01], [0b1111, !1 & 0xF]];

    #[inline(never)]
    fn top() -> ([u8; 6], [u8; 6], [[u8; 4]; 4]) {
        let a = ITEMS;
        let b = [ITEMS[5], ITEMS[4], ITEMS[3], ITEMS[2], ITEMS[1], ITEMS[0]];
        let c = [NIBBLES[0][0], NIBBLES[0][1], NIBBLES[1][0], NIBBLES[1][1]];
        let d = [NIBBLES[0][1], NIBBLES[0][0], NIBBLES[1][1], NIBBLES[1][0]];
        let e = [NIBBLES[1][0], NIBBLES[1][1], NIBBLES[0][0], NIBBLES[0][1]];
        let f = [NIBBLES[1][1], NIBBLES[1][0], NIBBLES[0][1], NIBBLES[0][0]];
        (a, b, [c, d, e, f])
    }

    #[inline(never)]
    fn array_assign_const_pattern_init() {
        let (a, b, [c, d, e, f]) = top();
        asserted(a == [3, 8, 0xfd, 8, 0x5a, 3]);
        asserted(
            [b[5], b[4], b[3], b[2], b[1], b[0]] == [3, 8, 0xfd, 8, 0x5a, 3],
        );
        asserted(c == [0x3, 0b1001, 0xf, 0xe]);
        asserted([d[1], d[0], d[3], d[2]] == [0x3, 0b1001, 0xf, 0xe]);
        asserted([e[2], e[3], e[0], e[1]] == [0x3, 0b1001, 0xf, 0xe]);
        asserted([f[3], f[2], f[1], f[0]] == [0x3, 0b1001, 0xf, 0xe]);
    }

    pending!(array_assign_const_pattern_init => [Verilog]);
};

/// `svtypes/array_assign_flat_multidim_pattern.ys`, `top`: the flat pattern
/// `'{1'b1, 1'b0, 1'b0, 1'b1}` assigned to the two-dimensional `wire a
/// [2][2]`. Yosys ends the design at the pattern (`Assignment pattern
/// element count mismatch: got 4, expected 2`, `logger -expect error`).
/// `svtypes/array_assign_packed_subpattern_init.ys`, `top`: the nested
/// pattern `'{'{4'h1, 4'h2}, '{4'h3, 4'h4}}` assigned to `logic [1:0][3:0]
/// a [2]`, whose inner dimension is packed. Yosys ends the design at the
/// pattern (`Assignment pattern is only supported for whole unpacked array
/// assignments`): each design breaks.
const _: () = {
    #[inline(never)]
    fn array_assign_flat_multidim_pattern() -> [[bool; 2]; 2] {
        ended();
        [[true, false], [false, true]]
    }

    #[inline(never)]
    fn array_assign_packed_subpattern_init() -> [u8; 2] {
        ended();
        [0x12, 0x34]
    }

    breaks!(
        array_assign_flat_multidim_pattern,
        array_assign_packed_subpattern_init
        => [Verilog]
    );
};

/// `svtypes/array_assign_pattern_signed.ys`, `top`: the pattern
/// `'{$signed(4'hf), 4'sb1000 >>> 1}` extends each signed item with its sign
/// into the 16 bits of the element; `sat -verify -prove o0 16'hffff -prove
/// o1 16'hfffc` proves both outputs after `proc`: the design holds.
const _: () = {
    #[inline(never)]
    fn top() -> (u16, u16) {
        let a0 = sext(0xf, 4);
        let a1 = sext(sext(0b1000, 4) >> 1, 4);
        (
            u16::from_le_bytes([a0.to_le_bytes()[0], a0.to_le_bytes()[1]]),
            u16::from_le_bytes([a1.to_le_bytes()[0], a1.to_le_bytes()[1]]),
        )
    }

    #[inline(never)]
    fn array_assign_pattern_signed() {
        asserted(top() == (0xffff, 0xfffc));
    }

    pending!(array_assign_pattern_signed => [Verilog]);
};

/// `verilog/typedef_across_files.ys`, `top`: the typedef `T` (`logic`) of
/// one `read_verilog` and `S` (`T [3:0]`) of a second size `t` and `s`, and
/// `$bits(t) == 1` and `$bits(s) == 4` hold.
/// `verilog/typedef_legacy_conflict.ys`: `example` reads the `T` and `S` of the
/// first file (1 and 4 bits), and `top` the later `typedef byte T` and `typedef
/// T S` (8 bits each). `verilog/typedef_const_shadow.ys`
/// (`typedef_const_shadow.sv`), `top`: `T` takes `W = 5`, and the block `blk`
/// with its own `W = 10` keeps `U = T` at 5 bits beside `V` at 10 (`select
/// -assert-count 1 w:x s:5 %i`, `w:blk.y s:5`, `w:blk.z s:10`). `sat -verify
/// -tempinduct -prove-asserts -show-all` proves the assertions after `proc`,
/// `opt -full` and `async2sync`: each design holds.
const _: () = {
    const T_BITS: u32 = 1;
    const S_BITS: u32 = T_BITS * 4;

    #[inline(never)]
    fn typedef_across_files() {
        asserted(T_BITS == 1);
        asserted(S_BITS == 4);
    }

    #[inline(always)]
    fn example() {
        asserted(T_BITS == 1);
        asserted(S_BITS == 4);
    }

    #[inline(never)]
    fn typedef_legacy_conflict() {
        const T_BITS: u32 = 8;
        const S_BITS: u32 = T_BITS;
        asserted(T_BITS == 8);
        asserted(S_BITS == 8);
        example();
    }

    #[inline(never)]
    fn typedef_const_shadow() -> (u8, u8, u16) {
        const W: u32 = 5;
        let x = low(0, W).to_le_bytes()[0];
        let t_bits = W;
        let (y, z) = {
            const W: u32 = 10;
            let y = low(0, t_bits).to_le_bytes()[0];
            let z = low(0, W);
            (
                y,
                u16::from_le_bytes([z.to_le_bytes()[0], z.to_le_bytes()[1]]),
            )
        };
        (x, y, z)
    }

    holds!(
        typedef_across_files,
        typedef_legacy_conflict,
        typedef_const_shadow
        => [Verilog]
    );
};

/// `verilog/struct_access.ys` (`struct_access.sv`), `top`: the struct `S`
/// of `logic a`, `logic signed b`, `byte c`, `byte unsigned d`, `reg [3:0]
/// e`, `reg signed [3:0] f`, the unsigned struct `x` and the signed struct
/// `y` of `logic a` and `logic signed b` takes ones in every member, and
/// `CHECK` reads the width and the signedness of each member back through
/// `case` items of `1'sb1`, `2'sb11` and the unsigned runs of ones, through
/// the copy into a 10-bit `indirect` and through `$countones`; `assert (fail
/// === 0)`. `sat -verify -seq 1 -prove-asserts -show-all` proves the
/// assertion after `read_verilog -formal`, `proc`, `opt -full` and
/// `async2sync`: the design holds.
const _: () = {
    /// `CHECK(expr, width, signedness)` over a member of `bits` bits, all
    /// ones, declared signed or unsigned.
    #[inline(always)]
    fn check(
        bits: u32,
        signed: bool,
        width: u32,
        signedness: bool,
        fail: &mut bool,
    ) {
        let value = low(u64::MAX, bits);
        if signed || value == 1 {
            if signed {
                if !signedness {
                    *fail = true;
                }
            } else if signedness {
                *fail = true;
            }
        } else if signedness {
            *fail = true;
        }
        let mut item = 1_u32;
        let mut matched = false;
        while item <= 9 && !matched {
            let ones_of_item = if item == 7 { 6 } else { item };
            if value == low(u64::MAX, ones_of_item) {
                matched = true;
                if width != ones_of_item {
                    *fail = true;
                }
            }
            item = item.wrapping_add(1);
        }
        if !matched {
            *fail = true;
        }
        let indirect = if signed {
            low(sext(value, bits), 10)
        } else {
            value
        };
        if (indirect != value) != signedness {
            *fail = true;
        }
        if value.count_ones() != width {
            *fail = true;
        }
    }

    #[inline(never)]
    fn top() {
        let mut fail = false;
        check(1, false, 1, false, &mut fail);
        check(1, true, 1, true, &mut fail);
        check(8, true, 8, true, &mut fail);
        check(8, false, 8, false, &mut fail);
        check(4, false, 4, false, &mut fail);
        check(4, true, 4, true, &mut fail);
        check(1, false, 1, false, &mut fail);
        check(1, true, 1, true, &mut fail);
        check(1, false, 1, false, &mut fail);
        check(1, true, 1, true, &mut fail);
        check(2, false, 2, false, &mut fail);
        check(2, true, 2, true, &mut fail);
        asserted(!fail);
    }

    holds!(top => [Verilog]);
};

/// `various/struct_access.ys` (`struct_access.sv`), `dut`: the parameter `P =
/// 4'b1100` of the nested struct `struct_t` (`d` and `e` of `sub_struct_t`,
/// each the `c` of `sub_sub_struct_t` of `a` and `b`) and the localparams
/// that select its members, typed (`f`, `g`, `h`, `i`, `j`) and untyped
/// (`x`, `y`, `z`, `q`, `n`), which keep the struct type for a further
/// select; the twelve assertions state each. `various/param_struct.ys`,
/// `dut`: the package parameters `c = {1'b1, 1'b0}` and `x = {{1'b1, 1'b0},
/// 1'b1, 1'b1, 1'b1}` set `d` and `i`, the union parameter `u = {5'b11001}`,
/// and the localparams select `d.a`, `d.b`, `i.g.a`, `i.g.b`, `i.h`, `i.g`
/// and `u.x`. `sat -verify -seq 1 -prove-asserts -show-all` and `sat -verify
/// -tempinduct -prove-asserts -show-all` prove the assertions after
/// `hierarchy`, `proc`, `opt` and `async2sync`: each design holds.
const _: () = {
    const P: u128 = 0b1100;

    #[inline(never)]
    fn struct_access() {
        const F: u128 = field(P, 2, 2);
        const G: u128 = field(P, 0, 2);
        const H: u128 = field(F, 0, 2);
        const I: u128 = field(P, 3, 1);
        const J: u128 = field(P, 2, 1);
        const X: u128 = field(P, 0, 2);
        const Y: u128 = field(X, 0, 2);
        const Z: u128 = field(Y, 1, 1);
        const Q: u128 = field(P, 2, 2);
        const N: u128 = field(Q, 1, 1);
        asserted(P == 0b1100);
        asserted(F == 0b11);
        asserted(G == 0b00);
        asserted(H == 0b11);
        asserted(I == 0b1);
        asserted(J == 0b1);
        asserted(X == 0b00);
        asserted(Y == 0b00);
        asserted(field(X, 0, 2) == 0b00);
        asserted(field(Y, 0, 1) == 0b0);
        asserted(N == 0b1);
        asserted(Z == 0b0);
    }

    const C: u128 = 0b1_0;
    const X: u128 = 0b10_1_1_1;

    #[inline(never)]
    fn param_struct() {
        const D: u128 = C;
        const I: u128 = X;
        const U: u128 = 0b11001;
        const E: u128 = field(D, 1, 1);
        const F: u128 = field(D, 0, 1);
        const J: u128 = field(I, 4, 1);
        const K: u128 = field(I, 3, 1);
        const L: u128 = field(I, 0, 3);
        const M: u128 = field(I, 3, 2);
        const O: u128 = field(U, 0, 5);
        asserted(D == 0b10);
        asserted(E == 0b1);
        asserted(F == 0b0);
        asserted(J == 0b1);
        asserted(K == 0b0);
        asserted(L == 0b111);
        asserted(M == 0b10);
        asserted(U == 0b11001);
        let _ = O;
    }

    holds!(struct_access, param_struct => [Verilog]);
};

/// `verilog/net_types.ys` (`net_types.sv`), `top`: the net types `wire`,
/// `wand` and `wor` over `logic`, `integer` and the typedef `typename`,
/// each `wand` resolving its two drivers through `&` and each `wor` through
/// `|`, so `4'b1001` and `4'b1010` resolve into `4'b1000` and `4'b1011`; the
/// assertions state each net. `sat -verify -prove-asserts -show-all` proves
/// them after `hierarchy`, `proc`, `opt -full` and `async2sync`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top() {
        let (wire_logic_0, wire_logic_1) = (false, true);
        let wand_logic_0 = false & true;
        let wand_logic_1 = true & true;
        let wor_logic_0 = false | false;
        let wor_logic_1 = true | false;
        let wire_integer = 0b1001_u32;
        let wand_integer = 0b1001_u32 & 0b1010;
        let wor_integer = 0b1001_u32 | 0b1010;
        let wire_typename = 0b1001_u8;
        let wand_typename = 0b1001_u8 & 0b1010;
        let wor_typename = 0b1001_u8 | 0b1010;
        asserted(!wire_logic_0);
        asserted(wire_logic_1);
        asserted(!wand_logic_0);
        asserted(wand_logic_1);
        asserted(!wor_logic_0);
        asserted(wor_logic_1);
        asserted(wire_integer == 0b1001);
        asserted(wand_integer == 0b1000);
        asserted(wor_integer == 0b1011);
        asserted(wire_typename == 0b1001);
        asserted(wand_typename == 0b1000);
        asserted(wor_typename == 0b1011);
    }

    holds!(top => [Verilog]);
};

/// `verilog/wire_and_var.ys` (`wire_and_var.sv`), `top`: the macros `TEST`,
/// `TEST_VAR` and `TEST_WIRE` declare two variables or nets of `wire`,
/// `reg`, `logic` and `integer`, one written `1` in an `initial` block and
/// one through `assign`; `read_verilog -sv` logs the five warnings the
/// script expects (`wire '\wire_1' is assigned in a block`, `reg '\reg_2' is
/// assigned in a continuous assignment`, `reg '\var_reg_2' ...`, `wire
/// '\wire_logic_1' ...`, `wire '\wire_integer_1' ...`): the design holds.
/// `verilog/upto.ys`, `top`: the input `a` of the range `[-128:-65]`, 64
/// bits below zero; `read_verilog` reads it: the design holds.
const _: () = {
    #[inline(never)]
    fn wire_and_var() {
        let _initial = [true; 9];
        let _assigned = [true; 9];
    }

    #[inline(never)]
    fn upto(a: u64) {
        let _ = a;
    }

    holds!(wire_and_var, upto => [Verilog]);
};

/// `verilog/sign_array_query.ys`, its three designs `top` under `read_verilog
/// -formal`, `prep -top top`, `async2sync` and `sim -n 3 -clock clk`, each
/// asserting `good` on every edge of the three cycles: `case ($left(x) +
/// zero)` sums the signed `$left` of `reg [-1:-1] x`, `-1`, with the signed
/// `zero` and matches `36'shfffffffff`, setting `good`; `case ($left(x))`
/// meets the unsigned item `32'h0 + $left(good)`, which takes the whole
/// statement unsigned, so `-1` reads `32'hffffffff` and matches
/// `36'sh0ffffffff`; and `case (36'sh100000000 + $left(x))` answers
/// `36'h0ffffffff`, which misses the item `-1` and keeps the initial `good =
/// 1`. `logger -expect-no-warnings` holds: each design holds.
const _: () = {
    const LEFT_X: i64 = -1;

    #[inline(never)]
    fn sign_array_query_signed() {
        let zero = 0_i64;
        let mut good = false;
        let mut cycle = 0_u32;
        while cycle < 3 {
            if low(LEFT_X.wrapping_add(zero).cast_unsigned(), 36)
                == 0xF_FFFF_FFFF
            {
                good = true;
            }
            asserted(good);
            cycle = cycle.wrapping_add(1);
        }
    }

    #[inline(never)]
    fn sign_array_query_unsigned() {
        let mut good = false;
        let mut cycle = 0_u32;
        while cycle < 3 {
            let expr = low(low(LEFT_X.cast_unsigned(), 32), 36);
            let left_good = 0_u64;
            if expr == 0x0_FFFF_FFFF {
                good = true;
            } else if expr == low(0_u64.wrapping_add(left_good), 32) {
            }
            asserted(good);
            cycle = cycle.wrapping_add(1);
        }
    }

    #[inline(never)]
    fn sign_array_query_miss() {
        let mut good = true;
        let mut cycle = 0_u32;
        while cycle < 3 {
            let expr =
                low(0x1_0000_0000_u64.wrapping_add(LEFT_X.cast_unsigned()), 36);
            if expr == low((-1_i64).cast_unsigned(), 36) {
                good = false;
            }
            asserted(good);
            cycle = cycle.wrapping_add(1);
        }
    }

    holds!(
        sign_array_query_signed,
        sign_array_query_unsigned,
        sign_array_query_miss
        => [Verilog]
    );
};

/// `simple/arrays03.sv`, the multidimensional packed arrays: `pcktest1`
/// (`logic [0:3][7:0] in`), `pcktest2` (`reg8_t [0:3] in`), `pcktest3`
/// (`reg2dim_t in`) and `pcktest4` (`reg2dim1_t in`) clock `out <= in[ix]`,
/// the byte `ix` of the ascending dimension `[0:3]`, which stands at the
/// top for `ix = 0`. Yosys synthesizes the modules and the netlists
/// simulate as the source does: each design holds.
const _: () = {
    #[inline(always)]
    fn select(r#in: u32, ix: u8) -> u8 {
        match slice((0, 3), 8, 0, (i32::from(ix & 3), i32::from(ix & 3))) {
            Some((offset, width)) => {
                field(u128::from(r#in), offset, width).to_le_bytes()[0]
            }
            None => 0,
        }
    }

    #[inline(never)]
    fn pcktest1(r#in: u32, ix: u8) -> u8 {
        select(r#in, ix)
    }

    #[inline(never)]
    fn pcktest2(r#in: u32, ix: u8) -> u8 {
        select(r#in, ix)
    }

    #[inline(never)]
    fn pcktest3(r#in: u32, ix: u8) -> u8 {
        select(r#in, ix)
    }

    #[inline(never)]
    fn pcktest4(r#in: u32, ix: u8) -> u8 {
        select(r#in, ix)
    }

    holds!(pcktest1, pcktest2, pcktest3, pcktest4 => [Verilog]);
};

/// `various/signed.ys` (IEEE 1800 A.2.2.1), the first two designs
/// `test_signed` under `read_verilog -sv`, no port: `parameter integer signed
/// a = 0` and `parameter integer unsigned b = 0`, and `parameter logic signed
/// [7:0] a = 0` and `parameter logic unsigned [7:0] b = 0`. `read_verilog`
/// reads both: each design holds.
const _: () = {
    const A: i32 = 0;
    const B: u32 = 0;
    const A8: i8 = 0;
    const B8: u8 = 0;

    #[inline(never)]
    fn test_signed() {
        let _ = (A, B);
    }

    #[inline(never)]
    fn test_signed_logic() {
        let _ = (A8, B8);
    }

    holds!(test_signed, test_signed_logic => [Verilog]);
};

/// `various/rand_const.ys`, the design `top` of `various/rand_const.sv`, no
/// port: the variables `rx`, `ry`, `rz` of `reg` and `ix`, `iy`, `iz` of
/// `integer` under `rand const`, `const` and `rand`. `read_verilog -sv` reads
/// the qualifiers: the design holds.
const _: () = {
    #[inline(never)]
    fn top() {
        let (_rx, _ry, _rz) = (false, false, false);
        let (_ix, _iy, _iz) = (0_i32, 0_i32, 0_i32);
    }

    holds!(top => [Verilog]);
};

/// `verific/bounds.ys`, the VHDL entity `test` of `verific/bounds.vhd`, each
/// output driven by its input: `bit`, `std_ulogic` and `std_logic` of one
/// bit; `bit_vector`, `std_ulogic_vector`, `std_logic_vector`, `signed` and
/// `unsigned` of `(3 downto 0)` and `(0 to 3)`, four bits each, the `signed`
/// pair and the `unsigned` pair last; `integer` of 32 bits, `integer range -5
/// to 10` and `range -6 to 10` of 5 signed bits, `range 5 to 5` of 3, the
/// null `range 7 to -1` of 4 and `range 0 to -1` of 1; `natural` and
/// `positive` of 31 bits. `read -vhdl` gives each scalar port the attributes
/// `bottom_bound` and `top_bound` (`32'b10000000000000000000000000000000` and
/// `32'b01111111111111111111111111111111` for `integer`, `5'bs11011` and
/// `5'bs01010`, `3'bs101`, `4'bs0111` and `4'bs1111`, `1'bs0` and `1'bs1`,
/// `31'b0...0` and `31'b1...1`, `31'b0...01`) and none to a vector
/// (`bounds`); `read -vhdl2019` widens `integer` to 64 bits and `natural` and
/// `positive` to 63 (`bounds_2`); `read -sv` of the SystemVerilog `test` of
/// `verific/bounds.sv` (`o_a` to `o_i` driven by `i_a` to `i_i`: one bit,
/// `[0:0]`, `[3:0]`, `logic`, `bit [7:0]`, `int`, the `int` enumeration
/// `state_t` and the struct `my_struct_t` of `logic [7:0] field1` and `int
/// field2`, 40 bits) gives none (`bounds_3`). Every `select -assert-count`
/// passes: each design holds.
const _: () = {
    #[inline(never)]
    fn bounds(
        bits: [bool; 3],
        vectors: [u8; 10],
        (integer, with_range, single_value, null_range): (u32, u8, u8, u8),
        (natural, positive): (u32, u32),
    ) -> ([bool; 3], [u8; 10], (u32, u8, u8, u8), (u32, u32)) {
        let vectors_out = [
            vectors[0] & 0xF,
            vectors[1] & 0xF,
            vectors[2] & 0xF,
            vectors[3] & 0xF,
            vectors[4] & 0xF,
            vectors[5] & 0xF,
            vectors[6] & 0xF,
            vectors[7] & 0xF,
            vectors[8] & 0xF,
            vectors[9] & 0xF,
        ];
        (
            bits,
            vectors_out,
            (
                integer,
                with_range & 0x1F,
                single_value & 0x7,
                null_range & 0x1,
            ),
            (natural & 0x7FFF_FFFF, positive & 0x7FFF_FFFF),
        )
    }

    #[inline(never)]
    fn bounds_2(
        bits: [bool; 3],
        vectors: [u8; 10],
        (integer, with_range, single_value, null_range): (u64, u8, u8, u8),
        (natural, positive): (u64, u64),
    ) -> ([bool; 3], [u8; 10], (u64, u8, u8, u8), (u64, u64)) {
        let vectors_out = [
            vectors[0] & 0xF,
            vectors[1] & 0xF,
            vectors[2] & 0xF,
            vectors[3] & 0xF,
            vectors[4] & 0xF,
            vectors[5] & 0xF,
            vectors[6] & 0xF,
            vectors[7] & 0xF,
            vectors[8] & 0xF,
            vectors[9] & 0xF,
        ];
        (
            bits,
            vectors_out,
            (
                integer,
                with_range & 0x1F,
                single_value & 0x7,
                null_range & 0x1,
            ),
            (
                natural & 0x7FFF_FFFF_FFFF_FFFF,
                positive & 0x7FFF_FFFF_FFFF_FFFF,
            ),
        )
    }

    #[inline(never)]
    fn bounds_3(
        bits: [bool; 3],
        i_c: u8,
        i_e: u8,
        (i_f, i_h): (u32, u32),
        i_i: u64,
    ) -> ([bool; 3], u8, u8, (u32, u32), u64) {
        (bits, i_c & 0xF, i_e, (i_f, i_h), i_i & 0xFF_FFFF_FFFF)
    }

    holds!(bounds, bounds_2, bounds_3 => [Verilog]);
};

/// `verific/enum_values.ys`, the design `top` of `verific/enum_values.sv`:
/// the `int` enumeration `wide_state_t` (`WA`, `WB`, `WC`, `WD`) steps
/// `wide_state` from `WA` through `WB`, `WC` and `WD` back to `WA`, and the
/// `logic [1:0]` enumeration `state_t` (`A = 3`, `B = 0`, `C`, `D`) steps
/// `state` from `A` through `B`, `C` and `D` back to `A`, each on `posedge
/// clk`, and `z = (wide_state == WB) ^ (state == B)`. `read -sv` and
/// `hierarchy -top top` give `state` the attributes `some_attribute` of
/// `16'd42` (`shortint'(42)`) and `another_attribute` of `32'hffffffff`
/// (`-1`), and both registers `wiretype` and one `enum_value_*` per member
/// (`enum_value_11=\A`, `enum_value_00=\B`, `enum_value_01=\C`,
/// `enum_value_10=\D`, and the 32-bit `enum_value_0...0=\WA` to
/// `enum_value_0...011=\WD`): each `select -assert-count 1` passes and the
/// design holds.
const _: () = {
    const WA: u32 = 0;
    const WB: u32 = 1;
    const WC: u32 = 2;
    const WD: u32 = 3;
    const A: u8 = 3;
    const B: u8 = 0;
    const C: u8 = 1;
    const D: u8 = 2;

    #[inline(never)]
    fn enum_values((wide_state, state): (u32, u8)) -> ((u32, u8), bool) {
        let wide_state = match wide_state {
            WA => WB,
            WB => WC,
            WC => WD,
            _ => WA,
        };
        let state = match state & 0b11 {
            A => B,
            B => C,
            C => D,
            _ => A,
        };
        ((wide_state, state), (wide_state == WB) ^ (state == B))
    }

    holds!(enum_values => [Verilog]);
};
