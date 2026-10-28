//! The static checks of the Verilog lane, each read as one Always condition.
//!
//! Two checkers decide whether a body becomes hardware. Yosys (`read_verilog`
//! and `synth`) admits a Verilog module into the gate netlist an FPGA flow
//! places and an ASIC flow maps onto a cell library, and the Polytime Verilog
//! machine (`polytime-machine-verilog`) admits a PolyASM body into the module
//! it writes: one arm of a `case (pc)` per directive, an integer register
//! file of 64-bit words, one memory port and a return stack of 64 records
//! (`CALL_DEPTH`). The Verilog lane reads both, on every FPGA and ASIC alike,
//! since the machine writes one synthesizable module for either flow. Each
//! block below names one check, the checker that states it, and the bodies
//! on either side of the check: the holding sense for the bodies both
//! checkers admit and the contrary sense for the bodies one of them ends with
//! an error.
//!
//! The machine spells a loop as jumps between the arms of its `case (pc)`,
//! one arm a clock, so a loop of the body reaches Yosys as a state register
//! and never as a procedural loop. The return stack takes 64 frames for one
//! call chain, each frame one record of the machine.

use super::*;

/// The operators of the register transfer level. Yosys synthesizes the
/// arithmetic, bitwise, shift, comparison and conditional operators, the
/// division and remainder by a runtime divisor among them, and the machine
/// spells each one as one directive (`Xadd`, `Xsub`, `Xmul`, `XDiv`, `XRem`,
/// the shifts, the comparisons and the select). A concatenation and a part
/// select spell a shift and a mask.
const _: () = {
    #[inline(never)]
    fn arithmetic(lhs: u32, rhs: u32) -> u32 {
        lhs.wrapping_add(rhs).wrapping_sub(3).wrapping_mul(5)
            ^ (lhs & rhs)
            ^ (lhs | 9)
    }

    #[inline(never)]
    fn double(lhs: u64, rhs: u64) -> u64 {
        lhs.wrapping_mul(rhs) ^ lhs.wrapping_add(rhs)
    }

    #[inline(never)]
    fn signed(lhs: i32, rhs: i32) -> i32 {
        if lhs < rhs {
            lhs >> 3
        } else {
            rhs.wrapping_neg()
        }
    }

    #[inline(never)]
    fn ratio(lhs: u32, rhs: u32) -> u32 {
        lhs.checked_div(rhs).unwrap_or(0) ^ lhs.checked_rem(rhs).unwrap_or(0)
    }

    #[inline(never)]
    fn concatenate(high: u16, low: u16) -> u32 {
        (u32::from(high) << 16) | u32::from(low)
    }

    #[inline(never)]
    fn part(value: u32) -> u8 {
        (value >> 8) as u8
    }

    #[inline(never)]
    fn reduce(value: u32) -> bool {
        value != 0 && value != u32::MAX
    }

    holds!(
        arithmetic, double, signed, ratio, concatenate, part, reduce
        => [Verilog]
    );
};

/// The products. The machine multiplies within one 64-bit word (`Xmul64`):
/// a product of two 32-bit values checked for overflow widens into that word,
/// and a 64-bit product checked for overflow asks for the widening multiply
/// and a 128-bit product for the multiply-high unit, which the machine ends
/// (`this Verilog design has no Xwidemul64U unit`, `this Verilog design has
/// no XMulHi64U unit`).
const _: () = {
    #[inline(never)]
    fn narrow(lhs: u32, rhs: u32) -> u32 {
        lhs.checked_mul(rhs).unwrap_or(u32::MAX)
    }

    #[inline(never)]
    fn word(lhs: u64, rhs: u64) -> u64 {
        lhs.wrapping_mul(rhs)
    }

    #[inline(never)]
    fn checked(lhs: u64, rhs: u64) -> u64 {
        lhs.checked_mul(rhs).unwrap_or(u64::MAX)
    }

    #[inline(never)]
    fn wide(lhs: u128, rhs: u128) -> u128 {
        lhs.wrapping_mul(rhs)
    }

    holds!(narrow, word => [Verilog]);
    breaks!(checked, wide => [Verilog]);
};

/// Real numbers. Yosys ends a real variable (`syntax error, unexpected
/// TOK_REAL`), and the machine carries no floating-point unit (`this Verilog
/// design has no FConst32 unit`).
const _: () = {
    #[inline(never)]
    fn scale(value: f32) -> f32 {
        value * 2.5
    }

    #[inline(never)]
    fn compare(value: f64) -> bool {
        value > 0.0
    }

    #[inline(never)]
    fn convert(value: u32) -> f32 {
        value as f32
    }

    breaks!(scale, compare, convert => [Verilog]);
};

/// Loops. Yosys ends a procedural loop whose count stays open at
/// elaboration (`2nd expression of procedural for-loop is not constant!`,
/// `While loops are only allowed in constant functions!`) and synthesizes a
/// state register that advances once a clock. The machine spells every loop
/// as that state register, so a loop over a runtime count and an endless loop
/// hold the Verilog lane. The clock count of a loop follows its iterations,
/// so every loop leaves Static Clock, and a body of straight operators holds
/// one fixed clock count.
const _: () = {
    #[inline(never)]
    fn straight(value: u32) -> u32 {
        (value ^ 0x5A) & 0xFF | 1
    }

    #[inline(never)]
    fn count(limit: u32) -> u32 {
        let mut index = 0;
        while index < limit {
            index = index.wrapping_add(1);
        }
        index
    }

    #[inline(never)]
    fn bounded() -> u32 {
        let mut sum = 0_u32;
        let mut index = 0_u32;
        while index < 16 {
            sum = sum.wrapping_add(index);
            index = index.wrapping_add(1);
        }
        sum
    }

    #[inline(never)]
    fn spin() -> ! {
        loop {}
    }

    holds!(straight => [StaticClock, Verilog]);
    holds!(count, bounded, spin => [Verilog]);
    breaks!(count, bounded, spin => [StaticClock]);
};

/// Calls. Yosys ends a recursive function over a runtime argument (`Deep
/// recursion in AST simplifier`), the machine ends a call through a register
/// (`this Verilog design has no CallIndirect call stack`) and a call of a
/// function outside the image (`no host call`), and Yosys ends the import of
/// a foreign function (`import "DPI-C"`, `syntax error`).
const _: () = {
    #[inline(never)]
    fn descend(depth: u32) -> u32 {
        if depth == 0 {
            0
        } else {
            descend(depth.wrapping_sub(1))
        }
    }

    #[inline(never)]
    fn twice(value: u32) -> u32 {
        value.wrapping_mul(2)
    }

    #[inline(never)]
    fn indirect(value: u32) -> u32 {
        let function: fn(u32) -> u32 = twice;
        function(value)
    }

    unsafe extern "C" {
        safe fn polyasm_assert_verilog_foreign(value: u32) -> u32;
    }

    #[inline(never)]
    fn foreign(value: u32) -> u32 {
        polyasm_assert_verilog_foreign(value)
    }

    #[inline(never)]
    fn local(value: u32) -> u32 {
        twice(value) ^ 1
    }

    holds!(local => [Verilog]);
    breaks!(descend, indirect, foreign => [Verilog]);
};

/// The return stack. The machine holds 64 records for one call chain
/// (`reg [ALEN-1:0] return_record [0:CALL_DEPTH-1]`) and ends a deeper call
/// (`a call reached deeper than 64 records`).
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro chain($($name:ident => $next:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(value: u32) -> u32 {
                $next(value ^ 1)
            }
        )+
    }

    #[inline(never)]
    fn frame0(value: u32) -> u32 {
        value
    }

    chain!(
        frame1 => frame0, frame2 => frame1, frame3 => frame2,
        frame4 => frame3, frame5 => frame4, frame6 => frame5,
        frame7 => frame6, frame8 => frame7, frame9 => frame8,
        frame10 => frame9, frame11 => frame10, frame12 => frame11,
        frame13 => frame12, frame14 => frame13, frame15 => frame14,
        frame16 => frame15, frame17 => frame16, frame18 => frame17,
        frame19 => frame18, frame20 => frame19, frame21 => frame20,
        frame22 => frame21, frame23 => frame22, frame24 => frame23,
        frame25 => frame24, frame26 => frame25, frame27 => frame26,
        frame28 => frame27, frame29 => frame28, frame30 => frame29,
        frame31 => frame30, frame32 => frame31, frame33 => frame32,
        frame34 => frame33, frame35 => frame34, frame36 => frame35,
        frame37 => frame36, frame38 => frame37, frame39 => frame38,
        frame40 => frame39, frame41 => frame40, frame42 => frame41,
        frame43 => frame42, frame44 => frame43, frame45 => frame44,
        frame46 => frame45, frame47 => frame46, frame48 => frame47,
        frame49 => frame48, frame50 => frame49, frame51 => frame50,
        frame52 => frame51, frame53 => frame52, frame54 => frame53,
        frame55 => frame54, frame56 => frame55, frame57 => frame56,
        frame58 => frame57, frame59 => frame58, frame60 => frame59,
        frame61 => frame60, frame62 => frame61, frame63 => frame62,
        frame64 => frame63,
    );

    // `frame63` runs 64 frames and `frame64` 65.
    holds!(frame63 => [Verilog]);
    breaks!(frame64 => [Verilog]);
};

/// Memory. The lane establishes each access at compile time: a local array
/// and an array of fixed length the caller lends hold the lane, each read and
/// write within a fixed extent the machine reaches through its one memory
/// port. A slice brings its length at run time, so a read of a slice leaves
/// the lane, through the bounds check the body states and through the Rust
/// bounds check alike, and a heap allocation calls an allocator outside the
/// image.
const _: () = {
    #[inline(never)]
    fn table(value: u8) -> u8 {
        let mut bytes = [0_u8; 16];
        bytes[3] = value;
        bytes[7] = value ^ 0x5A;
        bytes[3] ^ bytes[7]
    }

    #[inline(never)]
    fn lent(memory: &[u8; 16]) -> u8 {
        memory[3] ^ memory[12]
    }

    #[inline(never)]
    fn checked(memory: &[u8]) -> u16 {
        match memory.get(..2) {
            Some(word) => u16::from_le_bytes([word[0], word[1]]),
            None => 0,
        }
    }

    #[inline(never)]
    fn unchecked(memory: &[u8]) -> u8 {
        memory[12]
    }

    #[inline(never)]
    fn boxed(value: u32) -> u32 {
        *::alloc::boxed::Box::new(value)
    }

    holds!(table, lent => [Verilog]);
    breaks!(checked, unchecked, boxed => [Verilog]);
};
