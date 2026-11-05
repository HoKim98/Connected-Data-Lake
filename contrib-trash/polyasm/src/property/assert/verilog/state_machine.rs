//! State machines: the state registers, the next-state logic and the
//! outputs of the designs `fsm_detect` and `fsm_extract` recognize, with
//! synchronous, asynchronous and self-driven resets, each design one step of
//! a state register the machine spells as the registers of one record.
//!
//! The family gathers, below `tests`:
//!
//! - `simple/fsm.v`: `fsm_test`.
//! - `simple/usb_phy_tests.v`: `usb_phy_test01`.
//! - `simple/i2c_master_tests.v`: `i2c_test01`, `i2c_test02`.
//! - `simple/omsp_dbg_uart.v`: `omsp_dbg_uart`.
//! - `various/fsm-arst.ys`: `non_self_rs_fsm`, `semi_self_rs_fsm`,
//!   `self_rs_fsm`.
//! - `various/fsm-undef-next.ys` (YosysHQ/yosys issue 6303): `top`.
//! - `fsm/generate_mk.py`: the shape of its `uut_*` designs, a state register
//!   of up to 16 bits over up to ten states and the registers `x`, `y` and `z`,
//!   each state writing every register from a random expression and moving on
//!   under random comparisons, with the reset `rst` or the resets `rst1` and
//!   `rst2`, for each of the 19 binary and 10 unary operators it draws.
//! - `asicworld/code_tidbits_fsm_using_always.v`,
//!   `code_tidbits_fsm_using_function.v`,
//!   `code_tidbits_fsm_using_single_always.v`: the one-hot arbiters.
//! - `asicworld/code_verilog_tutorial_fsm_full.v`: `fsm_full`, which
//!   `code_verilog_tutorial_fsm_full_tb.v` drives.
//! - `simple/sincos.v`: `d`, the CORDIC sine and cosine.
//! - `simple/subbytes.v`: `subbytes_00`.
//! - `various/bug1781.ys`: `top`.
//!
//! A step answers the values after the edge of the state register and of
//! every other register the process writes, followed by the outputs the
//! design drives from the values before the edge.

use super::*;

/// `simple/fsm.v:4`, `fsm_test`: a traffic light whose `integer state`
/// walks `100`, `200`, `210`, `300` and `310` under `button_a` and
/// `button_b`, the 4-bit `cnt` counting to `5` and `10` in each green
/// phase, and every light taking its default before the `case` of the
/// state; `reset` returns the state to `100` (the `gentb_constant = 0` wire
/// of the bench). Yosys synthesizes the module (`fsm` extracts the state)
/// and the netlist simulates as the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn fsm_test(
        reset: bool,
        button_a: bool,
        button_b: bool,
        state: i32,
        cnt: u8,
    ) -> (i32, u8, [bool; 4]) {
        let mut next_cnt = 0;
        let mut red_a = true;
        let mut red_b = true;
        let mut green_a = false;
        let mut green_b = false;
        let mut next_state = state;
        let count = cnt.wrapping_add(1) & 0xF;
        if reset {
            next_state = 100;
        } else {
            match state {
                100 => {
                    if button_a && !button_b {
                        next_state = 200;
                    }
                    if !button_a && button_b {
                        next_state = 300;
                    }
                }
                200 => {
                    red_a = false;
                    green_a = true;
                    next_cnt = count;
                    if cnt == 5 {
                        next_state = 210;
                    }
                }
                210 => {
                    red_a = false;
                    green_a = cnt & 1 != 0;
                    next_cnt = count;
                    if cnt == 10 {
                        next_state = 100;
                    }
                }
                300 => {
                    red_b = false;
                    green_b = true;
                    next_cnt = count;
                    if cnt == 5 {
                        next_state = 310;
                    }
                }
                310 => {
                    red_b = false;
                    green_b = cnt & 1 != 0;
                    next_cnt = count;
                    if cnt == 10 {
                        next_state = 100;
                    }
                }
                _ => {}
            }
        }
        (next_state, next_cnt, [red_a, green_a, red_b, green_b])
    }

    holds!(fsm_test => [Verilog]);
};

/// `simple/usb_phy_tests.v:3`, `usb_phy_test01` (from `usb_rx_phy`): the
/// 2-bit `dpll_state` takes `dpll_next_state` from a `case` over all four
/// states under `rx_en`, and 0 under `rst`, and `fs_ce` sets in state
/// `2'h1`. Yosys synthesizes the module and the netlist simulates as the
/// source does: the design holds.
const _: () = {
    #[inline(never)]
    fn usb_phy_test01(rst: bool, rx_en: bool, dpll_state: u8) -> (u8, bool) {
        let mut fs_ce = false;
        let dpll_next_state = match dpll_state & 3 {
            0x0 => {
                if rx_en {
                    0x0
                } else {
                    0x1
                }
            }
            0x1 => {
                fs_ce = true;
                if rx_en { 0x3 } else { 0x2 }
            }
            0x2 => {
                if rx_en {
                    0x0
                } else {
                    0x3
                }
            }
            _ => 0x0,
        };
        let next = if rst { 0 } else { dpll_next_state };
        (next, fs_ce)
    }

    holds!(usb_phy_test01 => [Verilog]);
};

/// `simple/i2c_master_tests.v`, from the OpenCores I2C master
/// `i2c_master_bit_ctrl`: `i2c_test01` clears `cmd_stop` and `al` under the
/// asynchronous `~nReset` and under `rst`, and clocks `al <= ~cmd_stop`
/// otherwise, every assignment carrying the delay `#1`, which synthesis
/// drops; `i2c_test02` reloads the 16-bit `cnt` from the 1-bit `clk_cnt`
/// where `~|cnt` and `~slave_wait` hold, counts it down by `16'h1`
/// otherwise, and clocks `cmd` into `cmd_stop` under `clk_en`. Yosys
/// synthesizes the modules and the netlists simulate as the source does:
/// each design holds.
const _: () = {
    #[inline(never)]
    fn i2c_test01(
        rst: bool,
        n_reset: bool,
        cmd_stop: bool,
        al: bool,
    ) -> (bool, bool) {
        if !n_reset || rst {
            return (false, false);
        }
        let _ = al;
        (cmd_stop, !cmd_stop)
    }

    #[inline(never)]
    fn i2c_test02(
        slave_wait: bool,
        clk_cnt: bool,
        cmd: bool,
        state: (u16, bool, bool),
    ) -> (u16, bool, bool) {
        let (cnt, clk_en, cmd_stop) = state;
        let (next_cnt, next_clk_en) = if cnt == 0 {
            if !slave_wait {
                (u16::from(clk_cnt), true)
            } else {
                (cnt, false)
            }
        } else {
            (cnt.wrapping_sub(0x1), false)
        };
        let next_cmd_stop = if clk_en { cmd } else { cmd_stop };
        (next_cnt, next_clk_en, next_cmd_stop)
    }

    holds!(i2c_test01, i2c_test02 => [Verilog]);
};

/// `simple/omsp_dbg_uart.v:1`, `omsp_dbg_uart` (from the openMSP430 debug
/// UART): the 3-bit `uart_state` walks `RX_SYNC`, `RX_CMD` and `RX_DATA`
/// under `mem_burst`, advancing where `xfer_done | mem_burst` holds, with
/// the asynchronous reset `dbg_rst`, and `cmd_valid` sets in `RX_CMD`. Yosys
/// synthesizes the module and the netlist simulates as the source does: the
/// design holds.
const _: () = {
    const RX_SYNC: u8 = 0x0;
    const RX_CMD: u8 = 0x1;
    const RX_DATA: u8 = 0x2;

    #[inline(never)]
    fn omsp_dbg_uart(
        dbg_rst: bool,
        mem_burst: bool,
        uart_state: u8,
    ) -> (u8, bool) {
        let uart_state = uart_state & 7;
        let uart_state_nxt = match uart_state {
            RX_SYNC => RX_CMD,
            RX_CMD => {
                if mem_burst {
                    RX_DATA
                } else {
                    RX_SYNC
                }
            }
            RX_DATA => RX_SYNC,
            _ => RX_CMD,
        };
        let xfer_done = uart_state != RX_SYNC;
        let cmd_valid = uart_state == RX_CMD && xfer_done;
        let next = if dbg_rst {
            RX_SYNC
        } else if xfer_done | mem_burst {
            uart_state_nxt
        } else {
            uart_state
        };
        (next, cmd_valid)
    }

    holds!(omsp_dbg_uart => [Verilog]);
};

/// `various/fsm-arst.ys`, the asynchronous resets of a state machine over
/// the 8-bit states `RST = 8'b10010010`, `S1 = 8'b01001000` and `S2 =
/// 8'b11000111`: `non_self_rs_fsm` resets on its input `reset`,
/// `semi_self_rs_fsm` on `test || (reset_test == 2)`, a count of the visits
/// to `S2` it clocks itself, and `self_rs_fsm` on its own state `next_state
/// == S1`. After `proc`, `opt_expr`, `opt_clean`, `check` and `opt -nodffe
/// -nosdff`, `fsm_detect` and `fsm_extract` build one `$fsm` in each of the
/// first two and keep the self-driven reset of the third as plain registers
/// (`select -assert-count 1 t:$fsm`, `select -assert-none t:$fsm`): each
/// design holds.
const _: () = {
    const RST: u8 = 0b10010010;
    const S1: u8 = 0b01001000;
    const S2: u8 = 0b11000111;

    #[inline(always)]
    fn next(current_state: u8) -> u8 {
        match current_state {
            RST => S1,
            S1 => S2,
            S2 => S1,
            _ => RST,
        }
    }

    #[inline(never)]
    fn non_self_rs_fsm(reset: bool, current_state: u8) -> (u8, bool) {
        let next_state = next(current_state);
        let s1 = next_state == S1;
        (if reset { RST } else { next_state }, s1)
    }

    #[inline(never)]
    fn semi_self_rs_fsm(
        test: bool,
        current_state: u8,
        reset_test: u8,
    ) -> (u8, u8, bool) {
        let reset_test = reset_test & 3;
        let next_state = next(current_state);
        let s1 = next_state == S1;
        let reset = test || reset_test == 2;
        if reset {
            return (RST, 0, s1);
        }
        let mut reset_test = reset_test;
        if current_state == S2 {
            reset_test = reset_test.wrapping_add(1) & 3;
        }
        (next_state, reset_test, s1)
    }

    #[inline(never)]
    fn self_rs_fsm(next_state: u8) -> (u8, bool) {
        let reset = next_state == S1;
        let state = if reset { RST } else { next(next_state) };
        let state = if state == S1 { RST } else { state };
        (state, state == S1)
    }

    holds!(non_self_rs_fsm, semi_self_rs_fsm, self_rs_fsm => [Verilog]);
};

/// `various/fsm-undef-next.ys` (YosysHQ/yosys issue 6303), `top`: the 3-bit
/// register `r` loads `payload = b ? 3'd5 : a ? 3'd1 : 3'bxxx` under
/// `load`, and `y` selects the payload or `r` under `sel`. `fsm_detect` and
/// `fsm_extract` build one `$fsm`, `fsm` maps it, and `miter -equiv -flatten
/// -make_assert -ignore_gold_x gold gate miter` with `sat -verify -seq 3
/// -prove-asserts -set-init-undef -set-def-inputs -enable_undef miter`
/// proves the undefined next state lands on a valid state: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(load: bool, sel: bool, a: bool, b: bool, r: u8) -> (u8, u8) {
        let payload = if b {
            5
        } else if a {
            1
        } else {
            0
        };
        let y = if sel {
            if load { payload } else { r & 7 }
        } else {
            0
        };
        let r = if load { payload } else { r & 7 };
        (r, y)
    }

    holds!(top => [Verilog]);
};

/// The binary operators `fsm/generate_mk.py` draws, each at the 32 bits of
/// the widest operands and registers it draws: `+`, `-`, `*`, the relations
/// `<`, `<=`, `==`, `!=`, `>=` and `>` (one bit), the shifts `<<`, `>>`,
/// `<<<` and `>>>` (zero past the width, `>>>` logical over unsigned
/// operands), the bitwise `|`, `&`, `^` and `~^`, and the logical `||` and
/// `&&` (one bit).
#[rustc_macro_transparency = "semiopaque"]
macro binary($callback:ident) {
    $callback!(
        add => |l, r| l.wrapping_add(r),
        sub => |l, r| l.wrapping_sub(r),
        mul => |l, r| l.wrapping_mul(r),
        lt => |l, r| u32::from(l < r),
        le => |l, r| u32::from(l <= r),
        eq => |l, r| u32::from(l == r),
        ne => |l, r| u32::from(l != r),
        ge => |l, r| u32::from(l >= r),
        gt => |l, r| u32::from(l > r),
        shl => |l, r| l.checked_shl(r).unwrap_or(0),
        shr => |l, r| l.checked_shr(r).unwrap_or(0),
        sshl => |l, r| l.checked_shl(r).unwrap_or(0),
        sshr => |l, r| l.checked_shr(r).unwrap_or(0),
        or => |l, r| l | r,
        and => |l, r| l & r,
        xor => |l, r| l ^ r,
        xnor => |l, r| !(l ^ r),
        logic_or => |l, r| u32::from(l != 0 || r != 0),
        logic_and => |l, r| u32::from(l != 0 && r != 0),
    );
}

/// `fsm/generate_mk.py`, the shape of its `uut_*` designs with the one reset
/// `rst`, for each binary operator: the 16-bit `state` walks the states `0`,
/// `1` and `65535` (the two ends of the draw and one step), `rst` loads `x`,
/// `y` and `z` with constants of the draw (`305419896`, `195948557`,
/// `2147483647`) and `state` with `0`, and each state writes `x`, `y` and
/// `z` from the operator over the inputs and the registers before the edge
/// and moves on where a comparison of two such expressions holds. `proc`,
/// then `opt`, `wreduce`, `share`, `opt` and `fsm` on the copy `gate`, and
/// `miter -equiv -flatten -ignore_gold_x -make_outputs -make_outcmp gold
/// gate miter` with `sat -verify-no-timeout -timeout 20 -seq 5 -set-at 1
/// in_rst 1 -prove trigger 0 -prove-skip 1` prove the extracted machine
/// equal to the design: each design holds.
const _: () = {
    const S0: u16 = 0;
    const S1: u16 = 1;
    const S2: u16 = 65535;

    #[rustc_macro_transparency = "semiopaque"]
    macro machine($($name:ident => |$l:ident, $r:ident| $value:expr),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(
                rst: bool,
                inputs: [u32; 3],
                state: u16,
                registers: [u32; 3],
            ) -> (u16, [u32; 3]) {
                #[inline(always)]
                fn op($l: u32, $r: u32) -> u32 {
                    $value
                }

                let [a, b, c] = inputs;
                let [x, y, z] = registers;
                let mut next = (state, [x, y, z]);
                if rst {
                    next = (S0, [305419896, 195948557, 2147483647]);
                } else {
                    match state {
                        S0 => {
                            next.1 = [op(a, b), op(b, c), op(c, x)];
                            if op(a, x) < b {
                                next.0 = S1;
                            }
                        }
                        S1 => {
                            next.1 = [op(y, z), op(z, a), op(x, y)];
                            if op(b, y) >= c {
                                next.0 = S2;
                            }
                        }
                        S2 => {
                            next.1 = [op(z, x), op(a, c), op(y, b)];
                            if op(c, z) > a {
                                next.0 = S0;
                            }
                        }
                        _ => {}
                    }
                }
                next
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    binary!(machine);
};

/// `fsm/generate_mk.py`, the same shape for each unary operator it draws:
/// `+`, `-`, `~`, the reductions `|`, `&`, `^` and `~^` (one bit), the
/// logical `!` (one bit), and `$signed` and `$unsigned`, which keep the 32
/// bits of an unsigned operand. The extracted machine and the design prove
/// equal under the same script: each design holds.
const _: () = {
    const S0: u16 = 0;
    const S1: u16 = 1;
    const S2: u16 = 65535;

    #[rustc_macro_transparency = "semiopaque"]
    macro machine($($name:ident => |$v:ident| $value:expr),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(
                rst: bool,
                inputs: [u32; 3],
                state: u16,
                registers: [u32; 3],
            ) -> (u16, [u32; 3]) {
                #[inline(always)]
                fn op($v: u32) -> u32 {
                    $value
                }

                let [a, b, c] = inputs;
                let [x, y, z] = registers;
                let mut next = (state, [x, y, z]);
                if rst {
                    next = (S0, [305419896, 195948557, 2147483647]);
                } else {
                    match state {
                        S0 => {
                            next.1 = [op(a), op(b), op(x)];
                            if op(c) < op(y) {
                                next.0 = S1;
                            }
                        }
                        S1 => {
                            next.1 = [op(z), op(a), op(y)];
                            if op(b) >= op(z) {
                                next.0 = S2;
                            }
                        }
                        S2 => {
                            next.1 = [op(c), op(x), op(b)];
                            if op(a) > op(x) {
                                next.0 = S0;
                            }
                        }
                        _ => {}
                    }
                }
                next
            }
        )+

        holds!($($name),+ => [Verilog]);
    }

    machine!(
        plus => |v| v,
        minus => |v| v.wrapping_neg(),
        not => |v| !v,
        reduce_or => |v| u32::from(v != 0),
        reduce_and => |v| u32::from(v == u32::MAX),
        reduce_xor => |v| v.count_ones() & 1,
        reduce_xnor => |v| !v.count_ones() & 1,
        logic_not => |v| u32::from(v == 0),
        signed => |v| v,
        unsigned => |v| v,
    );
};

/// `fsm/generate_mk.py`, the shape of its `uut_*` designs with the two resets
/// `rst1` and `rst2`: the output `rst = rst1 || rst2`, `rst1` loads the
/// constants as `rst` does above, and `rst2`, checked after the `case`,
/// loads `x = a`, `y = b`, `z = c` and the state `1` over every write of the
/// state, shown here over `+`. The miter proves the extracted machine equal
/// to the design under `-set-at 1 gold_rst 1`: the design holds.
const _: () = {
    const S0: u16 = 0;
    const S1: u16 = 1;
    const S2: u16 = 65535;

    #[inline(never)]
    fn uut_rst2(
        resets: (bool, bool),
        inputs: [u32; 3],
        state: u16,
        registers: [u32; 3],
    ) -> (u16, [u32; 3], bool) {
        let (rst1, rst2) = resets;
        let rst = rst1 || rst2;
        let [a, b, c] = inputs;
        let [x, y, z] = registers;
        let mut next = (state, [x, y, z]);
        if rst1 {
            next = (S0, [305419896, 195948557, 2147483647]);
        } else {
            match state {
                S0 => {
                    next.1 = [
                        a.wrapping_add(b),
                        b.wrapping_add(c),
                        c.wrapping_add(x),
                    ];
                    if a.wrapping_add(x) < b {
                        next.0 = S1;
                    }
                }
                S1 => {
                    next.1 = [
                        y.wrapping_add(z),
                        z.wrapping_add(a),
                        x.wrapping_add(y),
                    ];
                    if b.wrapping_add(y) >= c {
                        next.0 = S2;
                    }
                }
                S2 => {
                    next.1 = [
                        z.wrapping_add(x),
                        a.wrapping_add(c),
                        y.wrapping_add(b),
                    ];
                    if c.wrapping_add(z) > a {
                        next.0 = S0;
                    }
                }
                _ => {}
            }
            if rst2 {
                next = (S1, [a, b, c]);
            }
        }
        (next.0, next.1, rst)
    }

    holds!(uut_rst2 => [Verilog]);
};

/// The state machines of the asic-world examples, which
/// `asicworld/generate_mk.py` runs through `autotest.sh -e`:
/// `asicworld/code_tidbits_fsm_using_always.v`, `fsm_using_always`, and
/// `asicworld/code_tidbits_fsm_using_function.v`, `fsm_using_function`, a
/// one-hot arbiter of two requests over the states `IDLE`, `GNT0` and
/// `GNT1` (`3'b001`, `3'b010`, `3'b100`) whose next state a combinational
/// process or the function `fsm_function` computes and whose grants a second
/// clocked process decodes from the state before the edge, every
/// nonblocking assignment carrying the delay `#1` Yosys leaves out; and
/// `asicworld/code_tidbits_fsm_using_single_always.v`,
/// `fsm_using_single_always`, the same arbiter in one clocked process that
/// writes the grants beside the state. Yosys synthesizes each module and the
/// netlist simulates as the source does: each design holds.
const _: () = {
    const IDLE: u8 = 0b001;
    const GNT0: u8 = 0b010;
    const GNT1: u8 = 0b100;

    #[inline(always)]
    fn grants(state: u8) -> (bool, bool) {
        match state {
            IDLE => (false, false),
            GNT0 => (true, false),
            GNT1 => (false, true),
            _ => (false, false),
        }
    }

    #[inline(never)]
    fn fsm_using_always(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: u8,
    ) -> (u8, bool, bool) {
        let next_state = match state {
            IDLE => {
                if req_0 {
                    GNT0
                } else if req_1 {
                    GNT1
                } else {
                    IDLE
                }
            }
            GNT0 => {
                if req_0 {
                    GNT0
                } else {
                    IDLE
                }
            }
            GNT1 => {
                if req_1 {
                    GNT1
                } else {
                    IDLE
                }
            }
            _ => IDLE,
        };
        if reset {
            (IDLE, false, false)
        } else {
            let (gnt_0, gnt_1) = grants(state);
            (next_state, gnt_0, gnt_1)
        }
    }

    #[inline(always)]
    fn fsm_function(state: u8, req_0: bool, req_1: bool) -> u8 {
        match state {
            IDLE => {
                if req_0 {
                    GNT0
                } else if req_1 {
                    GNT1
                } else {
                    IDLE
                }
            }
            GNT0 => {
                if req_0 {
                    GNT0
                } else {
                    IDLE
                }
            }
            GNT1 => {
                if req_1 {
                    GNT1
                } else {
                    IDLE
                }
            }
            _ => IDLE,
        }
    }

    #[inline(never)]
    fn fsm_using_function(
        reset: bool,
        req_0: bool,
        req_1: bool,
        state: u8,
    ) -> (u8, bool, bool) {
        let next_state = fsm_function(state, req_0, req_1);
        if reset {
            (IDLE, false, false)
        } else {
            let (gnt_0, gnt_1) = grants(state);
            (next_state, gnt_0, gnt_1)
        }
    }

    #[inline(never)]
    fn fsm_using_single_always(
        reset: bool,
        req_0: bool,
        req_1: bool,
        (state, gnt_0, gnt_1): (u8, bool, bool),
    ) -> (u8, bool, bool) {
        if reset {
            return (IDLE, false, false);
        }
        let mut next = (state, gnt_0, gnt_1);
        match state {
            IDLE => {
                if req_0 {
                    next.0 = GNT0;
                    next.1 = true;
                } else if req_1 {
                    next.2 = true;
                    next.0 = GNT1;
                } else {
                    next.0 = IDLE;
                }
            }
            GNT0 => {
                if req_0 {
                    next.0 = GNT0;
                } else {
                    next.1 = false;
                    next.0 = IDLE;
                }
            }
            GNT1 => {
                if req_1 {
                    next.0 = GNT1;
                } else {
                    next.2 = false;
                    next.0 = IDLE;
                }
            }
            _ => next.0 = IDLE,
        }
        next
    }

    holds!(
        fsm_using_always,
        fsm_using_function,
        fsm_using_single_always
        => [Verilog]
    );
};

/// `asicworld/code_verilog_tutorial_fsm_full.v`, `fsm_full`: an arbiter of
/// four requests over the binary states `IDLE` and `GNT0` to `GNT3`
/// (`3'b000` to `3'b100`), the next state from a combinational process and
/// the grants from the state before the edge in the clocked process, each
/// grant set in its state and every grant cleared in `IDLE`; the `default`
/// item of the clocked `case` overrides the next state with `IDLE`.
/// `asicworld/code_verilog_tutorial_fsm_full_tb.v` drives it. Yosys
/// synthesizes the module and the netlist simulates as the source does: the
/// design holds.
const _: () = {
    const IDLE: u8 = 0b000;
    const GNT0: u8 = 0b001;
    const GNT1: u8 = 0b010;
    const GNT2: u8 = 0b011;
    const GNT3: u8 = 0b100;

    #[inline(never)]
    fn fsm_full(
        reset: bool,
        [req_0, req_1, req_2, req_3]: [bool; 4],
        state: u8,
        grants: [bool; 4],
    ) -> (u8, [bool; 4]) {
        let next_state = match state {
            IDLE => {
                if req_0 {
                    GNT0
                } else if req_1 {
                    GNT1
                } else if req_2 {
                    GNT2
                } else if req_3 {
                    GNT3
                } else {
                    IDLE
                }
            }
            GNT0 => {
                if !req_0 {
                    IDLE
                } else {
                    GNT0
                }
            }
            GNT1 => {
                if !req_1 {
                    IDLE
                } else {
                    GNT1
                }
            }
            GNT2 => {
                if !req_2 {
                    IDLE
                } else {
                    GNT2
                }
            }
            GNT3 => {
                if !req_3 {
                    IDLE
                } else {
                    GNT3
                }
            }
            _ => IDLE,
        };
        if reset {
            return (IDLE, [false; 4]);
        }
        let mut next = (next_state, grants);
        match state {
            IDLE => next.1 = [false; 4],
            GNT0 => next.1[0] = true,
            GNT1 => next.1[1] = true,
            GNT2 => next.1[2] = true,
            GNT3 => next.1[3] = true,
            _ => next.0 = IDLE,
        }
        next
    }

    holds!(fsm_full => [Verilog]);
};

/// `simple/sincos.v:1`, `d`: the CORDIC rotation of the named block
/// `DESIGN_PROCESSOR`, whose block registers `i` (5 bits), `state` (1 bit)
/// and the signed 20-bit `x`, `y` and `z` hold across edges while `dx`, `dy`
/// and `dz` take a value each edge before any read. `start` loads `x =
/// 159188`, `y = 0` and `z = z0`; each step shifts `y` and `x` right by `i`
/// with their sign (`>>>` of a signed value by `$signed({1'b0, i})`, an
/// amount read unsigned), takes `dz` from the 18 items of the arctangent
/// table (`205887` to `2`, `default` 1), rotates by the sign of `z`, and at
/// `i == 19 - 1` clocks `x` and `y` into `cos_z0` and `sin_z0`; `reset`
/// sets `cos_z0 = 1` asynchronously. Yosys synthesizes the module and the
/// netlist simulates as the source does: the design holds.
const _: () = {
    #[inline(always)]
    fn s20(value: i32) -> i32 {
        value.wrapping_shl(12).wrapping_shr(12)
    }

    #[inline(never)]
    fn d(
        z0: i32,
        start: bool,
        reset: bool,
        (cos_z0, sin_z0, done): (i32, i32, bool),
        (i, state, x, y, z): (u8, bool, i32, i32, i32),
    ) -> ((i32, i32, bool), (u8, bool, i32, i32, i32)) {
        let z0 = s20(z0);
        if reset {
            return ((1, 0, false), (0, false, 0, 0, 0));
        }
        let mut outputs = (cos_z0, sin_z0, done);
        let (mut i, mut state, mut x, mut y, mut z) = (i, state, x, y, z);
        match state {
            false => {
                if start {
                    x = 159188;
                    y = 0;
                    z = z0;
                    i = 0;
                    outputs.2 = false;
                    state = true;
                }
            }
            true => {
                let dx = s20(y.checked_shr(u32::from(i)).unwrap_or(y >> 31));
                let dy = s20(x.checked_shr(u32::from(i)).unwrap_or(x >> 31));
                let dz = match i {
                    0 => 205887,
                    1 => 121542,
                    2 => 64220,
                    3 => 32599,
                    4 => 16363,
                    5 => 8189,
                    6 => 4096,
                    7 => 2048,
                    8 => 1024,
                    9 => 512,
                    10 => 256,
                    11 => 128,
                    12 => 64,
                    13 => 32,
                    14 => 16,
                    15 => 8,
                    16 => 4,
                    17 => 2,
                    _ => 1,
                };
                if z >= 0 {
                    x = s20(x.wrapping_sub(dx));
                    y = s20(y.wrapping_add(dy));
                    z = s20(z.wrapping_sub(dz));
                } else {
                    x = s20(x.wrapping_add(dx));
                    y = s20(y.wrapping_sub(dy));
                    z = s20(z.wrapping_add(dz));
                }
                if i == 19 - 1 {
                    outputs = (x, y, true);
                    state = false;
                } else {
                    i = i.wrapping_add(1) & 0x1F;
                }
            }
        }
        (outputs, (i, state, x, y, z))
    }

    holds!(d => [Verilog]);
};

/// `simple/subbytes.v:1`, `subbytes_00`: the clocked process writes
/// `data_reg`, `state` and `ready_o` with blocking assignments from the
/// values the combinational process computes, and clears them on `negedge
/// reset`; the combinational process splits `data_i` and `data_reg` into the
/// byte arrays `data_array` and `data_reg_var`, answers `data_array[state]`
/// as `sbox_data_o`, and in state 0 writes `sbox_data_i` into
/// `data_reg_var[state]`, joins the array into `data_reg_128` and steps the
/// state, while a nonzero state waits for `start_i`. Yosys synthesizes the
/// module and the netlist simulates as the source does: the design holds.
const _: () = {
    #[inline(never)]
    fn subbytes_00(
        reset: bool,
        start_i: bool,
        decrypt_i: bool,
        data_i: u32,
        sbox_data_i: u8,
        (state, data_reg, ready_o): (u8, u32, bool),
    ) -> ((u8, u32, bool), (bool, u32, u8, bool)) {
        let data_i_var = data_i;
        let data_array = [
            (data_i_var >> 24) as u8,
            (data_i_var >> 16) as u8,
            (data_i_var >> 8) as u8,
            data_i_var as u8,
        ];
        let mut data_reg_var = [
            (data_reg >> 24) as u8,
            (data_reg >> 16) as u8,
            (data_reg >> 8) as u8,
            data_reg as u8,
        ];
        let sbox_decrypt_o = decrypt_i;
        let sbox_data_o = data_array[usize::from(state & 3)];
        let mut next_state = state;
        let mut next_data_reg = data_reg;
        let next_ready_o = false;
        let data_o = data_reg;
        if state != 0 {
            if start_i {
                next_state = 1;
            }
        } else {
            data_reg_var[usize::from(state & 3)] = sbox_data_i;
            let data_reg_128 = u32::from(data_reg_var[0]) << 24
                | u32::from(data_reg_var[1]) << 16
                | u32::from(data_reg_var[2]) << 8
                | u32::from(data_reg_var[3]);
            next_data_reg = data_reg_128;
            next_state = state.wrapping_add(1) & 3;
        }
        let registers = if !reset {
            (0, 0, false)
        } else {
            (next_state, next_data_reg, next_ready_o)
        };
        (registers, (ready_o, data_o, sbox_data_o, sbox_decrypt_o))
    }

    holds!(subbytes_00 => [Verilog]);
};

/// `various/bug1781.ys`, the design `top`: on `posedge clk, posedge rst` the
/// 2-bit `state` clears under `rst` and otherwise steps `2'b00` to `2'b01`,
/// `2'b01` to `2'b10` and `2'b10` to `2'b00`, keeping `2'b11`, and the
/// instance `sub_i` of the `(* blackbox, keep *)` `sub` reads `i = (state ==
/// 0)`. `proc` and `fsm` keep a driver on the input of `sub_i`: the design
/// holds.
const _: () = {
    #[inline(never)]
    fn top(rst: bool, state: u8) -> (u8, bool) {
        let next = if rst {
            0
        } else {
            match state & 0b11 {
                0b00 => 0b01,
                0b01 => 0b10,
                0b10 => 0b00,
                other => other,
            }
        };
        (next, state & 0b11 == 0)
    }

    holds!(top => [Verilog]);
};
