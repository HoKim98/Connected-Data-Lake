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
