//! Control flow: the graph checks the kernel runs before it walks a path
//! (unreachable instructions, jumps out of range, back edges for the
//! unprivileged loader, a last instruction that falls off the program,
//! reserved fields and unknown opcodes), the infinite loops it detects
//! while it walks, the dead code it leaves unwalked, the trap a reachable
//! `__bpf_trap` stands for, and the indirect jumps (`gotox`) through jump
//! tables.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_cfg.c`: `unreachable`, `unreachable2`,
//!   `out_of_range_jump`, `out_of_range_jump2`, `invalid_dw_ldsx`,
//!   `loop_back_edge`, `loop2_back_edge`, `conditional_loop`,
//!   `conditional_loop2`, `uncond_loop_after_cond_jmp`,
//!   `uncond_loop_in_subprog_after_cond_jmp` with `never_ending_subprog`.
//! - `progs/verifier_bpf_trap.c`: `bpf_trap_with_simple_c`,
//!   `bpf_trap_at_func_end`, `dead_bpf_trap_in_middle`,
//!   `live_bpf_trap_in_middle`; its `bpf_builtin_trap_with_simple_c` program
//!   stands compiled out (`#if __clang_major__ >= 21 && 0`).
//! - `progs/verifier_gotox.c`: `jump_table_ok`,
//!   `jump_table_reserved_field_src_reg`,
//!   `jump_table_reserved_field_non_zero_off`,
//!   `jump_table_reserved_field_non_zero_imm`, `jump_table_terminal_gotox`,
//!   `jump_table_terminal_gotox_subprog` with `terminal_gotox_subprog1` and
//!   `terminal_gotox_subprog2`, `jump_table_no_jump_table`,
//!   `jump_table_incorrect_dst_reg_type`, `jump_table_invalid_read_size_u32`,
//!   `jump_table_invalid_read_size_u16`, `jump_table_invalid_read_size_u8`,
//!   `jump_table_misaligned_access`, `jump_table_invalid_mem_acceess_pos`,
//!   `jump_table_invalid_mem_acceess_neg`, `jump_table_add_sub_ok`,
//!   `jump_table_no_writes`, `jump_table_use_reg_r0` to
//!   `jump_table_use_reg_r9`, `jump_table_outside_subprog` with `test_subprog`,
//!   `jump_table_contains_non_unique_values`, `spill_fill_ptr_to_insn`.
//! - `progs/compute_live_registers.c`: `gotox`.
//! - `verifier/dead_code.c`: "dead code: start", "dead code: mid 1", "dead
//!   code: mid 2", "dead code: end 1", "dead code: end 2", "dead code: end 3",
//!   "dead code: tail of main + func", "dead code: tail of main + two
//!   functions", "dead code: function in the middle and mid of another func",
//!   "dead code: middle of main before call", "dead code: start of a function",
//!   "dead code: zero extension".
//! - `verifier/junk_insn.c`: "junk insn", "junk insn2", "junk insn3", "junk
//!   insn4", "junk insn5".
//! - `verifier/basic.c`: "empty prog", "only exit insn", "no bpf_exit".
//! - `prog_tests/bpf_gotox.c`: the raw programs of `check-ldimm64-off` (the
//!   offsets 0 to 72 of `__check_ldimm64_off_prog_load`, then 7 and 80) and of
//!   `check-ldimm64-off-gotox` (the 62 `allow_offsets` and the 15
//!   `reject_offsets` loads).
//! - `prog_tests/bpf_insn_array.c`: `one2one`, `simple`, `deletions`,
//!   `deletions-with-functions`, `blindness`, `incorrect-index` (its two
//!   loads), `load-unfrozen-map` (its two loads), `no-map-reuse` (its three
//!   loads), `bpf-side-ops` (its two loads).
//! - `progs/bpf_gotox.c`, with the verdict `prog_tests/bpf_gotox.c` states on
//!   `bpf_gotox__load`: `one_switch`, `one_switch_non_zero_sec_off`,
//!   `simple_test_other_sec`, `two_switches`, `big_jump_table`,
//!   `one_jump_two_maps`, `one_map_two_jumps`, `f1` with `f0`,
//!   `use_static_global1`, `use_static_global2`, `use_static_global_other_sec`
//!   with `__static_global`, `use_nonstatic_global1`, `use_nonstatic_global2`,
//!   `use_nonstatic_global_other_sec` with `__nonstatic_global`,
//!   `load_with_nonzero_offset`.
//!
//! A `socket` program of `test_verifier` with no separate unprivileged
//! verdict takes its verdict for both loaders.
//!
//! The family gathers, below `3rd/ubpf`, the control flow programs of the
//! uBPF suite: `tests/early-exit.data`, `tests/errors/err-infinite-loop.data`,
//! `tests/errors/err-jmp-out.data`, `tests/errors/err-jmp-lddw.data`,
//! `tests/errors/err-unknown-opcode.data`,
//! `tests/errors/err-invalid-reg-dst.data`,
//! `tests/errors/err-invalid-reg-src.data`, `tests/err-write-r10.dst` and the
//! program of `custom_tests/srcs/ubpf_test_jit_unexpected_instruction.cc`.
//!
//! A program of the suite the kernel judges too reads twice, as the module
//! doc of the eBPF checks states: the uBPF reading under the name of the
//! program carries the eBPF verdict, and the kernel reading under the same
//! name plus `_kernel` opens with the `struct __sk_buff` of
//! `BPF_PROG_TYPE_SOCKET_FILTER`, holds the same instructions and carries the
//! Kernel Safe and Express Data Path verdicts.

use super::*;

/// `progs/verifier_cfg.c:8` to `:73`, "unreachable", "unreachable2", "out of
/// range jump", "out of range jump2" and "invalid DW LDSX instruction in
/// diagnostics": `exit; exit`, `goto l0; goto l0; l0: exit`, a jump past the
/// last instruction, `goto -2` before the first, and an 8-byte sign-extending
/// load (`BPF_LDX | BPF_MEMSX | BPF_DW`), an encoding outside the
/// instruction set. `__failure __msg("unreachable") __failure_unpriv` (twice),
/// `__failure __msg("jump out of range") __failure_unpriv` (twice) and
/// `__failure __msg("BUG_ldx_99")`: the kernel ends the five loads before it
/// walks a path.
///
/// The second `exit` of "unreachable", the second `goto l0` of
/// "unreachable2" and the `exit` past each jump out of range read as the
/// block [`unreachable_instruction`] guards, and the `exit` that reads `r0`
/// the program leaves unwritten as [`ended`].
///
/// The unprivileged loader reads as `unreachable_unprivileged`,
/// `unreachable2_unprivileged`, `out_of_range_jump_unprivileged` and
/// `out_of_range_jump2_unprivileged`: the kernel ends the loads for it.
const _: () = {
    #[inline(never)]
    fn unreachable(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        if unreachable_instruction() {
            return ended();
        }
        ended()
    }

    #[inline(never)]
    fn unreachable_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        if unreachable_instruction() {
            return ended();
        }
        ended()
    }

    #[inline(never)]
    fn unreachable2(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        if unreachable_instruction() {
            return ended();
        }
        ended()
    }

    #[inline(never)]
    fn unreachable2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        if unreachable_instruction() {
            return ended();
        }
        ended()
    }

    #[inline(never)]
    fn out_of_range_jump(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        if unreachable_instruction() {
            return ended();
        }
        ended()
    }

    #[inline(never)]
    fn out_of_range_jump_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        if unreachable_instruction() {
            return ended();
        }
        ended()
    }

    #[inline(never)]
    fn out_of_range_jump2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        if unreachable_instruction() {
            return ended();
        }
        ended()
    }

    #[inline(never)]
    fn out_of_range_jump2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        if unreachable_instruction() {
            return ended();
        }
        ended()
    }

    #[inline(never)]
    fn invalid_dw_ldsx(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    breaks!(
        unreachable,
        unreachable_unprivileged,
        unreachable2,
        unreachable2_unprivileged,
        out_of_range_jump,
        out_of_range_jump_unprivileged,
        out_of_range_jump2,
        out_of_range_jump2_unprivileged,
        invalid_dw_ldsx,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_cfg.c:75` to `:101`, "loop (back-edge)" and "loop2
/// (back-edge)": `l0: goto l0; exit` and `l0: r1 = r0; r2 = r0; r3 = r0; goto
/// l0; exit`, whose `exit` no path reaches. `__failure __msg("unreachable insn
/// 1")` and `__msg("unreachable insn 4")`, each with `__msg_unpriv("back-
/// edge")`: the kernel ends both loads before it walks a path.
///
/// The `exit` past each `goto l0` reads as the block
/// [`unreachable_instruction`] guards, inside the loop the jump closes, and
/// the reads of `r0` the program leaves unwritten as [`ended`].
///
/// The unprivileged loader reads as `loop_back_edge_unprivileged` and
/// `loop2_back_edge_unprivileged`: the kernel ends both loads for it.
const _: () = {
    #[inline(never)]
    fn loop_back_edge(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        loop {
            if unreachable_instruction() {
                return ended();
            }
        }
    }

    #[inline(never)]
    fn loop_back_edge_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        loop {
            if unreachable_instruction() {
                return ended();
            }
        }
    }

    #[inline(never)]
    fn loop2_back_edge(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        loop {
            let r0 = ended();
            let _r1 = r0;
            let _r2 = r0;
            let _r3 = r0;
            if unreachable_instruction() {
                return r0;
            }
        }
    }

    #[inline(never)]
    fn loop2_back_edge_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        loop {
            let r0 = ended();
            let _r1 = r0;
            let _r2 = r0;
            let _r3 = r0;
            if unreachable_instruction() {
                return r0;
            }
        }
    }

    breaks!(
        loop_back_edge,
        loop_back_edge_unprivileged,
        loop2_back_edge,
        loop2_back_edge_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_cfg.c:103` to `:174`, "conditional loop", "conditional
/// loop (2)" and "unconditional loop after conditional jump" (twice): `r0 =
/// r1`, then `r2 = r0; r3 = r0` repeated while the context pointer `r1`
/// compares equal to 0; `r9 = 2` less `r3 = 0x20`, `r4 = 0x35` and `r8` on
/// each step while `r8 += r4` stays below `0x64`, from `r8 = r4`, `r9`
/// returned; `r0 = 1` repeated forever past `if r0 > 0` on `r0 = 0`; and the
/// same in a call of a local function that jumps onto itself (`goto -1`).
/// `__failure __msg("infinite loop detected") __msg_unpriv("back-edge")`,
/// `__success __failure_unpriv __msg_unpriv("back-edge from insn 10 to
/// 11")`, `__failure __msg("infinite loop detected") __failure_unpriv
/// __msg_unpriv("back-edge from insn 3 to 2")` and `__failure
/// __msg("infinite loop detected")`: the kernel ends the four loads, the
/// second for the unprivileged loader alone.
///
/// The unprivileged loader reads as `conditional_loop_unprivileged`,
/// `conditional_loop2_unprivileged` and
/// `uncond_loop_after_cond_jmp_unprivileged`: the kernel ends the loads for it.
const _: () = {
    #[inline(never)]
    fn conditional_loop(context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r1 = context;
        let r0 = r1;
        loop {
            let _r2 = r0;
            let _r3 = r0;
            if address(r1) != 0 {
                break;
            }
        }
        address(r0)
    }

    #[inline(never)]
    fn conditional_loop_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r1 = context;
        let r0 = r1;
        loop {
            let _r2 = r0;
            let _r3 = r0;
            if address(r1) != 0 {
                break;
            }
        }
        address(r0)
    }

    #[inline(never)]
    fn conditional_loop2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r9: u64 = 2;
        let r3: u64 = 0x20;
        let r4: u64 = 0x35;
        let mut r8 = r4;
        loop {
            r8 = r8.wrapping_add(r4);
            if r8 >= 0x64 {
                break;
            }
            r9 = r9.wrapping_sub(r3);
            r9 = r9.wrapping_sub(r4);
            r9 = r9.wrapping_sub(r8);
        }
        r9
    }

    #[inline(never)]
    fn conditional_loop2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r9: u64 = 2;
        let r3: u64 = 0x20;
        let r4: u64 = 0x35;
        let mut r8 = r4;
        loop {
            r8 = r8.wrapping_add(r4);
            if r8 >= 0x64 {
                break;
            }
            r9 = r9.wrapping_sub(r3);
            r9 = r9.wrapping_sub(r4);
            r9 = r9.wrapping_sub(r8);
        }
        r9
    }

    #[inline(never)]
    fn uncond_loop_after_cond_jmp(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 0;
        if r0 > 0 {
            return r0;
        }
        loop {
            r0 = 1;
            let _ = r0;
        }
    }

    #[inline(never)]
    fn uncond_loop_after_cond_jmp_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0: u64 = 0;
        if r0 > 0 {
            return r0;
        }
        loop {
            r0 = 1;
            let _ = r0;
        }
    }

    #[inline(never)]
    fn never_ending_subprog(r1: u64) -> u64 {
        loop {
            let _r0 = r1;
        }
    }

    #[inline(never)]
    fn uncond_loop_in_subprog_after_cond_jmp(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        r1: u64,
    ) -> u64 {
        let mut r0: u64 = 0;
        if r0 > 0 {
            return r0;
        }
        r0 = r0.wrapping_add(1);
        let _ = r0;
        never_ending_subprog(r1)
    }

    holds!(conditional_loop2 => [LinuxSafe, XDP]);
    breaks!(
        conditional_loop,
        conditional_loop_unprivileged,
        conditional_loop2_unprivileged,
        uncond_loop_after_cond_jmp,
        uncond_loop_after_cond_jmp_unprivileged,
        uncond_loop_in_subprog_after_cond_jmp,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bpf_trap.c:16` to `:69`, "__bpf_trap with simple c
/// code", "__bpf_trap as the second-from-last insn", "dead code __bpf_trap in
/// the middle of code" and "reachable __bpf_trap in the middle of code": a
/// call of `__bpf_trap()`, a call of it between `r0 = 0` and `exit`, and a
/// call of it that `if r0 == 0 goto +1` on `r0 = 0` skips, or that `if r0
/// == 1 goto +1` leaves in place, before `r0 = 2`. `__failure
/// __msg("unexpected __bpf_trap() due to uninitialized variable?")` (three
/// times) and `__success`: the kernel loads the third program and ends the
/// other three.
const _: () = {
    #[inline(never)]
    fn bpf_trap_with_simple_c(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn bpf_trap_at_func_end(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn dead_bpf_trap_in_middle(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 0;
        if r0 != 0 {
            ended();
        }
        r0 = 2;
        r0
    }

    #[inline(never)]
    fn live_bpf_trap_in_middle(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 0;
        if r0 != 1 {
            ended();
        }
        r0 = 2;
        r0
    }

    holds!(dead_bpf_trap_in_middle => [LinuxSafe, XDP]);
    breaks!(
        bpf_trap_with_simple_c,
        bpf_trap_at_func_end,
        live_bpf_trap_in_middle,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_gotox.c:44` to `:47`, `jump_table_ok`,
/// `jump_table_reserved_field_src_reg`,
/// `jump_table_reserved_field_non_zero_off` and
/// `jump_table_reserved_field_non_zero_imm`: `r0 = jt0 ll` addresses the
/// table `{ ret0, ret1 }` (instructions 5 and 7), `r0 += 8` and an 8-byte
/// load answer `ret1`, and `gotox r0` jumps there to `r0 = 1`, with the
/// source register, the offset and the immediate of `gotox` at 0, or at
/// `BPF_REG_1`, 1 or 1. `__success __retval(1)` and `__failure
/// __msg("BPF_JA|BPF_X uses reserved fields")` (three times): the kernel
/// loads the first program and ends the other three before it walks a
/// path.
const _: () = {
    static JT0: [u64; 2] = [5, 7];

    #[inline(never)]
    fn jump_table_ok(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0 = (&raw const JT0).cast::<u8>();
        r0 = r0.wrapping_add(8);
        let r0 = load64(r0, 0);
        match r0 {
            5 => 0,
            7 => 1,
            _ => ended(),
        }
    }

    #[inline(never)]
    fn jump_table_reserved_field_src_reg(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = (&raw const JT0).cast::<u8>();
        r0 = r0.wrapping_add(8);
        let _r0 = load64(r0, 0);
        ended()
    }

    #[inline(never)]
    fn jump_table_reserved_field_non_zero_off(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = (&raw const JT0).cast::<u8>();
        r0 = r0.wrapping_add(8);
        let _r0 = load64(r0, 0);
        ended()
    }

    #[inline(never)]
    fn jump_table_reserved_field_non_zero_imm(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = (&raw const JT0).cast::<u8>();
        r0 = r0.wrapping_add(8);
        let _r0 = load64(r0, 0);
        ended()
    }

    holds!(jump_table_ok => [LinuxSafe, XDP]);
    breaks!(
        jump_table_reserved_field_src_reg,
        jump_table_reserved_field_non_zero_off,
        jump_table_reserved_field_non_zero_imm,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_gotox.c:72` to `:107`, `jump_table_terminal_gotox`,
/// `jump_table_terminal_gotox_subprog` with `terminal_gotox_subprog1` and
/// `terminal_gotox_subprog2`, and `jump_table_no_jump_table`: a program, and
/// a local function of `.text`, whose last instruction `gotox r0` jumps back
/// through the one-entry table `{ ret0 }` (instruction 4) to `r0 = 0`, the
/// second program calling that local function and one that returns 0; and
/// a `gotox r0` with no table in its function. `__success __retval(0)`
/// (twice) and `__failure __msg("no jump tables found for subprog starting
/// at 0")`: the kernel loads the first two programs and ends the third
/// before it walks a path.
const _: () = {
    static JT0: [u64; 1] = [4];

    #[inline(never)]
    fn jump_table_terminal_gotox(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0 = (&raw const JT0).cast::<u8>();
        let r0 = load64(r0, 0);
        match r0 {
            4 => 0,
            _ => ended(),
        }
    }

    #[inline(never)]
    fn terminal_gotox_subprog1() -> u64 {
        let r0 = (&raw const JT0).cast::<u8>();
        let r0 = load64(r0, 0);
        match r0 {
            4 => 0,
            _ => ended(),
        }
    }

    #[inline(never)]
    fn terminal_gotox_subprog2() -> u64 {
        0
    }

    #[inline(never)]
    fn jump_table_terminal_gotox_subprog(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        terminal_gotox_subprog1();
        terminal_gotox_subprog2()
    }

    #[inline(never)]
    fn jump_table_no_jump_table(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    holds!(
        jump_table_terminal_gotox,
        jump_table_terminal_gotox_subprog,
        => [LinuxSafe, XDP]
    );
    breaks!(jump_table_no_jump_table => [LinuxSafe, XDP]);
};

/// `progs/verifier_gotox.c:109` to `:242`, `jump_table_incorrect_dst_reg_type`,
/// `jump_table_invalid_read_size_u32`, `..._u16`, `..._u8`,
/// `jump_table_misaligned_access`, `jump_table_invalid_mem_acceess_pos` and
/// `jump_table_invalid_mem_acceess_neg`: past `r0 = jt0 ll` on the table `{
/// ret0, ret1 }`, `gotox r1` on `r1 = 42`; loads of 4, 2 and 1 bytes at `r0
/// + 8`; and 8-byte loads at `r0 + 1`, `r0 + 24` and `r0 - 24`, each before
/// `gotox r0`. `__failure` with `__msg("R1 has type scalar, expected
/// PTR_TO_INSN")`, `__msg("Invalid read of 4 bytes from insn_array")`, `of 2
/// bytes`, `of 1 bytes`, `__msg("misaligned value access off 1+0 size 8")`,
/// `__msg("invalid access to map value, value_size=16 off=24 size=8")` and
/// `__msg("R0 min value is negative")`: the kernel ends the seven loads.
const _: () = {
    static JT0: [u64; 2] = [6, 8];
    static JT1: [u64; 2] = [5, 7];

    #[inline(never)]
    fn jump_table_incorrect_dst_reg_type(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = (&raw const JT0).cast::<u8>();
        r0 = r0.wrapping_add(8);
        let _r0 = load64(r0, 0);
        let _r1: u64 = 42;
        ended()
    }

    #[inline(never)]
    fn jump_table_invalid_read_size_u32(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = (&raw const JT1).cast::<u8>();
        r0 = r0.wrapping_add(8);
        let _ = r0;
        ended()
    }

    #[inline(never)]
    fn jump_table_invalid_read_size_u16(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = (&raw const JT1).cast::<u8>();
        r0 = r0.wrapping_add(8);
        let _ = r0;
        ended()
    }

    #[inline(never)]
    fn jump_table_invalid_read_size_u8(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = (&raw const JT1).cast::<u8>();
        r0 = r0.wrapping_add(8);
        let _ = r0;
        ended()
    }

    #[inline(never)]
    fn jump_table_misaligned_access(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = (&raw const JT1).cast::<u8>();
        r0 = r0.wrapping_add(1);
        let _ = r0;
        ended()
    }

    #[inline(never)]
    fn jump_table_invalid_mem_acceess_pos(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = (&raw const JT1).cast::<u8>();
        r0 = r0.wrapping_add(24);
        let r0 = load64(r0, 0);
        match r0 {
            5 => 0,
            7 => 1,
            _ => ended(),
        }
    }

    #[inline(never)]
    fn jump_table_invalid_mem_acceess_neg(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = (&raw const JT1).cast::<u8>();
        r0 = r0.wrapping_sub(24);
        let r0 = load64(r0, 0);
        match r0 {
            5 => 0,
            7 => 1,
            _ => ended(),
        }
    }

    breaks!(
        jump_table_incorrect_dst_reg_type,
        jump_table_invalid_read_size_u32,
        jump_table_invalid_read_size_u16,
        jump_table_invalid_read_size_u8,
        jump_table_misaligned_access,
        jump_table_invalid_mem_acceess_pos,
        jump_table_invalid_mem_acceess_neg,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_gotox.c:244` to `:288`, `jump_table_add_sub_ok` and
/// `jump_table_no_writes`: past `r0 = jt0 ll` on the table `{ ret0, ret1 }`
/// (instructions 6 and 8), `r0 -= 24; r0 += 32` and an 8-byte load before
/// `gotox r0`; and a store of `r1 = 0xbeef` at `r0 + 8` before `gotox r0`
/// on the table pointer itself.
/// `__success __retval(1)` and `__failure __msg("write into map forbidden,
/// value_size=16 off=8 size=8")`: the kernel loads the first program and
/// ends the second.
const _: () = {
    static JT0: [u64; 2] = [6, 8];

    #[inline(never)]
    fn jump_table_add_sub_ok(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = (&raw const JT0).cast::<u8>();
        r0 = r0.wrapping_sub(24);
        r0 = r0.wrapping_add(32);
        let r0 = load64(r0, 0);
        match r0 {
            6 => 0,
            8 => 1,
            _ => ended(),
        }
    }

    #[inline(never)]
    fn jump_table_no_writes(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = (&raw const JT0).cast::<u8>().cast_mut();
        r0 = r0.wrapping_add(8);
        let r1: u64 = 0xbeef;
        store64(r0, 0, r1);
        ended()
    }

    holds!(jump_table_add_sub_ok => [LinuxSafe, XDP]);
    breaks!(jump_table_no_writes => [LinuxSafe, XDP]);
};

/// `progs/verifier_gotox.c:290` to `:327`, `jump_table_use_reg_r0` to
/// `jump_table_use_reg_r9`: past `r0 = jt0 ll` on the table `{ ret0, ret1 }`
/// and `r0 += 8`, the 8-byte load lands in `rN` and `gotox rN` jumps to `r0
/// = 1`, for each `N` from 0 to 9. `__success __retval(1)` (ten times): the
/// kernel loads the ten programs.
const _: () = {
    static JT0: [u64; 2] = [5, 7];

    macro use_reg($($name:ident: $register:ident;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                let mut r0 = (&raw const JT0).cast::<u8>();
                r0 = r0.wrapping_add(8);
                let $register = load64(r0, 0);
                match $register {
                    5 => 0,
                    7 => 1,
                    _ => ended(),
                }
            }
        )+
    }

    use_reg! {
        jump_table_use_reg_r0: r0;
        jump_table_use_reg_r1: r1;
        jump_table_use_reg_r2: r2;
        jump_table_use_reg_r3: r3;
        jump_table_use_reg_r4: r4;
        jump_table_use_reg_r5: r5;
        jump_table_use_reg_r6: r6;
        jump_table_use_reg_r7: r7;
        jump_table_use_reg_r8: r8;
        jump_table_use_reg_r9: r9;
    }

    holds!(
        jump_table_use_reg_r0,
        jump_table_use_reg_r1,
        jump_table_use_reg_r2,
        jump_table_use_reg_r3,
        jump_table_use_reg_r4,
        jump_table_use_reg_r5,
        jump_table_use_reg_r6,
        jump_table_use_reg_r7,
        jump_table_use_reg_r8,
        jump_table_use_reg_r9,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_gotox.c:334` to `:428`, `jump_table_outside_subprog` with
/// `test_subprog`, `jump_table_contains_non_unique_values` and
/// `spill_fill_ptr_to_insn`: the table `{ ret0, ret1, ret_out }`, whose
/// `ret_out` (instruction 10) starts the next function, before `gotox r0`
/// on its second entry; the table `{ ret0, ret1 }` five times over, its
/// second entry the target of `gotox r0`; and the one-entry table `{ ret0 }`
/// (instruction 6), whose entry the program spills at `r10 - 8` and fills
/// before `gotox r0`. `__failure __msg("jump table for insn 4 points
/// outside of the subprog [0,10]")`, `__success __retval(1)` and `__success`:
/// the kernel ends the first load before it walks a path and loads the
/// other two.
const _: () = {
    static JT0: [u64; 3] = [5, 7, 10];
    static JT1: [u64; 10] = [5, 7, 5, 7, 5, 7, 5, 7, 5, 7];
    static JT2: [u64; 1] = [6];

    #[inline(never)]
    fn test_subprog() -> u64 {
        0
    }

    #[inline(never)]
    fn jump_table_outside_subprog(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = (&raw const JT0).cast::<u8>();
        r0 = r0.wrapping_add(8);
        let _r0 = load64(r0, 0);
        let _ = test_subprog;
        ended()
    }

    #[inline(never)]
    fn jump_table_contains_non_unique_values(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0 = (&raw const JT1).cast::<u8>();
        r0 = r0.wrapping_add(8);
        let r0 = load64(r0, 0);
        match r0 {
            5 => 0,
            7 => 1,
            _ => ended(),
        }
    }

    #[inline(never)]
    fn spill_fill_ptr_to_insn(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0 = (&raw const JT2).cast::<u8>();
        let r0 = load64(r0, 0);
        store64(r10, -8, r0);
        let r0 = load64(r10, -8);
        match r0 {
            6 => 0,
            _ => ended(),
        }
    }

    holds!(jump_table_contains_non_unique_values => [LinuxSafe, XDP]);
    pending!(spill_fill_ptr_to_insn => [LinuxSafe, XDP]);
    breaks!(jump_table_outside_subprog => [LinuxSafe, XDP]);
};

/// `progs/compute_live_registers.c:445`, `gotox`: `r1 = jt0 ll` on the table
/// `{ l0, l1 }` (instructions 7 and 9), `r1 += 8`, `r2` the 8-byte load, `r3
/// = 1`, `r4 = 2` and `gotox r2`, whose targets return `r3` and `r4`.
/// `SEC("socket") __log_level(2)` with `__msg("6: ..234..... (8d) gotox
/// r2")`, under the success the loader takes by default: the kernel loads
/// the program.
const _: () = {
    static JT0: [u64; 2] = [7, 9];

    #[inline(never)]
    fn gotox(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r1 = (&raw const JT0).cast::<u8>();
        r1 = r1.wrapping_add(8);
        let r2 = load64(r1, 0);
        let r3: u64 = 1;
        let r4: u64 = 2;
        match r2 {
            7 => r3,
            9 => r4,
            _ => ended(),
        }
    }

    holds!(gotox => [LinuxSafe, XDP]);
};

/// `verifier/dead_code.c:1` to `:96`, "dead code: start", "dead code: mid
/// 1", "dead code: mid 2", "dead code: end 1", "dead code: end 2" and "dead
/// code: end 3": `goto +2` over a load through the unwritten `r9` to `r0 =
/// 7`, whose `if r0 >= 10 goto -4` never jumps back; `r0 = 7` past `if r0 >=
/// 0 goto +1` over `if r0 >= 10 goto +0`; `bpf_get_prandom_u32()` with two
/// `BPF_JSET` tests of bit 0, the second dead, both paths returning `r0 =
/// 1`; and `r0 = 7` past `if r0 >= 10` (or `>= 8`) over `exit`, `r0 = 12`
/// and a jump back. `.result = ACCEPT` with `.retval = 7`, `7`, `1`, `7`,
/// `7` and `7`: the kernel loads the six programs for both loaders.
const _: () = {
    #[inline(never)]
    fn dead_code_start(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 7;
        if r0 >= 10 {
            let _r8 = ended();
        }
        r0
    }

    #[allow(unused_comparisons)]
    #[inline(never)]
    fn dead_code_mid_1(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 7;
        if r0 >= 0 {
            return r0;
        }
        'l3: {
            if r0 >= 10 {
                break 'l3;
            }
        }
        r0
    }

    #[inline(never)]
    fn dead_code_mid_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        'insn6: {
            if r0 & 1 != 0 {
                break 'insn6;
            }
            if r0 & 1 != 0 {
                r0 = 7;
                return r0;
            }
        }
        r0 = 1;
        r0
    }

    #[inline(never)]
    fn dead_code_end_1(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 7;
        if r0 >= 10 {
            return r0;
        }
        r0
    }

    #[inline(never)]
    fn dead_code_end_2(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 7;
        if r0 >= 10 {
            r0 = 12;
            return r0;
        }
        r0
    }

    #[inline(never)]
    fn dead_code_end_3(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 7;
        if r0 >= 8 && r0 >= 10 {
            r0 = 12;
        }
        r0
    }

    holds!(
        dead_code_start,
        dead_code_mid_1,
        dead_code_mid_2,
        dead_code_end_1,
        dead_code_end_2,
        dead_code_end_3,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/dead_code.c:97` to `:173`, "dead code: tail of main + func",
/// "dead code: tail of main + two functions", "dead code: function in the
/// middle and mid of another func", "dead code: middle of main before
/// call", "dead code: start of a function" and "dead code: zero extension":
/// `r0 = 7` past `if r0 >= 8` over a local call of a function that returns
/// 12, or of a function that calls it; `r1 = 7` handed to a local function
/// that returns `r0 = 7` past `if r1 >= 7` over a call of the function at
/// instruction 3; `r1 = 2` past `if r1 >= 2` over `r1 = 5`, handed to a local
/// function that returns `r1`; `r1 = 2` handed to a local function that
/// opens with `goto +0`; and `r0 = 0` stored at `r10 - 4` past `if r0 >= 0`
/// over a 4-byte reload. `.result = ACCEPT` with `.retval = 7`, `7`, `7`,
/// `2` and `2`, each with `.result_unpriv = REJECT` and `.errstr_unpriv =
/// "loading/calling other bpf or kernel functions are allowed for"`, and
/// `.result = ACCEPT` with `.retval = 0`: the kernel loads the six programs
/// for the privileged loader, the last for both loaders.
///
/// The unprivileged loader reads as `dead_code_tail_of_main_func_unprivileged`,
/// `dead_code_tail_of_main_two_functions_unprivileged`,
/// `dead_code_function_in_the_middle_and_mid_of_another_func_unprivileged`,
/// `dead_code_middle_of_main_before_call_unprivileged` and
/// `dead_code_start_of_a_function_unprivileged`: the kernel ends the loads for
/// it.
const _: () = {
    #[inline(never)]
    fn subprog_5() -> u64 {
        12
    }

    #[inline(never)]
    fn dead_code_tail_of_main_func(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 7;
        if r0 >= 8 {
            return subprog_5();
        }
        r0
    }

    #[inline(never)]
    fn dead_code_tail_of_main_func_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let r0: u64 = 7;
        if r0 >= 8 {
            return subprog_5();
        }
        r0
    }

    #[inline(never)]
    fn subprog_7() -> u64 {
        12
    }

    #[inline(never)]
    fn subprog_5_two() -> u64 {
        subprog_7()
    }

    #[inline(never)]
    fn dead_code_tail_of_main_two_functions(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 7;
        if r0 >= 8 {
            return subprog_5_two();
        }
        r0
    }

    #[inline(never)]
    fn dead_code_tail_of_main_two_functions_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let r0: u64 = 7;
        if r0 >= 8 {
            return subprog_5_two();
        }
        r0
    }

    #[inline(never)]
    fn subprog_3() -> u64 {
        12
    }

    #[inline(never)]
    fn subprog_5_mid(r1: u64) -> u64 {
        let r0: u64 = 7;
        if r1 >= 7 {
            return r0;
        }
        subprog_3()
    }

    #[inline(never)]
    fn dead_code_function_in_the_middle_and_mid_of_another_func(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1: u64 = 7;
        subprog_5_mid(r1)
    }

    #[inline(never)]
    fn dead_code_function_in_the_middle_and_mid_of_another_func_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let r1: u64 = 7;
        subprog_5_mid(r1)
    }

    #[inline(never)]
    fn subprog_5_args(r1: u64) -> u64 {
        r1
    }

    #[inline(never)]
    fn dead_code_middle_of_main_before_call(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r1: u64 = 2;
        if r1 < 2 {
            r1 = 5;
        }
        subprog_5_args(r1)
    }

    #[inline(never)]
    fn dead_code_middle_of_main_before_call_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r1: u64 = 2;
        if r1 < 2 {
            r1 = 5;
        }
        subprog_5_args(r1)
    }

    #[inline(never)]
    fn subprog_3_start(r1: u64) -> u64 {
        r1
    }

    #[inline(never)]
    fn dead_code_start_of_a_function(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1: u64 = 2;
        subprog_3_start(r1)
    }

    #[inline(never)]
    fn dead_code_start_of_a_function_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let r1: u64 = 2;
        subprog_3_start(r1)
    }

    #[allow(unused_comparisons)]
    #[inline(never)]
    fn dead_code_zero_extension(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let mut r0: u64 = 0;
        store32(r10, -4, r0);
        if r0 < 0 {
            r0 = load32(r10, -4);
        }
        r0
    }

    holds!(
        dead_code_zero_extension,
        dead_code_tail_of_main_func,
        dead_code_tail_of_main_two_functions,
        dead_code_function_in_the_middle_and_mid_of_another_func,
        dead_code_middle_of_main_before_call,
        dead_code_start_of_a_function,
        => [LinuxSafe, XDP]
    );
    breaks!(
        dead_code_tail_of_main_func_unprivileged,
        dead_code_tail_of_main_two_functions_unprivileged,
        dead_code_function_in_the_middle_and_mid_of_another_func_unprivileged,
        dead_code_middle_of_main_before_call_unprivileged,
        dead_code_start_of_a_function_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/junk_insn.c:1` to `:45` and `verifier/basic.c:1` to `:23`, "junk
/// insn", "junk insn2", "junk insn3", "junk insn4", "junk insn5", "empty
/// prog", "only exit insn" and "no bpf_exit": the raw instructions `0x00`,
/// `BPF_LDX | BPF_MEM | BPF_W` with the immediate 1, `0xff` (twice, the
/// second with the offset and the immediate at -1) and `0x7f` with both at
/// -1, each before `exit`; a program of no instruction; `exit` alone, with
/// `r0` unwritten; and `r0 = r2` with no `exit`. `.result = REJECT` with
/// `.errstr` "unknown opcode 00", "BPF_LDX uses reserved fields", "unknown
/// opcode ff" (twice), "BPF_ALU uses reserved fields", "last insn is not an
/// exit or jmp", "R0 !read_ok" and "not an exit": the kernel ends the eight
/// loads.
const _: () = {
    #[inline(never)]
    fn junk_insn(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn junk_insn2(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn junk_insn3(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn junk_insn4(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn junk_insn5(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn empty_prog(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn only_exit_insn(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn no_bpf_exit(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    breaks!(
        junk_insn,
        junk_insn2,
        junk_insn3,
        junk_insn4,
        junk_insn5,
        empty_prog,
        only_exit_insn,
        no_bpf_exit,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/bpf_gotox.c:263` to `:316`, `check-ldimm64-off`: `r1 = jt ll`
/// with the offset `off` (`BPF_LD_IMM64_RAW(BPF_REG_1, BPF_PSEUDO_MAP_VALUE,
/// 0)`, `insns[1].imm = off`) on a frozen 10-entry instruction array that the
/// program leaves unread, then `r0 = 0; exit`, a `raw_tracepoint` program,
/// for `off` 0 to 72 in steps of 8, then 7 (`not a multiple of 8`) and 80
/// (`too large`). `insn_array_map_direct_value_addr` answers `-EACCES` for an
/// offset off a multiple of 8 or at or past `max_entries * 8` when the kernel
/// resolves the `ld_imm64`, before it walks a path. `ASSERT_GE(prog_fd, 0)`
/// ten times and `ASSERT_EQ(prog_fd, -EACCES)` twice: the kernel loads the
/// first ten programs and ends the load of the last two.
const _: () = {
    static JT: [u64; 10] = [0; 10];

    #[rustc_macro_transparency = "semiopaque"]
    macro off_load($($line:literal $name:ident: $off:literal;)+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
            ) -> u64 {
                let _r1 = (&raw const JT).cast::<u8>().wrapping_add($off);
                0
            }
        )+

        holds!($($name),+ => [LinuxSafe, XDP]);
    }

    off_load! {
    299 bpf_gotox_check_ldimm64_off_0: 0;
    299 bpf_gotox_check_ldimm64_off_8: 8;
    299 bpf_gotox_check_ldimm64_off_16: 16;
    299 bpf_gotox_check_ldimm64_off_24: 24;
    299 bpf_gotox_check_ldimm64_off_32: 32;
    299 bpf_gotox_check_ldimm64_off_40: 40;
    299 bpf_gotox_check_ldimm64_off_48: 48;
    299 bpf_gotox_check_ldimm64_off_56: 56;
    299 bpf_gotox_check_ldimm64_off_64: 64;
    299 bpf_gotox_check_ldimm64_off_72: 72;
    }

    #[inline(never)]
    fn bpf_gotox_check_ldimm64_off_7(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn bpf_gotox_check_ldimm64_off_80(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    breaks!(
        bpf_gotox_check_ldimm64_off_7,
        bpf_gotox_check_ldimm64_off_80,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/bpf_gotox.c:318` to `:475`, `check-ldimm64-off-gotox`: `r1 = jt
/// ll` with the offset `off1`, `r1 += off2`, `r1 = *(u64 *)(r1 + off3)` and
/// `gotox r1` over the frozen 6-entry instruction array `{5, 7, 9, 11, 13,
/// 15}`, whose entries name the six `r0 = 0` to `r0 = 5; exit` cases at the
/// instructions 5 to 15, a `raw_tracepoint` program. Each row spells one load:
/// the line of its `allow_offsets` or `reject_offsets` call, its name (the
/// three offsets, `m` before a negative one) and `off1`, `off2` and `off3` as
/// the source spells them; the rows of line 442 come from its loop over every
/// `off1 + off2 + off3 < 6` in steps of 8. `JT` spells the table, entry `i`
/// the instruction of case `i`. The kernel resolves `off1` when it resolves
/// the `ld_imm64` (`insn_array_map_direct_value_addr`, `-EACCES` for an offset
/// off a multiple of 8, negative or at or past 48), and ends an 8-byte load
/// outside the 48 bytes of the table (`R1 min value is negative`, `invalid
/// access to map value`) or off an 8-byte boundary of it (`misaligned value
/// access`). `ASSERT_GE(prog_fd, 0)` with `topts.retval` `(off1 + off2 + off3)
/// / 8` for the 62 `allow_offsets` loads and `ASSERT_EQ(prog_fd, -EACCES)` for
/// the 15 `reject_offsets` loads: the kernel loads the first 62 programs and
/// ends the load of the other 15.
const _: () = {
    static JT: [u64; 6] = [5, 7, 9, 11, 13, 15];

    #[rustc_macro_transparency = "semiopaque"]
    macro gotox($(
        $line:literal $name:ident: $off1:expr, $off2:expr, $off3:expr;
    )+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
            ) -> u64 {
                let mut r1 =
                    (&raw const JT).cast::<u8>().wrapping_offset($off1);
                r1 = r1.wrapping_offset($off2);
                let r1 = load64(r1, $off3);
                match r1 {
                    5 => 0,
                    7 => 1,
                    9 => 2,
                    11 => 3,
                    13 => 4,
                    15 => 5,
                    _ => ended(),
                }
            }
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro resolve($(
        $line:literal $name:ident: $off1:expr, $off2:expr, $off3:expr;
    )+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
            ) -> u64 {
                ended()
            }
        )+
    }

    gotox! {
    442 bpf_gotox_check_ldimm64_off_gotox_0_0_0: 0, 0, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_0_0_8: 0, 0, 8;
    442 bpf_gotox_check_ldimm64_off_gotox_0_0_16: 0, 0, 16;
    442 bpf_gotox_check_ldimm64_off_gotox_0_0_24: 0, 0, 24;
    442 bpf_gotox_check_ldimm64_off_gotox_0_0_32: 0, 0, 32;
    442 bpf_gotox_check_ldimm64_off_gotox_0_0_40: 0, 0, 40;
    442 bpf_gotox_check_ldimm64_off_gotox_0_8_0: 0, 8, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_0_8_8: 0, 8, 8;
    442 bpf_gotox_check_ldimm64_off_gotox_0_8_16: 0, 8, 16;
    442 bpf_gotox_check_ldimm64_off_gotox_0_8_24: 0, 8, 24;
    442 bpf_gotox_check_ldimm64_off_gotox_0_8_32: 0, 8, 32;
    442 bpf_gotox_check_ldimm64_off_gotox_0_16_0: 0, 16, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_0_16_8: 0, 16, 8;
    442 bpf_gotox_check_ldimm64_off_gotox_0_16_16: 0, 16, 16;
    442 bpf_gotox_check_ldimm64_off_gotox_0_16_24: 0, 16, 24;
    442 bpf_gotox_check_ldimm64_off_gotox_0_24_0: 0, 24, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_0_24_8: 0, 24, 8;
    442 bpf_gotox_check_ldimm64_off_gotox_0_24_16: 0, 24, 16;
    442 bpf_gotox_check_ldimm64_off_gotox_0_32_0: 0, 32, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_0_32_8: 0, 32, 8;
    442 bpf_gotox_check_ldimm64_off_gotox_0_40_0: 0, 40, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_8_0_0: 8, 0, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_8_0_8: 8, 0, 8;
    442 bpf_gotox_check_ldimm64_off_gotox_8_0_16: 8, 0, 16;
    442 bpf_gotox_check_ldimm64_off_gotox_8_0_24: 8, 0, 24;
    442 bpf_gotox_check_ldimm64_off_gotox_8_0_32: 8, 0, 32;
    442 bpf_gotox_check_ldimm64_off_gotox_8_8_0: 8, 8, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_8_8_8: 8, 8, 8;
    442 bpf_gotox_check_ldimm64_off_gotox_8_8_16: 8, 8, 16;
    442 bpf_gotox_check_ldimm64_off_gotox_8_8_24: 8, 8, 24;
    442 bpf_gotox_check_ldimm64_off_gotox_8_16_0: 8, 16, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_8_16_8: 8, 16, 8;
    442 bpf_gotox_check_ldimm64_off_gotox_8_16_16: 8, 16, 16;
    442 bpf_gotox_check_ldimm64_off_gotox_8_24_0: 8, 24, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_8_24_8: 8, 24, 8;
    442 bpf_gotox_check_ldimm64_off_gotox_8_32_0: 8, 32, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_16_0_0: 16, 0, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_16_0_8: 16, 0, 8;
    442 bpf_gotox_check_ldimm64_off_gotox_16_0_16: 16, 0, 16;
    442 bpf_gotox_check_ldimm64_off_gotox_16_0_24: 16, 0, 24;
    442 bpf_gotox_check_ldimm64_off_gotox_16_8_0: 16, 8, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_16_8_8: 16, 8, 8;
    442 bpf_gotox_check_ldimm64_off_gotox_16_8_16: 16, 8, 16;
    442 bpf_gotox_check_ldimm64_off_gotox_16_16_0: 16, 16, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_16_16_8: 16, 16, 8;
    442 bpf_gotox_check_ldimm64_off_gotox_16_24_0: 16, 24, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_24_0_0: 24, 0, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_24_0_8: 24, 0, 8;
    442 bpf_gotox_check_ldimm64_off_gotox_24_0_16: 24, 0, 16;
    442 bpf_gotox_check_ldimm64_off_gotox_24_8_0: 24, 8, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_24_8_8: 24, 8, 8;
    442 bpf_gotox_check_ldimm64_off_gotox_24_16_0: 24, 16, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_32_0_0: 32, 0, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_32_0_8: 32, 0, 8;
    442 bpf_gotox_check_ldimm64_off_gotox_32_8_0: 32, 8, 0;
    442 bpf_gotox_check_ldimm64_off_gotox_40_0_0: 40, 0, 0;
    446 bpf_gotox_check_ldimm64_off_gotox_24_0_m24: 8 * 3, 0, -(8 * 3);
    447 bpf_gotox_check_ldimm64_off_gotox_24_m24_0: 8 * 3, -(8 * 3), 0;
    448 bpf_gotox_check_ldimm64_off_gotox_0_24_m24: 0, 8 * 3, -(8 * 3);
    449 bpf_gotox_check_ldimm64_off_gotox_32_0_m16: 8 * 4, 0, -(8 * 2);
    450 bpf_gotox_check_ldimm64_off_gotox_32_m16_0: 8 * 4, -(8 * 2), 0;
    451 bpf_gotox_check_ldimm64_off_gotox_0_32_m16: 0, 8 * 4, -(8 * 2);
    }

    gotox! {
    454 bpf_gotox_check_ldimm64_off_gotox_24_0_m32: 8 * 3, 0, -(8 * 4);
    455 bpf_gotox_check_ldimm64_off_gotox_24_m32_0: 8 * 3, -(8 * 4), 0;
    456 bpf_gotox_check_ldimm64_off_gotox_0_24_m32: 0, 8 * 3, -(8 * 4);
    464 bpf_gotox_check_ldimm64_off_gotox_24_24_0: 8 * 3, 8 * 3, 8 * 0;
    466 bpf_gotox_check_ldimm64_off_gotox_0_56_0: 8 * 0, 8 * 7, 8 * 0;
    467 bpf_gotox_check_ldimm64_off_gotox_24_0_24: 8 * 3, 8 * 0, 8 * 3;
    468 bpf_gotox_check_ldimm64_off_gotox_0_24_24: 8 * 0, 8 * 3, 8 * 3;
    }

    resolve! {
    459 bpf_gotox_check_ldimm64_off_gotox_m8_0_0: -8 * 1, 0, 0;
    460 bpf_gotox_check_ldimm64_off_gotox_m8_8_0: -8 * 1, 8 * 1, 0;
    461 bpf_gotox_check_ldimm64_off_gotox_m8_8_8: -8 * 1, 8 * 1, 8 * 1;
    465 bpf_gotox_check_ldimm64_off_gotox_56_0_0: 8 * 7, 8 * 0, 8 * 0;
    471 bpf_gotox_check_ldimm64_off_gotox_3_3_0: 3, 3, 0;
    472 bpf_gotox_check_ldimm64_off_gotox_7_0_0: 7, 0, 0;
    }

    #[inline(never)]
    fn bpf_gotox_check_ldimm64_off_gotox_0_7_0(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut r1 = (&raw const JT).cast::<u8>().wrapping_offset(0);
        r1 = r1.wrapping_offset(7);
        let _ = r1;
        ended()
    }

    #[inline(never)]
    fn bpf_gotox_check_ldimm64_off_gotox_0_0_7(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let mut r1 = (&raw const JT).cast::<u8>().wrapping_offset(0);
        r1 = r1.wrapping_offset(0);
        let _ = r1;
        ended()
    }

    holds!(
        bpf_gotox_check_ldimm64_off_gotox_0_0_0,
        bpf_gotox_check_ldimm64_off_gotox_0_0_8,
        bpf_gotox_check_ldimm64_off_gotox_0_0_16,
        bpf_gotox_check_ldimm64_off_gotox_0_0_24,
        bpf_gotox_check_ldimm64_off_gotox_0_0_32,
        bpf_gotox_check_ldimm64_off_gotox_0_0_40,
        bpf_gotox_check_ldimm64_off_gotox_0_8_0,
        bpf_gotox_check_ldimm64_off_gotox_0_8_8,
        bpf_gotox_check_ldimm64_off_gotox_0_8_16,
        bpf_gotox_check_ldimm64_off_gotox_0_8_24,
        bpf_gotox_check_ldimm64_off_gotox_0_8_32,
        bpf_gotox_check_ldimm64_off_gotox_0_16_0,
        bpf_gotox_check_ldimm64_off_gotox_0_16_8,
        bpf_gotox_check_ldimm64_off_gotox_0_16_16,
        bpf_gotox_check_ldimm64_off_gotox_0_16_24,
        bpf_gotox_check_ldimm64_off_gotox_0_24_0,
        bpf_gotox_check_ldimm64_off_gotox_0_24_8,
        bpf_gotox_check_ldimm64_off_gotox_0_24_16,
        bpf_gotox_check_ldimm64_off_gotox_0_32_0,
        bpf_gotox_check_ldimm64_off_gotox_0_32_8,
        bpf_gotox_check_ldimm64_off_gotox_0_40_0,
        bpf_gotox_check_ldimm64_off_gotox_8_0_0,
        bpf_gotox_check_ldimm64_off_gotox_8_0_8,
        bpf_gotox_check_ldimm64_off_gotox_8_0_16,
        bpf_gotox_check_ldimm64_off_gotox_8_0_24,
        bpf_gotox_check_ldimm64_off_gotox_8_0_32,
        bpf_gotox_check_ldimm64_off_gotox_8_8_0,
        bpf_gotox_check_ldimm64_off_gotox_8_8_8,
        bpf_gotox_check_ldimm64_off_gotox_8_8_16,
        bpf_gotox_check_ldimm64_off_gotox_8_8_24,
        bpf_gotox_check_ldimm64_off_gotox_8_16_0,
        bpf_gotox_check_ldimm64_off_gotox_8_16_8,
        bpf_gotox_check_ldimm64_off_gotox_8_16_16,
        bpf_gotox_check_ldimm64_off_gotox_8_24_0,
        bpf_gotox_check_ldimm64_off_gotox_8_24_8,
        bpf_gotox_check_ldimm64_off_gotox_8_32_0,
        bpf_gotox_check_ldimm64_off_gotox_16_0_0,
        bpf_gotox_check_ldimm64_off_gotox_16_0_8,
        bpf_gotox_check_ldimm64_off_gotox_16_0_16,
        bpf_gotox_check_ldimm64_off_gotox_16_0_24,
        bpf_gotox_check_ldimm64_off_gotox_16_8_0,
        bpf_gotox_check_ldimm64_off_gotox_16_8_8,
        bpf_gotox_check_ldimm64_off_gotox_16_8_16,
        bpf_gotox_check_ldimm64_off_gotox_16_16_0,
        bpf_gotox_check_ldimm64_off_gotox_16_16_8,
        bpf_gotox_check_ldimm64_off_gotox_16_24_0,
        bpf_gotox_check_ldimm64_off_gotox_24_0_0,
        bpf_gotox_check_ldimm64_off_gotox_24_0_8,
        bpf_gotox_check_ldimm64_off_gotox_24_0_16,
        bpf_gotox_check_ldimm64_off_gotox_24_8_0,
        bpf_gotox_check_ldimm64_off_gotox_24_8_8,
        bpf_gotox_check_ldimm64_off_gotox_24_16_0,
        bpf_gotox_check_ldimm64_off_gotox_32_0_0,
        bpf_gotox_check_ldimm64_off_gotox_32_0_8,
        bpf_gotox_check_ldimm64_off_gotox_32_8_0,
        bpf_gotox_check_ldimm64_off_gotox_40_0_0,
        bpf_gotox_check_ldimm64_off_gotox_24_0_m24,
        bpf_gotox_check_ldimm64_off_gotox_24_m24_0,
        bpf_gotox_check_ldimm64_off_gotox_0_24_m24,
        bpf_gotox_check_ldimm64_off_gotox_32_0_m16,
        bpf_gotox_check_ldimm64_off_gotox_32_m16_0,
        bpf_gotox_check_ldimm64_off_gotox_0_32_m16,
        => [LinuxSafe, XDP]
    );
    breaks!(
        bpf_gotox_check_ldimm64_off_gotox_24_0_m32,
        bpf_gotox_check_ldimm64_off_gotox_24_m32_0,
        bpf_gotox_check_ldimm64_off_gotox_0_24_m32,
        bpf_gotox_check_ldimm64_off_gotox_24_24_0,
        bpf_gotox_check_ldimm64_off_gotox_0_56_0,
        bpf_gotox_check_ldimm64_off_gotox_24_0_24,
        bpf_gotox_check_ldimm64_off_gotox_0_24_24,
        bpf_gotox_check_ldimm64_off_gotox_m8_0_0,
        bpf_gotox_check_ldimm64_off_gotox_m8_8_0,
        bpf_gotox_check_ldimm64_off_gotox_m8_8_8,
        bpf_gotox_check_ldimm64_off_gotox_56_0_0,
        bpf_gotox_check_ldimm64_off_gotox_3_3_0,
        bpf_gotox_check_ldimm64_off_gotox_7_0_0,
        bpf_gotox_check_ldimm64_off_gotox_0_7_0,
        bpf_gotox_check_ldimm64_off_gotox_0_0_7,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/bpf_insn_array.c:65` to `:148`, `one2one`, `simple`,
/// `deletions` and `deletions-with-functions`, and `:237` to `:285`,
/// `blindness`: `xdp` programs loaded with a frozen instruction array that
/// names each of their instructions (`fd_array_cnt` 1). `r0 = 4` to `r0 = 0`
/// before `exit`; `r0 = 2`, `call bpf_jiffies64`, `r0 = 1`, `call
/// bpf_jiffies64`, `r0 = 0`, `exit`, the calls the kernel inlines; `r0 = 2`,
/// `goto +0`, `r0 = 1`, `goto +0`, `r0 = 0`, `exit`, the two jumps the kernel
/// drops; `goto +0`, `call bpf_jiffies64`, `goto +0` and a call of the local
/// function at instruction 6 (`goto +0`, `call bpf_jiffies64`, `goto +0`, `r0
/// = 2`, `exit`) before `r0 = 1; exit`; and `r0 = 4` to `r0 = 1` before
/// `exit` under `bpf_jit_harden` 2. `ASSERT_GE(prog_fd, 0)` for each, with the
/// translated offsets of the array (`map_out`) checked after the load: the
/// kernel loads the five programs.
const _: () = {
    #[inline(never)]
    fn bpf_insn_array_one2one(_context: &XdpMd<BPF_PROG_TYPE_XDP>) -> u64 {
        let _r0: u64 = 4;
        let _r0: u64 = 3;
        let _r0: u64 = 2;
        let _r0: u64 = 1;
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_insn_array_simple(_context: &XdpMd<BPF_PROG_TYPE_XDP>) -> u64 {
        let _r0: u64 = 2;
        let _r0 = bpf_jiffies64();
        let _r0: u64 = 1;
        let _r0 = bpf_jiffies64();
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_insn_array_deletions(_context: &XdpMd<BPF_PROG_TYPE_XDP>) -> u64 {
        let _r0: u64 = 2;
        // insn 1: `goto +0`
        let _r0: u64 = 1;
        // insn 3: `goto +0`
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn subprog_6() -> u64 {
        // insn 6: `goto +0`
        let _r0 = bpf_jiffies64();
        // insn 8: `goto +0`
        let r0: u64 = 2;
        r0
    }

    #[inline(never)]
    fn bpf_insn_array_deletions_with_functions(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        // insn 0: `goto +0`
        let _r0 = bpf_jiffies64();
        // insn 2: `goto +0`
        let _r0 = subprog_6();
        let r0: u64 = 1;
        r0
    }

    #[inline(never)]
    fn bpf_insn_array_blindness(_context: &XdpMd<BPF_PROG_TYPE_XDP>) -> u64 {
        let _r0: u64 = 4;
        let _r0: u64 = 3;
        let _r0: u64 = 2;
        let r0: u64 = 1;
        r0
    }

    holds!(
        bpf_insn_array_one2one,
        bpf_insn_array_simple,
        bpf_insn_array_deletions,
        bpf_insn_array_deletions_with_functions,
        bpf_insn_array_blindness,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/bpf_insn_array.c:150` to `:214`, `incorrect-index`, and `:287`
/// to `:398`, `load-unfrozen-map` and `no-map-reuse`: the `xdp` programs `r0 =
/// 4` to `r0 = 0; exit` with an instruction array whose one entry names
/// instruction 6, past the last (`check_out_of_bounds_index`); `r0 = 0 ll;
/// exit` with an entry that names instruction 1, the second half of the
/// `ld_imm64` (`check_mid_insn_index`); `r0 = 0; exit` with an array the loader
/// leaves unfrozen (`unfrozen`) and then freezes (`frozen`); and `r0 = 0; exit`
/// with a frozen array (`first`), with the same array a second time while the
/// first program holds it (`reuse`), and with no `fd_array` (`no_fd_array`).
/// The kernel binds the array in `__add_used_map` before it walks the program
/// (`bpf_insn_array_init`: an unfrozen array and an entry outside the
/// instructions answer `-EINVAL`, an array another program holds `-EBUSY`,
/// `Failed to properly initialize insn array`). `ASSERT_EQ(prog_fd, -EINVAL)`
/// three times, `ASSERT_EQ(extra_fd, -EBUSY)` and `ASSERT_GE` three times: the
/// kernel loads `frozen`, `first` and `no_fd_array` and ends the load of the
/// other four.
const _: () = {
    #[inline(never)]
    fn bpf_insn_array_incorrect_index_out_of_bounds_index(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn bpf_insn_array_incorrect_index_mid_insn_index(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn bpf_insn_array_load_unfrozen_map_unfrozen(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn bpf_insn_array_load_unfrozen_map_frozen(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_insn_array_no_map_reuse_first(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_insn_array_no_map_reuse_reuse(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn bpf_insn_array_no_map_reuse_no_fd_array(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        let r0: u64 = 0;
        r0
    }

    holds!(
        bpf_insn_array_load_unfrozen_map_frozen,
        bpf_insn_array_no_map_reuse_first,
        bpf_insn_array_no_map_reuse_no_fd_array,
        => [LinuxSafe, XDP]
    );
    breaks!(
        bpf_insn_array_incorrect_index_out_of_bounds_index,
        bpf_insn_array_incorrect_index_mid_insn_index,
        bpf_insn_array_load_unfrozen_map_unfrozen,
        bpf_insn_array_no_map_reuse_reuse,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/bpf_insn_array.c:400` to `:433`, `bpf-side-ops`: `r1 = map ll`,
/// the 8 frame bytes at `r10 - 8` take 0, `bpf_map_lookup_elem(r1, r10 - 8)`
/// and `exit` with its answer, an `xdp` program, on a frozen instruction array
/// (`insn_array`), which `check_map_func_compatibility` closes to every helper
/// (`cannot pass map_type 34 into func bpf_map_lookup_elem#1`), and then on an
/// array map (`array`). `ASSERT_EQ(prog_fd, -EINVAL)` and `ASSERT_GE(prog_fd,
/// 0)`: the kernel ends the load of the first program and loads the second.
const _: () = {
    static ARRAY: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0);

    #[inline(never)]
    fn bpf_insn_array_bpf_side_ops_insn_array(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.len();
        frame[r10 - 8..r10].copy_from_slice(&0_u64.to_le_bytes());
        let _r2 = frame.as_ptr().wrapping_add(r10 - 8);
        ended()
    }

    #[inline(never)]
    fn bpf_insn_array_bpf_side_ops_array(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.len();
        let r1 = &raw const ARRAY;
        frame[r10 - 8..r10].copy_from_slice(&0_u64.to_le_bytes());
        let r2 = frame.as_ptr().wrapping_add(r10 - 8);
        address(bpf_map_lookup_elem(r1, r2))
    }

    pending!(bpf_insn_array_bpf_side_ops_array => [LinuxSafe, XDP]);
    breaks!(bpf_insn_array_bpf_side_ops_insn_array => [LinuxSafe, XDP]);
};

/// `progs/bpf_gotox.c:8` to `:442`, the programs a compiler with
/// `__BPF_FEATURE_GOTOX` emits, each `switch` an indirect jump `gotox`
/// through a jump table and each `goto *jt[i]` the same: `one_switch`,
/// `one_switch_non_zero_sec_off` and `two_switches` (`syscall`) and
/// `simple_test_other_sec` (`fentry` on `sys_nanosleep`, 0 for a current
/// pid apart from the global `pid`, over the global `in_user`), which
/// switch over `ctx->x` (0 to 4 and the default) calling `adjust_insns`
/// (`some_var ^= x + bpf_jiffies64()`) and storing 2, 3, 4, 5, 7 or 19 into
/// `ret_user`, the second switch of `two_switches` over `ctx->x +
/// !!ret_user` (1 to 5: 103, 104, 107, 205, 115, default 1019);
/// `big_jump_table`, a 256-entry table of `&&default_label` with `l0`,
/// `l11`, `l27` and `l31` at 0, 11, 27 and 31, indexed by `ctx->x & 0xff`;
/// `one_jump_two_maps`, which returns 19 unless `a = x % 2` and `b = (x / 2)
/// % 2` lie below 2 and jumps through `jt1[a]` for an odd `x` and `jt2[b]`
/// otherwise into the chain `l1: ret += 1; l2: ret += 3; l3: ret += 5; l4:
/// ret += 7`; `one_map_two_jumps`, which jumps through `jt[a]` for an odd
/// `x` and `jt[a + b]` for `x % 3` into `l1: ret += 3; l2: ret += 5; l3: ret
/// += 7` (`a = (x >> 2) & 1`, `b = (x >> 3) & 1`); `f1`, which returns the
/// `__noinline` `f0(ctx)` (1 for a non-null `__arg_ctx`, 13 otherwise);
/// `use_static_global1`, `use_static_global2` and
/// `use_static_global_other_sec` over the static `__noinline`
/// `__static_global`, and `use_nonstatic_global1`, `use_nonstatic_global2`
/// and `use_nonstatic_global_other_sec` over the global function
/// `__nonstatic_global`, both the switch of `one_switch` over their
/// argument; and `load_with_nonzero_offset`, which for `ctx->x == 2` jumps
/// through `jj[ctx->x]` of the table `{ &&l1, &&l2, &&l3 }` to `l3`
/// (`ret_user = 5`, return 5) and returns 1 otherwise. The globals
/// `ret_user` and `some_var`, which the global function reaches, read as
/// `static mut` items of the block. `prog_tests/bpf_gotox.c` states
/// `ASSERT_OK(ret, "bpf_gotox__load")`: the kernel loads the fifteen
/// programs.
const _: () = {
    static mut RET_USER: u64 = 0;
    static mut SOME_VAR: u64 = 0;

    #[inline(always)]
    fn set_ret_user(value: u64) {
        store64((&raw mut RET_USER).cast(), 0, value);
    }

    #[inline(always)]
    fn adjust_insns(x: u64) {
        let some_var = load64((&raw const SOME_VAR).cast(), 0);
        store64(
            (&raw mut SOME_VAR).cast(),
            0,
            some_var ^ x.wrapping_add(bpf_jiffies64()),
        );
    }

    #[inline(always)]
    fn switch(x: u64) {
        match x {
            0 => {
                adjust_insns(x.wrapping_add(1));
                set_ret_user(2);
            }
            1 => {
                adjust_insns(x.wrapping_add(7));
                set_ret_user(3);
            }
            2 => {
                adjust_insns(x.wrapping_add(9));
                set_ret_user(4);
            }
            3 => {
                adjust_insns(x.wrapping_add(11));
                set_ret_user(5);
            }
            4 => {
                adjust_insns(x.wrapping_add(17));
                set_ret_user(7);
            }
            _ => {
                adjust_insns(x.wrapping_add(177));
                set_ret_user(19);
            }
        }
    }

    #[inline(never)]
    fn one_switch(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>, x: u64) -> u64 {
        sleepable();
        switch(x);
        0
    }

    #[inline(never)]
    fn one_switch_non_zero_sec_off(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        x: u64,
    ) -> u64 {
        sleepable();
        switch(x);
        0
    }

    #[inline(never)]
    fn simple_test_other_sec(
        _ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        in_user: &u64,
        pid_tgid: u64,
        pid: &i32,
    ) -> u64 {
        let x = *in_user;
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        switch(x);
        0
    }

    #[inline(never)]
    fn two_switches(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>, x: u64) -> u64 {
        sleepable();
        switch(x);
        let ret_user = load64((&raw const RET_USER).cast(), 0);
        let y = x.wrapping_add(u64::from(ret_user != 0));
        match y {
            1 => {
                adjust_insns(x.wrapping_add(7));
                set_ret_user(103);
            }
            2 => {
                adjust_insns(x.wrapping_add(9));
                set_ret_user(104);
            }
            3 => {
                adjust_insns(x.wrapping_add(11));
                set_ret_user(107);
            }
            4 => {
                adjust_insns(x.wrapping_add(11));
                set_ret_user(205);
            }
            5 => {
                adjust_insns(x.wrapping_add(11));
                set_ret_user(115);
            }
            _ => {
                adjust_insns(x.wrapping_add(177));
                set_ret_user(1019);
            }
        }
        0
    }

    #[inline(never)]
    fn big_jump_table(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        x: u64,
    ) -> u64 {
        sleepable();
        let mut jt = [4_u8; 256];
        jt[0] = 0;
        jt[11] = 1;
        jt[27] = 2;
        jt[31] = 3;
        match jt[offset(x & 0xff)] {
            0 => {
                adjust_insns(x.wrapping_add(1));
                set_ret_user(2);
            }
            1 => {
                adjust_insns(x.wrapping_add(7));
                set_ret_user(3);
            }
            2 => {
                adjust_insns(x.wrapping_add(9));
                set_ret_user(4);
            }
            3 => {
                adjust_insns(x.wrapping_add(11));
                set_ret_user(5);
            }
            _ => {
                adjust_insns(x.wrapping_add(177));
                set_ret_user(19);
            }
        }
        0
    }

    #[inline(never)]
    fn one_jump_two_maps(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        x: u64,
    ) -> u64 {
        sleepable();
        let jt1: [u8; 2] = [1, 2];
        let jt2: [u8; 2] = [3, 4];
        let a = low32(x % 2);
        let b = low32((x / 2) % 2);
        let mut ret: i32 = 0;
        if !(a < 2 && b < 2) {
            return 19;
        }
        let label = if x % 2 != 0 {
            jt1[offset(u64::from(a))]
        } else {
            jt2[offset(u64::from(b))]
        };
        if label <= 1 {
            ret += 1;
        }
        if label <= 2 {
            ret += 3;
        }
        if label <= 3 {
            ret += 5;
        }
        ret += 7;
        set_ret_user(i64::from(ret).cast_unsigned());
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn one_map_two_jumps(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        x: u64,
    ) -> u64 {
        sleepable();
        let jt: [u8; 3] = [1, 2, 3];
        let a = low32((x >> 2) & 1);
        let b = low32((x >> 3) & 1);
        let mut ret: i32 = 0;
        let label = if x % 2 != 0 {
            jt[offset(u64::from(a))]
        } else if x % 3 != 0 {
            jt[offset(u64::from(a + b))]
        } else {
            1
        };
        if label <= 1 {
            ret += 3;
        }
        if label <= 2 {
            ret += 5;
        }
        ret += 7;
        set_ret_user(i64::from(ret).cast_unsigned());
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn f0(ctx: *const Syscall<BPF_PROG_TYPE_SYSCALL>) -> i32 {
        if ctx.is_null() { 13 } else { 1 }
    }

    #[inline(never)]
    fn f1(ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let ctx = core::ptr::from_ref(ctx);
        set_ret_user(0);
        i64::from(f0(ctx)).cast_unsigned()
    }

    #[inline(never)]
    fn __static_global(x: u64) -> i32 {
        switch(x);
        0
    }

    #[inline(never)]
    fn __nonstatic_global(x: u64) -> i32 {
        global();
        switch(x);
        0
    }

    #[inline(never)]
    fn use_static_global1(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        x: u64,
    ) -> u64 {
        sleepable();
        set_ret_user(0);
        i64::from(__static_global(x)).cast_unsigned()
    }

    #[inline(never)]
    fn use_static_global2(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        x: u64,
    ) -> u64 {
        sleepable();
        set_ret_user(0);
        adjust_insns(x.wrapping_add(1));
        i64::from(__static_global(x)).cast_unsigned()
    }

    #[inline(never)]
    fn use_static_global_other_sec(
        _ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        in_user: &u64,
        pid_tgid: u64,
        pid: &i32,
    ) -> u64 {
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        i64::from(__static_global(*in_user)).cast_unsigned()
    }

    #[inline(never)]
    fn use_nonstatic_global1(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        x: u64,
    ) -> u64 {
        sleepable();
        set_ret_user(0);
        i64::from(__nonstatic_global(x)).cast_unsigned()
    }

    #[inline(never)]
    fn use_nonstatic_global2(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        x: u64,
    ) -> u64 {
        sleepable();
        set_ret_user(0);
        adjust_insns(x.wrapping_add(1));
        i64::from(__nonstatic_global(x)).cast_unsigned()
    }

    #[inline(never)]
    fn use_nonstatic_global_other_sec(
        _ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        in_user: &u64,
        pid_tgid: u64,
        pid: &i32,
    ) -> u64 {
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        i64::from(__nonstatic_global(*in_user)).cast_unsigned()
    }

    #[inline(never)]
    fn load_with_nonzero_offset(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        x: u64,
    ) -> u64 {
        sleepable();
        let jj: [u8; 3] = [1, 2, 3];
        if x == 2 {
            match jj[offset(x)] {
                1 => {
                    set_ret_user(0);
                    return 0;
                }
                2 => {
                    set_ret_user(3);
                    return 3;
                }
                _ => {
                    set_ret_user(5);
                    return 5;
                }
            }
        }
        set_ret_user(1);
        1
    }

    holds!(
        one_switch,
        one_switch_non_zero_sec_off,
        simple_test_other_sec,
        two_switches,
        big_jump_table,
        one_jump_two_maps,
        one_map_two_jumps,
        f1,
        use_static_global1,
        use_static_global2,
        use_static_global_other_sec,
        use_nonstatic_global1,
        use_nonstatic_global2,
        use_nonstatic_global_other_sec,
        load_with_nonzero_offset,
        => [LinuxSafe, XDP]
    );
};

/// `3rd/ubpf/tests/early-exit.data`, `early_exit`: `mov %r0, 3; exit; mov
/// %r0, 4; exit`, two instructions past the first `exit` that no path
/// reaches. uBPF `validate` admits them and the run returns 3 (`-- result
/// 0x3`): uBPF loads the program. The kernel ends the same form before it
/// walks a path (`unreachable insn 2`, `progs/verifier_cfg.c`,
/// "unreachable"): the kernel ends the load.
///
/// The second `mov %r0, 4; exit` reads as the block
/// [`unreachable_instruction`] guards.
const _: () = {
    #[inline(never)]
    fn early_exit() -> u64 {
        let r0: u64 = 3;
        if unreachable_instruction() {
            let r0: u64 = 4;
            return r0;
        }
        r0
    }

    #[inline(never)]
    fn early_exit_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 3;
        if unreachable_instruction() {
            let r0: u64 = 4;
            return r0;
        }
        r0
    }

    holds!(early_exit => [EBPF]);
    breaks!(early_exit_kernel => [LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/errors/err-infinite-loop.data`,
/// `errors/err-jmp-out.data`, `errors/err-jmp-lddw.data`,
/// `errors/err-unknown-opcode.data`, `errors/err-invalid-reg-dst.data`,
/// `errors/err-invalid-reg-src.data`, `err-write-r10.dst` and
/// `custom_tests/srcs/ubpf_test_jit_unexpected_instruction.cc` with
/// `custom_tests/data/ubpf_test_jit_unexpected_instruction.input`: `ja -1;
/// exit`, `ja +2; exit`, `ja +1` into the second half of `lddw %r0,
/// 0x1122334455667788`, the opcode `0x06` before `exit`, `mov %r11, 1`, `mov
/// %r0, %r11`, `mov %r10, 1`, and the opcode `0x8f` alone. uBPF `validate`
/// ends each load at its first instruction (`-- error Failed to load code:
/// infinite loop at PC 0`, `jump out of bounds at PC 0`, `jump to middle of
/// lddw at PC 0`, `unknown opcode 0x06 at PC 0`, `invalid destination
/// register at PC 0`, `invalid source register at PC 0`, `invalid
/// destination register at PC 0`, and `Failed to load program: unknown
/// opcode 0x8f at PC 0` with a null JIT function). The kernel ends the same
/// forms (`unreachable insn 1` past `l0: goto l0` in `progs/verifier_cfg.c`,
/// "loop (back-edge)"; `jump out of range`, "out of range jump"; `jump into
/// the middle of ldimm64 insn 1`, `verifier/ld_imm64.c`, "test1 ld_imm64";
/// `unknown opcode`, `verifier/junk_insn.c`; `R11 is invalid`; `frame
/// pointer is read only`): both checkers end the eight loads.
///
/// The `exit` past `ja -1` and past `ja +2`, and the first half of the
/// `lddw` past `ja +1` (`unreachable insn 1` of the kernel), read as the
/// block [`unreachable_instruction`] guards.
const _: () = {
    #[inline(never)]
    fn err_infinite_loop() -> u64 {
        if unreachable_instruction() {
            return ended();
        }
        ended()
    }

    #[inline(never)]
    fn err_infinite_loop_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        if unreachable_instruction() {
            return ended();
        }
        ended()
    }

    #[inline(never)]
    fn err_jmp_out() -> u64 {
        if unreachable_instruction() {
            return ended();
        }
        ended()
    }

    #[inline(never)]
    fn err_jmp_out_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        if unreachable_instruction() {
            return ended();
        }
        ended()
    }

    #[inline(never)]
    fn err_jmp_lddw() -> u64 {
        if unreachable_instruction() {
            let _r0: u64 = 0x1122_3344_5566_7788;
        }
        ended()
    }

    #[inline(never)]
    fn err_jmp_lddw_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        if unreachable_instruction() {
            let _r0: u64 = 0x1122_3344_5566_7788;
        }
        ended()
    }

    #[inline(never)]
    fn err_unknown_opcode() -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_unknown_opcode_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_invalid_reg_dst() -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_invalid_reg_dst_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_invalid_reg_src() -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_invalid_reg_src_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_write_r10() -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_write_r10_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn jit_unexpected_instruction() -> u64 {
        ended()
    }

    #[inline(never)]
    fn jit_unexpected_instruction_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    breaks!(
        err_infinite_loop,
        err_jmp_out,
        err_jmp_lddw,
        err_unknown_opcode,
        err_invalid_reg_dst,
        err_invalid_reg_src,
        err_write_r10,
        jit_unexpected_instruction,
        => [EBPF]
    );
    breaks!(
        err_infinite_loop_kernel,
        err_jmp_out_kernel,
        err_jmp_lddw_kernel,
        err_unknown_opcode_kernel,
        err_invalid_reg_dst_kernel,
        err_invalid_reg_src_kernel,
        err_write_r10_kernel,
        jit_unexpected_instruction_kernel,
        => [LinuxSafe, XDP]
    );
};
