//! Load: the checks `BPF_PROG_LOAD` makes around the walk of the verifier,
//! on the attributes of the load and the loader that sends it (the program
//! name, the instruction count, the log buffer, the token and the
//! capabilities of the loader, the signature over the instructions), each
//! beside the program the same load carries.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `prog_tests/obj_name.c`: the four `BPF_PROG_LOAD` calls of `obj_name`
//!   (`check-bpf-prog-name`).
//! - `prog_tests/bpf_attr_size.c`: `prog_info_tail_zero`.
//! - `prog_tests/signal_pending.c`: the 4096-instruction `socket` and
//!   `flow_dissector` programs of `signal_pending`.
//! - `prog_tests/log_buf.c`: `bpf_prog_load_log_buf` (`good_fd1`, `good_fd2`,
//!   `bad_fd`) and `obj_load_log_buf`, with `good_prog` and `bad_prog` of
//!   `progs/test_log_buf.c`.
//! - `prog_tests/verifier_log.c`: the runs `good_prog-level1`,
//!   `good_prog-level2`, `bad_prog-level1` and `bad_prog-level2`, each load
//!   under the run and the label of its load, with `good_prog` and `bad_prog`
//!   of `progs/test_log_buf.c`; the runs `bad_btf` and `good_btf` load BTF
//!   alone.
//! - `prog_tests/token.c`: `prog_token` (`userns_prog_load`, its four loads).
//! - `prog_tests/unpriv_bpf_disabled.c`: `unpriv_bpf_disabled_negative`.
//! - `prog_tests/signed_loader.c`: `signed_no_fd_array` (`signed`, `tampered`),
//!   `signed_map_by_fd_rejected`, `signed_sparse_fd_array_rejected`,
//!   `signed_module_kfunc_rejected`.
//! - `progs/test_custom_sec_handlers.c`, with the verdict
//!   `prog_tests/custom_sec_handlers.c` states on
//!   `test_custom_sec_handlers__load`: `abc1`, `abc2`, `custom1`, `custom2`,
//!   `kprobe1`, `xyz`.
//! - `progs/token_lsm.c`, `progs/priv_prog.c`, `progs/priv_freplace_prog.c`,
//!   `progs/token_kallsyms.c` and the loads of `progs/dummy_st_ops_success.c`
//!   under the BPF FS delegations of `prog_tests/token.c`: `token_capable`,
//!   `token_cmd`; the subtests `obj_priv_prog` (`obj_tokenless_load`,
//!   `obj_token_path_load`, `obj_token_lsm_reject_cap_load`,
//!   `obj_token_lsm_reject_cmd_load`), `obj_priv_freplace_prog` and
//!   `obj_priv_freplace_prog_fail` (`priv_prog__load`,
//!   `priv_freplace_prog__load`), `obj_priv_btf_fail`, `obj_priv_btf_success`
//!   (`obj_token_path_load`), `obj_priv_implicit_token` (`obj_tokenless_load`,
//!   `obj_token_envvar_disabled_load`, `obj_implicit_token_load`,
//!   `obj_empty_token_path_load`), `obj_priv_implicit_token_envvar`
//!   (`obj_tokenless_load`, `obj_tokenless_load2`, `obj_implicit_token_load`,
//!   `obj_empty_token_path_load`) and `obj_priv_prog_kallsyms`
//!   (`token_kallsyms__load`), each load under the name of its subtest and
//!   label, joined by `_`, with the program name where the object holds more
//!   than one program.
//! - `progs/test_unpriv_bpf_disabled.c` and
//!   `progs/test_libbpf_get_fd_by_id_opts.c`, with the verdicts
//!   `prog_tests/unpriv_bpf_disabled.c` and
//!   `prog_tests/libbpf_get_fd_by_id_opts.c` state on their `__open_and_load`:
//!   `sys_nanosleep_enter`, `handle_perf_event`; `check_access`.
//! - `progs/test_signed_loader.c`, `progs/test_signed_loader_data.c`,
//!   `progs/test_signed_loader_map.c` and `progs/test_signed_loader_lsm.c`,
//!   with the verdicts `prog_tests/signed_loader.c` states on the loaders that
//!   load them and on `test_signed_loader_lsm__open_and_load`: `probe` of each
//!   of the first three, `inspect_prog_load`.
//! - `progs/syscall.c`, with the verdicts `prog_tests/syscall.c` states:
//!   `load_prog`, `update_outer_map` and the program `insns` that `load_prog`
//!   loads (`load_prog_insns`).
//! - outside `tools/testing/selftests/bpf`:
//!   `tools/testing/selftests/net/sample_ret0.bpf.c` and
//!   `tools/testing/selftests/net/sample_map_ret0.bpf.c`, with the verdicts
//!   `tools/testing/selftests/net/bpf_offload.py` states on their loads, plain
//!   and offloaded to `netdevsim`: `func` of each, and the two loads under
//!   `bpf_bind_verifier_accept` 0 (`func_xdp_load_failure`,
//!   `func_tc_offloads_failure`).
//!
//! The family gathers, below `3rd/ubpf`, the loads of the uBPF suite:
//! `tests/reload.data`, `tests/unload_reload.data`,
//! `tests/errors/err-too-many-instructions.data`, the 21 files of
//! `tests/elf` over the ELF object of `test_framework/test_elf.py`, and
//! `custom_tests/srcs/ubpf_test_custom_local_function_stack_size_unaligned.cc`.
//!
//! A program of the suite the kernel judges too reads twice, as the module
//! doc of the eBPF checks states: the uBPF reading under the name of the
//! program carries the eBPF verdict, and the kernel reading under the same
//! name plus `_kernel` opens with the `struct __sk_buff` of
//! `BPF_PROG_TYPE_SOCKET_FILTER`, holds the same instructions and carries the
//! Kernel Safe and Express Data Path verdicts.
//!
//! The family gathers, below the kernel tree, the `INTERNAL` programs of
//! `tests[]` of `lib/test_bpf.c` that load from the frame (`LDX_MEM_*`, the
//! operand register aliasing rows), each under its description in snake case,
//! with the reading the module doc of the eBPF checks gives these programs.

use super::*;

/// `prog_tests/obj_name.c:6` to `:44`, the program `r0 = 0; exit`
/// (`BPF_ALU64_IMM(BPF_MOV, BPF_REG_0, 0)`), a `sched_cls` program with the
/// license `""`, loaded under the names `""` (`check_bpf_prog_name_0`),
/// `"_123456789ABCDE"` (`_1`), the sixteen characters `"_123456789ABCDEF"`,
/// which leave no room for the terminating zero of the 16 bytes of `prog_name`
/// (`_2`), and `"_123456789ABCD\n"` (`_3`), whose newline lies outside the
/// letters, digits, `_` and `.` that `bpf_obj_name_cpy` admits. `bpf_prog_load`
/// answers `-EINVAL` for the last two before the kernel walks the program.
/// `CHECK((tests[i].success && fd < 0) || (!tests[i].success && fd >= 0) ||
/// (!tests[i].success && errno != tests[i].expected_errno))` with `{ 1, 0 }`,
/// `{ 1, 0 }`, `{ 0, EINVAL }` and `{ 0, EINVAL }`: the kernel loads the first
/// two programs and ends the load of the last two.
const _: () = {
    #[inline(never)]
    fn obj_name_check_bpf_prog_name_0(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn obj_name_check_bpf_prog_name_1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn obj_name_check_bpf_prog_name_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn obj_name_check_bpf_prog_name_3(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        ended()
    }

    holds!(
        obj_name_check_bpf_prog_name_0,
        obj_name_check_bpf_prog_name_1,
        => [LinuxSafe, XDP]
    );
    breaks!(
        obj_name_check_bpf_prog_name_2,
        obj_name_check_bpf_prog_name_3,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/bpf_attr_size.c:84`, `test_prog_info_tail_zero`: `r0 = 0;
/// exit`, a `socket` program named `test_prog`, whose `bpf_prog_info`
/// `bpf_obj_get_info_by_fd` then copies into a buffer with a nonzero tail.
/// `ASSERT_GE(prog_fd, 0, "bpf_prog_load")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn bpf_attr_size_prog_info_tail_zero(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        r0
    }

    holds!(bpf_attr_size_prog_info_tail_zero => [LinuxSafe, XDP]);
};

/// `prog_tests/signal_pending.c:10` to `:45`, `test_signal_pending_by_type`:
/// 4095 copies of `r0 = 0` (`BPF_ALU64_IMM(BPF_MOV, BPF_REG_0, 0)`) and an
/// `exit` at the last of the 4096 instructions (`BPF_MAXINSNS`), loaded as a
/// `socket` program and as a `flow_dissector` program and then run with
/// `repeat = 0xffffffff` under a 100 ms timer. `ASSERT_GE(prog_fd, 0,
/// "test-run load")`: the kernel loads both programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro moves($($name:ident: $context:ty),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(_context: &$context) -> u64 {
                rept!([0 1 1 1 1 1 1 1 1 1 1 1] let _r0: u64 = 0;);
                let r0: u64 = 0;
                r0
            }
        )+

        holds!($($name),+ => [LinuxSafe, XDP]);
    }

    moves!(
        signal_pending_socket_filter: SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        signal_pending_flow_dissector: SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR>,
    );
};

/// `prog_tests/log_buf.c:131` to `:183`, `bpf_prog_load_log_buf`: the
/// `socket` program `good_prog`, `r0 = 0; exit`, loaded with `log_level` 0,
/// which leaves the log empty (`good_fd1`), and with `log_level` 2, which
/// logs `0: R1=ctx() R10=fp0` (`good_fd2`); and the `socket` program
/// `bad_prog`, a lone `exit`, whose `r0` the program leaves unwritten (`R0
/// !read_ok`, `bad_fd`). `ASSERT_GE(fd, 0, "good_fd1")`, `ASSERT_GE(fd, 0,
/// "good_fd2")` and `ASSERT_LT(fd, 0, "bad_fd")`: the kernel loads the first
/// two programs and ends the load of the third.
const _: () = {
    #[inline(never)]
    fn log_buf_bpf_prog_load_log_buf_good_fd1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn log_buf_bpf_prog_load_log_buf_good_fd2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn log_buf_bpf_prog_load_log_buf_bad_fd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    holds!(
        log_buf_bpf_prog_load_log_buf_good_fd1,
        log_buf_bpf_prog_load_log_buf_good_fd2,
        => [LinuxSafe, XDP]
    );
    breaks!(log_buf_bpf_prog_load_log_buf_bad_fd => [LinuxSafe, XDP]);
};

/// `prog_tests/log_buf.c:27` to `:129`, `obj_load_log_buf`, and
/// `progs/test_log_buf.c:10` and `:17`, the two `raw_tp/sys_enter` programs of
/// the object it loads twice: `good_prog` stores the low 32 bits of the
/// context pointer into `a[0]` (`a[0] = (int)(long)ctx`) and returns `a[1]`;
/// `bad_prog` returns `a[off]` with the frozen `.rodata` `off = 4000`, a
/// 4-byte load at 16000 of the 16 bytes of `int a[4]`. `ASSERT_ERR(err,
/// "unexpected_load_success")` with `processed 4 insns` in the log of
/// `good_prog` and `invalid access to map value, value_size=16 off=16000
/// size=4` in the log of `bad_prog`: the kernel loads `good_prog` and ends
/// the load of `bad_prog`.
const _: () = {
    const OFF: isize = 4000;

    #[inline(never)]
    fn log_buf_obj_load_log_buf_good_prog(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        a: &mut [u8; 16],
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        store32(a.as_mut_ptr(), 0, address(context));
        load32(a.as_ptr(), 4)
    }

    #[inline(never)]
    fn log_buf_obj_load_log_buf_bad_prog(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        a: &[u8; 16],
    ) -> u64 {
        load32(a.as_ptr(), OFF * 4)
    }

    pending!(log_buf_obj_load_log_buf_good_prog => [LinuxSafe, XDP]);
    breaks!(log_buf_obj_load_log_buf_bad_prog => [LinuxSafe, XDP]);
};

/// `prog_tests/verifier_log.c:47` to `:251`, `verif_log_subtest`: each
/// run loads `progs/test_log_buf.c` with one program autoloaded (the
/// label `good_prog` or `bad_prog`), then loads the instructions of
/// `good_prog` as a `raw_tracepoint` program again and again under log
/// buffers of every size: `log_prog` with the full fixed log
/// (`prog_load`), `log_fixed25` with a fixed log of 25 bytes (for
/// `log_level` 2 and for `bad_prog`), `log_roll_<i>` and `log_fixed_<i>`
/// with a rolling and a fixed log of each size `i` below the full log
/// (`log_roll` and `log_fixed` stand for every `i`), and the eight loads
/// of `log_true_size` (`prog_load_res_fixed`, `_fixed_null`, `_rolling`,
/// `_rolling_null`, `_too_short_fixed`, `_just_right_fixed`,
/// `_too_short_rolling`, `_just_right_rolling`). The runs
/// `good_prog-level1` and `good_prog-level2` state `ASSERT_OK(err,
/// "unexpected_load_failure")` and `ASSERT_GT(prog_fd, 0, tag)` on the
/// loads with the full log or with a log of `log_true_size` bytes: the
/// kernel loads `good_prog`; they state `ASSERT_EQ(prog_fd, -ENOSPC, ...)`
/// on the loads whose log falls short of the log the walk writes: the
/// kernel ends those loads at their log buffer, the attribute of the load,
/// and each reads as a body of [`ended`] alone. The runs
/// `bad_prog-level1` and `bad_prog-level2` state `ASSERT_ERR(err,
/// "unexpected_load_success")` on `bad_prog` (`a[off]` at 16000 of the 16
/// bytes of `a`) and `ASSERT_LT(prog_fd, 0, tag)` on every load of the
/// instructions of `good_prog`, which libbpf leaves unrelocated where the
/// object loads `bad_prog` alone: `a[0] = (int)(long)ctx` stores through
/// the scalar `r1 = 0 ll` (`R1 invalid mem access 'scalar'`), which reads
/// as [`ended`]: the kernel ends every load of both runs.
const _: () = {
    const OFF: isize = 4000;

    #[rustc_macro_transparency = "semiopaque"]
    macro admitted($($name:ident @ $n:literal),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(
                context: &BpfRawTracepointArgs<$n, BPF_PROG_TYPE_RAW_TRACEPOINT>,
                a: &mut [u8; 16],
            ) -> u64 {
                let context = core::ptr::from_ref(context).cast::<u8>();
                store32(a.as_mut_ptr(), 0, address(context));
                load32(a.as_ptr(), 4)
            }
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro short_log($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(
                _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
            ) -> u64 {
                ended()
            }
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro bad_prog($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(
                _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
                a: &[u8; 16],
            ) -> u64 {
                load32(a.as_ptr(), OFF * 4)
            }
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro unrelocated($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(
                _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
            ) -> u64 {
                let _r1: u64 = 0;
                ended()
            }
        )+
    }

    admitted!(
        verifier_log_good_prog_level1_good_prog @ 2,
        verifier_log_good_prog_level1_log_prog @ 12,
        verifier_log_good_prog_level1_prog_load_res_fixed @ 12,
        verifier_log_good_prog_level1_prog_load_res_fixed_null @ 12,
        verifier_log_good_prog_level1_prog_load_res_rolling @ 12,
        verifier_log_good_prog_level1_prog_load_res_rolling_null @ 12,
        verifier_log_good_prog_level1_prog_load_res_just_right_fixed @ 12,
        verifier_log_good_prog_level1_prog_load_res_just_right_rolling @ 12,
        verifier_log_good_prog_level2_good_prog @ 2,
        verifier_log_good_prog_level2_log_prog @ 12,
        verifier_log_good_prog_level2_prog_load_res_fixed @ 12,
        verifier_log_good_prog_level2_prog_load_res_fixed_null @ 12,
        verifier_log_good_prog_level2_prog_load_res_rolling @ 12,
        verifier_log_good_prog_level2_prog_load_res_rolling_null @ 12,
        verifier_log_good_prog_level2_prog_load_res_just_right_fixed @ 12,
        verifier_log_good_prog_level2_prog_load_res_just_right_rolling @ 12,
    );
    short_log!(
        verifier_log_good_prog_level1_log_roll,
        verifier_log_good_prog_level1_log_fixed,
        verifier_log_good_prog_level1_prog_load_res_too_short_fixed,
        verifier_log_good_prog_level1_prog_load_res_too_short_rolling,
        verifier_log_good_prog_level2_log_roll,
        verifier_log_good_prog_level2_log_fixed,
        verifier_log_good_prog_level2_prog_load_res_too_short_fixed,
        verifier_log_good_prog_level2_prog_load_res_too_short_rolling,
        verifier_log_good_prog_level2_log_fixed25,
    );
    bad_prog!(
        verifier_log_bad_prog_level1_bad_prog,
        verifier_log_bad_prog_level2_bad_prog,
    );
    unrelocated!(
        verifier_log_bad_prog_level1_log_prog,
        verifier_log_bad_prog_level1_log_fixed25,
        verifier_log_bad_prog_level1_log_roll,
        verifier_log_bad_prog_level1_log_fixed,
        verifier_log_bad_prog_level1_prog_load_res_fixed,
        verifier_log_bad_prog_level1_prog_load_res_fixed_null,
        verifier_log_bad_prog_level1_prog_load_res_rolling,
        verifier_log_bad_prog_level1_prog_load_res_rolling_null,
        verifier_log_bad_prog_level1_prog_load_res_too_short_fixed,
        verifier_log_bad_prog_level1_prog_load_res_just_right_fixed,
        verifier_log_bad_prog_level1_prog_load_res_too_short_rolling,
        verifier_log_bad_prog_level1_prog_load_res_just_right_rolling,
        verifier_log_bad_prog_level2_log_prog,
        verifier_log_bad_prog_level2_log_fixed25,
        verifier_log_bad_prog_level2_log_roll,
        verifier_log_bad_prog_level2_log_fixed,
        verifier_log_bad_prog_level2_prog_load_res_fixed,
        verifier_log_bad_prog_level2_prog_load_res_fixed_null,
        verifier_log_bad_prog_level2_prog_load_res_rolling,
        verifier_log_bad_prog_level2_prog_load_res_rolling_null,
        verifier_log_bad_prog_level2_prog_load_res_too_short_fixed,
        verifier_log_bad_prog_level2_prog_load_res_just_right_fixed,
        verifier_log_bad_prog_level2_prog_load_res_too_short_rolling,
        verifier_log_bad_prog_level2_prog_load_res_just_right_rolling,
    );

    pending!(
        verifier_log_good_prog_level1_good_prog,
        verifier_log_good_prog_level1_log_prog,
        verifier_log_good_prog_level1_prog_load_res_fixed,
        verifier_log_good_prog_level1_prog_load_res_fixed_null,
        verifier_log_good_prog_level1_prog_load_res_rolling,
        verifier_log_good_prog_level1_prog_load_res_rolling_null,
        verifier_log_good_prog_level1_prog_load_res_just_right_fixed,
        verifier_log_good_prog_level1_prog_load_res_just_right_rolling,
        verifier_log_good_prog_level2_good_prog,
        verifier_log_good_prog_level2_log_prog,
        verifier_log_good_prog_level2_prog_load_res_fixed,
        verifier_log_good_prog_level2_prog_load_res_fixed_null,
        verifier_log_good_prog_level2_prog_load_res_rolling,
        verifier_log_good_prog_level2_prog_load_res_rolling_null,
        verifier_log_good_prog_level2_prog_load_res_just_right_fixed,
        verifier_log_good_prog_level2_prog_load_res_just_right_rolling,
        => [LinuxSafe, XDP]
    );
    breaks!(
        verifier_log_good_prog_level1_log_roll,
        verifier_log_good_prog_level1_log_fixed,
        verifier_log_good_prog_level1_prog_load_res_too_short_fixed,
        verifier_log_good_prog_level1_prog_load_res_too_short_rolling,
        verifier_log_good_prog_level2_log_roll,
        verifier_log_good_prog_level2_log_fixed,
        verifier_log_good_prog_level2_prog_load_res_too_short_fixed,
        verifier_log_good_prog_level2_prog_load_res_too_short_rolling,
        verifier_log_good_prog_level2_log_fixed25,
        verifier_log_bad_prog_level1_bad_prog,
        verifier_log_bad_prog_level2_bad_prog,
        verifier_log_bad_prog_level1_log_prog,
        verifier_log_bad_prog_level1_log_fixed25,
        verifier_log_bad_prog_level1_log_roll,
        verifier_log_bad_prog_level1_log_fixed,
        verifier_log_bad_prog_level1_prog_load_res_fixed,
        verifier_log_bad_prog_level1_prog_load_res_fixed_null,
        verifier_log_bad_prog_level1_prog_load_res_rolling,
        verifier_log_bad_prog_level1_prog_load_res_rolling_null,
        verifier_log_bad_prog_level1_prog_load_res_too_short_fixed,
        verifier_log_bad_prog_level1_prog_load_res_just_right_fixed,
        verifier_log_bad_prog_level1_prog_load_res_too_short_rolling,
        verifier_log_bad_prog_level1_prog_load_res_just_right_rolling,
        verifier_log_bad_prog_level2_log_prog,
        verifier_log_bad_prog_level2_log_fixed25,
        verifier_log_bad_prog_level2_log_roll,
        verifier_log_bad_prog_level2_log_fixed,
        verifier_log_bad_prog_level2_prog_load_res_fixed,
        verifier_log_bad_prog_level2_prog_load_res_fixed_null,
        verifier_log_bad_prog_level2_prog_load_res_rolling,
        verifier_log_bad_prog_level2_prog_load_res_rolling_null,
        verifier_log_bad_prog_level2_prog_load_res_too_short_fixed,
        verifier_log_bad_prog_level2_prog_load_res_just_right_fixed,
        verifier_log_bad_prog_level2_prog_load_res_too_short_rolling,
        verifier_log_bad_prog_level2_prog_load_res_just_right_rolling,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/token.c:643` to `:719`, `userns_prog_load` of `prog_token`:
/// `call bpf_jiffies64` (`CAP_BPF`), `call bpf_get_current_task`
/// (`CAP_PERFMON`), `r0 = 0; exit`, an `xdp` program (`CAP_NET_ADMIN`) loaded
/// in a user namespace with the token of its BPF FS mount
/// (`BPF_F_TOKEN_FD`, `token`), with the namespaced capabilities and no token
/// (`no_token_caps`), with the token after the capabilities drop
/// (`no_caps_token`) and with neither (`no_caps_no_token`). `bpf_prog_load`
/// answers `-EPERM` for the last three before the kernel walks the program.
/// `ASSERT_GT(prog_fd, 0, "prog_fd")` and `ASSERT_EQ(prog_fd, -EPERM,
/// "prog_fd_eperm")` three times: the kernel loads the first program and ends
/// the load of the other three.
const _: () = {
    #[inline(never)]
    fn token_prog_token_token(_context: &XdpMd<BPF_PROG_TYPE_XDP>) -> u64 {
        let _r0 = bpf_jiffies64();
        let _r0 = bpf_get_current_task();
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn token_prog_token_no_token_caps(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn token_prog_token_no_caps_token(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn token_prog_token_no_caps_no_token(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        ended()
    }

    holds!(token_prog_token_token => [LinuxSafe, XDP]);
    breaks!(
        token_prog_token_no_token_caps,
        token_prog_token_no_caps_token,
        token_prog_token_no_caps_no_token,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/unpriv_bpf_disabled.c:123` to `:154`,
/// `unpriv_bpf_disabled_negative`: `r0 = 0; exit`, the `socket` program
/// `simple_prog`, loaded with every capability dropped while
/// `kernel.unprivileged_bpf_disabled` closes `BPF_PROG_LOAD` to the
/// unprivileged loader, which `bpf_prog_load` answers with `-EPERM` before
/// the kernel walks the program. `ASSERT_EQ(bpf_prog_load(...), -EPERM,
/// "prog_load_fails")`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn unpriv_bpf_disabled_unpriv_bpf_disabled_negative(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    breaks!(
        unpriv_bpf_disabled_unpriv_bpf_disabled_negative,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/signed_loader.c:1534` to `:1773`: `syscall` programs with
/// `BPF_F_SLEEPABLE`, each signed over its instructions and loaded with the
/// signature and the session keyring. `r0 = 0; exit` with no `fd_array`
/// (`signed_no_fd_array`, `signed`) and then with `r0 = 1`, which the
/// signature leaves uncovered (`tampered`, `-EKEYREJECTED`); `r1 = map ll`
/// through a raw map fd (`BPF_LD_MAP_FD`, `signed program cannot reference a
/// map by fd, only via fd_array index`, `signed_map_by_fd_rejected`,
/// `-EINVAL`); `r1 = map
/// ll` through index 0 of a sparse `fd_array` (`BPF_PSEUDO_MAP_IDX`,
/// `fd_array_cnt` 0, `signed program must bind maps via a continuous
/// fd_array (fd_array_cnt)`, `signed_sparse_fd_array_rejected`, `-EACCES`);
/// and a kfunc call through the BTF of a sparse `fd_array`
/// (`BPF_PSEUDO_KFUNC_CALL` with `off` 1, `signed program cannot bind any
/// BTF`, `signed_module_kfunc_rejected`, `-EACCES`). The kernel checks the
/// signature and binds the maps and the kfunc BTF before it walks the program.
/// `ASSERT_GE(prog_fd, 0)` and `ASSERT_EQ(err, -EKEYREJECTED)`, `ASSERT_EQ(err,
/// -EINVAL)`, `ASSERT_EQ(err, -EACCES)` twice: the kernel loads the first
/// program and ends the load of the other four.
const _: () = {
    #[inline(never)]
    fn signed_loader_signed_no_fd_array_signed(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn signed_loader_signed_no_fd_array_tampered(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        ended()
    }

    #[inline(never)]
    fn signed_loader_signed_map_by_fd_rejected(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        ended()
    }

    #[inline(never)]
    fn signed_loader_signed_sparse_fd_array_rejected(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        ended()
    }

    #[inline(never)]
    fn signed_loader_signed_module_kfunc_rejected(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        ended()
    }

    holds!(signed_loader_signed_no_fd_array_signed => [LinuxSafe, XDP]);
    breaks!(
        signed_loader_signed_no_fd_array_tampered,
        signed_loader_signed_map_by_fd_rejected,
        signed_loader_signed_sparse_fd_array_rejected,
        signed_loader_signed_module_kfunc_rejected,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_custom_sec_handlers.c:7` to `:63`, programs whose sections
/// the custom handlers of `prog_tests/custom_sec_handlers.c` resolve:
/// `abc1` (`abc`), `abc2` (`abc/whatever`), `custom1` (`custom`), `custom2`
/// (`custom/something`) and `kprobe1` (`kprobe`) each write `true` into
/// their `.bss` flag and return 0; `xyz` (`xyz/blah`, a `syscall` program
/// the handler marks sleepable) copies 4 bytes from the user address `NULL`
/// with the sleepable `bpf_copy_from_user` before writing its flag.
/// `prog_tests/custom_sec_handlers.c` states `ASSERT_OK(err, "skel_load")`
/// on `test_custom_sec_handlers__load`: the kernel loads the six programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro called($($name:ident: $context:ty),+) {
        $(
            #[inline(never)]
            fn $name(_ctx: &$context, called: &mut bool) -> u64 {
                *called = true;
                0
            }
        )+
    }

    called!(
        abc1: BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        abc2: BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        custom1: TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        custom2: TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        kprobe1: TraceEntry<BPF_PROG_TYPE_TRACEPOINT>
    );

    #[inline(never)]
    fn xyz(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        xyz_called: &mut bool,
    ) -> u64 {
        sleepable();
        let mut whatever = core::mem::MaybeUninit::<i32>::uninit();
        bpf_copy_from_user(whatever.as_mut_ptr().cast(), 4, core::ptr::null());
        *xyz_called = true;
        0
    }

    holds!(abc1, abc2, custom1, custom2, kprobe1, xyz, => [LinuxSafe, XDP]);
};

/// `progs/token_lsm.c:7` to `:32`: `token_capable`
/// (`lsm/bpf_token_capable`) and `token_cmd` (`lsm/bpf_token_cmd`) return
/// 0 unless the `.bss` `my_pid` reads nonzero and equals the upper half of
/// `bpf_get_current_pid_tgid()`, and then `-1` where `reject_capable` or
/// `reject_cmd` holds. `prog_tests/token.c` states `ASSERT_OK_PTR(lsm_skel,
/// "lsm_skel_load")` on `token_lsm__open_and_load`: the kernel loads both
/// programs, each exit inside `[-4095, 0]`.
const _: () = {
    #[inline(never)]
    fn token_capable(
        _context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::BpfTokenCapable,
        >,
        my_pid: &i32,
        reject_capable: &i32,
        pid_tgid: u64,
    ) -> u64 {
        if *my_pid == 0 || i64::from(*my_pid).cast_unsigned() != pid_tgid >> 32
        {
            return bounded(0, -4095, 0);
        }
        if *reject_capable != 0 {
            return bounded((-1_i64).cast_unsigned(), -4095, 0);
        }
        bounded(0, -4095, 0)
    }

    #[inline(never)]
    fn token_cmd(
        _context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::BpfTokenCmd,
        >,
        my_pid: &i32,
        reject_cmd: &i32,
        pid_tgid: u64,
    ) -> u64 {
        if *my_pid == 0 || i64::from(*my_pid).cast_unsigned() != pid_tgid >> 32
        {
            return bounded(0, -4095, 0);
        }
        if *reject_cmd != 0 {
            return bounded((-1_i64).cast_unsigned(), -4095, 0);
        }
        bounded(0, -4095, 0)
    }

    holds!(token_capable, token_cmd, => [LinuxSafe, XDP]);
};

/// `progs/priv_prog.c:7` to `:13` (`xdp_prog1`, an `xdp` program returning
/// `XDP_DROP`, 1), `progs/priv_freplace_prog.c:7` to `:13` (`new_xdp_prog2`,
/// a `freplace/xdp_prog1` program returning `XDP_DROP`) and
/// `progs/token_kallsyms.c:7` to `:19` (`xdp_main`, returning the weak
/// global `token_ksym_subprog()`, 0), loaded inside a user namespace whose
/// BPF FS delegates `BPF_PROG_LOAD` of `XDP` programs. `prog_tests/token.c`
/// states, in `obj_priv_prog`, `ASSERT_ERR_PTR(skel, "obj_tokenless_load")`
/// on `priv_prog__open_and_load` without a token, `ASSERT_OK(err,
/// "obj_token_path_load")` with the token of `bpf_token_path`, and
/// `ASSERT_ERR(err, "obj_token_lsm_reject_cap_load")` and `ASSERT_ERR(err,
/// "obj_token_lsm_reject_cmd_load")` with the token where `token_lsm`
/// answers `-1` from `bpf_token_capable` or `bpf_token_cmd`; in
/// `obj_priv_freplace_prog` and `obj_priv_freplace_prog_fail`
/// `ASSERT_OK(err, "priv_prog__load")`, and in the first `ASSERT_OK(err,
/// "priv_freplace_prog__load")`; in `obj_priv_prog_kallsyms` `ASSERT_OK(err,
/// "token_kallsyms__load")`. The kernel ends the three loads without the
/// capability the program type asks for before it walks the program, and
/// loads the other five.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro xdp_drop($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(_xdp: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
                1
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro capability_ended($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(_xdp: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
                ended()
            }
        )+

        breaks!($($name,)+ => [LinuxSafe, XDP]);
    }

    xdp_drop!(
        obj_priv_prog_obj_token_path_load,
        obj_priv_freplace_prog_priv_prog_load,
        obj_priv_freplace_prog_priv_freplace_prog_load,
        obj_priv_freplace_prog_fail_priv_prog_load
    );

    capability_ended!(
        obj_priv_prog_obj_tokenless_load,
        obj_priv_prog_obj_token_lsm_reject_cap_load,
        obj_priv_prog_obj_token_lsm_reject_cmd_load
    );

    #[inline(never)]
    fn token_ksym_subprog() -> i32 {
        global();
        0
    }

    #[inline(never)]
    fn obj_priv_prog_kallsyms_token_kallsyms_load(
        _xdp: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        u64::from(token_ksym_subprog().cast_unsigned())
    }

    holds!(obj_priv_prog_kallsyms_token_kallsyms_load => [LinuxSafe, XDP]);
};

/// The loads of `progs/dummy_st_ops_success.c` (`test_1`, `test_2`,
/// `test_sleepable`, the programs [`struct_ops`](super::struct_ops) spells)
/// under the BPF FS delegations of `prog_tests/token.c`: in
/// `obj_priv_btf_fail` and `obj_priv_btf_success`, through the token of
/// `bpf_token_path` from a BPF FS that leaves out and that delegates
/// `BPF_BTF_LOAD` (`ASSERT_ERR(err, "obj_token_path_load")`,
/// `ASSERT_OK(err, "obj_token_path_load")`); in `obj_priv_implicit_token`,
/// without a token (`ASSERT_ERR_PTR(skel, "obj_tokenless_load")`), with
/// the implicit token turned off by an empty `LIBBPF_BPF_TOKEN_PATH`
/// (`ASSERT_ERR_PTR(skel, "obj_token_envvar_disabled_load")`), with the
/// implicit token of `/sys/fs/bpf` (`ASSERT_OK_PTR(skel,
/// "obj_implicit_token_load")`) and with an empty `bpf_token_path`
/// (`ASSERT_ERR(err, "obj_empty_token_path_load")`); in
/// `obj_priv_implicit_token_envvar`, without a token twice
/// (`obj_tokenless_load`, `obj_tokenless_load2`), with the token
/// `LIBBPF_BPF_TOKEN_PATH` names (`obj_implicit_token_load`) and with an
/// empty `bpf_token_path` (`obj_empty_token_path_load`). The `struct_ops`
/// programs take the arguments of their `struct bpf_dummy_ops` member as
/// their context (`test_2` the 5 of `test_2(struct bpf_dummy_ops_state *cb,
/// int a1, unsigned short a2, char a3, unsigned long a4)`). The kernel ends the
/// seven loads that lack the token the BTF and the `struct_ops` programs
/// ask for before it walks a program, and loads the programs of the other
/// three.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro token_ended($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
            ) -> u64 {
                ended()
            }
        )+

        breaks!($($name,)+ => [LinuxSafe, XDP]);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro admitted($($test_1:ident, $test_2:ident, $test_sleepable:ident;)+) {
        $(
            #[inline(never)]
            fn $test_1(
                context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
            ) -> u64 {
                let state = nullable_argument::<kernel::BpfDummyOpsState>(
                    core::ptr::from_ref(context).cast::<u8>(),
                    0,
                )
                .map_or(core::ptr::null_mut(), |state| {
                    state.as_ptr().cast_mut().cast::<u8>()
                });
                if state.is_null() {
                    return i64::from(0xf2f3_f4f5_u32.cast_signed()).cast_unsigned();
                }
                let ret = low32(load32(state, 0)).cast_signed();
                store32(state, 0, 0x5a);
                i64::from(ret).cast_unsigned()
            }

            #[inline(never)]
            fn $test_2(
                context: &BpfRawTracepointArgs<5, BPF_PROG_TYPE_STRUCT_OPS>,
                test_2_args: &mut [u64; 5],
            ) -> u64 {
                let context = core::ptr::from_ref(context).cast::<u8>();
                let state =
                    trusted_argument::<kernel::BpfDummyOpsState>(context, 0);
                let a1 = low32(load32(context, 8)).cast_signed();
                let a2 = low16(load16(context, 16));
                let a3 = low8(load8(context, 24)).cast_signed();
                let a4 = load64(context, 32);
                test_2_args[0] = i64::from(state.val).cast_unsigned();
                test_2_args[1] = i64::from(a1).cast_unsigned();
                test_2_args[2] = u64::from(a2);
                test_2_args[3] = i64::from(a3).cast_unsigned();
                test_2_args[4] = a4;
                0
            }

            #[inline(never)]
            fn $test_sleepable(
                _ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_STRUCT_OPS>,
            ) -> u64 {
                sleepable();
                0
            }

            holds!($test_sleepable => [LinuxSafe, XDP]);
            pending!($test_1, $test_2 => [LinuxSafe, XDP]);
        )+
    }

    token_ended!(
        obj_priv_btf_fail_obj_token_path_load,
        obj_priv_implicit_token_obj_tokenless_load,
        obj_priv_implicit_token_obj_token_envvar_disabled_load,
        obj_priv_implicit_token_obj_empty_token_path_load,
        obj_priv_implicit_token_envvar_obj_tokenless_load,
        obj_priv_implicit_token_envvar_obj_tokenless_load2,
        obj_priv_implicit_token_envvar_obj_empty_token_path_load
    );

    admitted!(
        obj_priv_btf_success_obj_token_path_load_test_1,
        obj_priv_btf_success_obj_token_path_load_test_2,
        obj_priv_btf_success_obj_token_path_load_test_sleepable;
        obj_priv_implicit_token_obj_implicit_token_load_test_1,
        obj_priv_implicit_token_obj_implicit_token_load_test_2,
        obj_priv_implicit_token_obj_implicit_token_load_test_sleepable;
        obj_priv_implicit_token_envvar_obj_implicit_token_load_test_1,
        obj_priv_implicit_token_envvar_obj_implicit_token_load_test_2,
        obj_priv_implicit_token_envvar_obj_implicit_token_load_test_sleepable;
    );
};

/// `progs/test_unpriv_bpf_disabled.c:8` to `:83`: `sys_nanosleep_enter`
/// (`fentry/` `sys_nanosleep`) returns 0 for a process other than the
/// `.bss` `test_pid` and otherwise writes the 4 bytes of `perfbuf_val` into
/// `perfbuf` with `BPF_F_CURRENT_CPU` and those of `ringbuf_val` into
/// `ringbuf`; `handle_perf_event` (`perf_event`) returns 0.
/// `prog_tests/unpriv_bpf_disabled.c` states `ASSERT_OK_PTR(skel,
/// "skel_open")` on `test_unpriv_bpf_disabled__open_and_load`, loaded with
/// the capabilities of the test: the kernel loads both programs.
const _: () = {
    static PERFBUF: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 0, 0);
    static RINGBUF: BpfMap = BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[inline(never)]
    fn sys_nanosleep_enter(
        ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        test_pid: &i32,
        perfbuf_val: &u32,
        ringbuf_val: &u32,
        pid_tgid: u64,
    ) -> u64 {
        let ctx = core::ptr::from_ref(ctx).cast::<u8>();
        let perfbuf = &raw const PERFBUF;
        let ringbuf = &raw const RINGBUF;
        let cur_pid = low32(pid_tgid >> 32).cast_signed();
        if cur_pid != *test_pid {
            return 0;
        }
        bpf_perf_event_output(
            ctx,
            perfbuf,
            0xffffffff,
            core::ptr::from_ref(perfbuf_val).cast(),
            4,
        );
        bpf_ringbuf_output(
            ringbuf,
            core::ptr::from_ref(ringbuf_val).cast(),
            4,
            0,
        );
        0
    }

    #[inline(never)]
    fn handle_perf_event(
        _ctx: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
    ) -> u64 {
        0
    }

    holds!(sys_nanosleep_enter, handle_perf_event, => [LinuxSafe, XDP]);
};

/// `progs/test_libbpf_get_fd_by_id_opts.c:9` to `:37`, `check_access`
/// (`lsm/bpf_map`): it returns 0 for a map other than `data_input`, and
/// `-EACCES` (`-13`) where `fmode` holds `FMODE_WRITE` (`0x2`), 0 otherwise.
/// `prog_tests/libbpf_get_fd_by_id_opts.c` states `ASSERT_OK_PTR(skel,
/// "test_libbpf_get_fd_by_id_opts__open_and_load")`: the kernel loads the
/// program, each exit inside `[-4095, 0]`.
const _: () = {
    static DATA_INPUT: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn check_access(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::BpfMap,
        >,
    ) -> u64 {
        let data_input = &raw const DATA_INPUT;
        let ctx = core::ptr::from_ref(context).cast::<u8>();
        let map = trusted_argument::<kernel::BpfMap>(ctx, 0).as_ptr();
        let fmode = low32(load32(ctx, 8));
        if !core::ptr::eq(map.cast::<u8>(), data_input.cast()) {
            return bounded(0, -4095, 0);
        }
        if fmode & 0x2 != 0 {
            return bounded((-13_i64).cast_unsigned(), -4095, 0);
        }
        bounded(0, -4095, 0)
    }

    holds!(check_access => [LinuxSafe, XDP]);
};

/// `progs/test_signed_loader.c:13` to `:17`, `probe`: a map-less `socket`
/// program that returns 0, which `prog_tests/signed_loader.c` drives through
/// the light-skeleton loader `bpf_object__gen_loader` generates with
/// `gen_hash`. `ASSERT_EQ(r, 0, "honest loader retval")` of
/// `loadtime_no_map`, `ASSERT_EQ(r, 0, "valid signature accepted")` of
/// `signature_authenticates_insns` and `signature_authenticates_metadata`,
/// and `ASSERT_EQ(r, 0, "loader installed its target")`: the loader the
/// kernel loads loads the program.
const _: () = {
    #[inline(never)]
    fn probe(_ctx: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        0
    }

    holds!(probe => [LinuxSafe, XDP]);
};

/// `progs/test_signed_loader_data.c:31` to `:37`, `probe`: a `socket`
/// program that returns the low 32 bits of the initialized `.data` global
/// `magic` (`0x5eed1234abad1deaULL`), sign-extended from the `int`.
/// `metadata_ctx_initial_value_ignored` of `prog_tests/signed_loader.c`
/// states `ASSERT_EQ(r, 0, "loader retval")` on the loader that loads it:
/// the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn probe(_ctx: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>, magic: &u64) -> u64 {
        i64::from(low32(*magic).cast_signed()).cast_unsigned()
    }

    holds!(probe => [LinuxSafe, XDP]);
};

/// `progs/test_signed_loader_map.c:81` to `:95`, `probe`: a `socket` program
/// that looks up `amap` (array, four 8-byte values) at the key 0 and returns
/// the low 32 bits of the value, sign-extended, or 0 at a null answer.
/// `metadata_ctx_max_entries_ignored` of `prog_tests/signed_loader.c` states
/// `ASSERT_EQ(r, 0, "loader retval")` on the loader that loads it: the
/// kernel loads the program.
const _: () = {
    #[inline(never)]
    fn probe(
        _ctx: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        val: Option<&[u8; 8]>,
    ) -> u64 {
        match val {
            Some(val) => {
                i64::from(low32(load64(val.as_ptr(), 0)).cast_signed())
                    .cast_unsigned()
            }
            None => 0,
        }
    }

    holds!(probe => [LinuxSafe, XDP]);
};

/// `progs/test_signed_loader_lsm.c:55` to `:69`, `inspect_prog_load`: an
/// `lsm/bpf_prog_load` program that returns 0 for a thread other than the
/// global `monitored_tid` (the low 32 bits of `bpf_get_current_pid_tgid()`)
/// and otherwise adds 1 to `seen` and stores `prog->aux->sig.keyring_serial`,
/// `keyring_type` and `verdict` into globals, the probe loads of `aux` (80
/// of `struct bpf_prog`) and of the three `int` fields of `sig` in `struct
/// bpf_prog_aux` at the offsets the loader relocates them to. Its context
/// holds the 4 arguments of `bpf_prog_load(struct bpf_prog *prog, union
/// bpf_attr *attr, struct bpf_token *token, bool kernel)` and the return
/// slot, `prog` at 0. `lsm_signature_verdict` of `prog_tests/signed_loader.c`
/// states `ASSERT_OK_PTR(lsm, "lsm_skel_load")` on
/// `test_signed_loader_lsm__open_and_load()`: the kernel loads the program.
const _: () = {
    #[repr(C)]
    struct Bss {
        monitored_tid: u32,
        sig_keyring_serial: i32,
        sig_keyring_type: i32,
        sig_verdict: i32,
        seen: i32,
    }

    #[inline(always)]
    fn probe32(pointer: *const u8, off: isize) -> i32 {
        let mut word = 0_i32;
        bpf_probe_read_kernel(
            (&raw mut word).cast(),
            4,
            pointer.wrapping_offset(off),
        );
        word
    }

    #[inline(never)]
    fn inspect_prog_load(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::BpfProgLoad,
        >,
        pid_tgid: u64,
        sig_keyring_serial_off: isize,
        bss: &mut Bss,
    ) -> u64 {
        let prog: *const u8 = trusted_argument::<u8>(
            core::ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr();
        let tid = low32(pid_tgid & 0xffffffff);
        if bss.monitored_tid == 0 || tid != bss.monitored_tid {
            return 0;
        }
        bss.seen = bss.seen.wrapping_add(1);
        let mut aux = 0_u64;
        bpf_probe_read_kernel((&raw mut aux).cast(), 8, prog.wrapping_add(80));
        let aux: *const u8 = core::ptr::with_exposed_provenance(offset(aux));
        bss.sig_keyring_serial = probe32(aux, sig_keyring_serial_off);
        bss.sig_keyring_type = probe32(aux, sig_keyring_serial_off + 4);
        bss.sig_verdict = probe32(aux, sig_keyring_serial_off + 8);
        0
    }

    pending!(inspect_prog_load => [LinuxSafe, XDP]);
};

/// `progs/syscall.c:63` to `:208`: `load_prog`, a `syscall` program whose
/// `btf_load` loads a 24-byte BTF header with the two 64-bit integer types
/// (`BTF_MAGIC` 0xeB9F, `BTF_VERSION` 1) through `bpf_sys_bpf(BPF_BTF_LOAD
/// (18), ...)`, returns its answer where it lies at or below 0, creates a
/// `BPF_MAP_TYPE_HASH` map (`BPF_MAP_CREATE` 0, key and value of 8 bytes, the
/// BTF types 1 and 2) of `ctx->max_entries`, writes the map fd into
/// `insns[3].imm` and `ctx->map_fd`, updates the key 12 to 34
/// (`BPF_MAP_UPDATE_ELEM` 2) and loads the seven instructions `insns` as an XDP
/// program (`BPF_PROG_LOAD` 5, `log_level` 1), returning 1 with the fd in
/// `ctx->prog_fd`; `update_outer_map`, a `syscall` program that looks up
/// `bpf_attr_array` (array, one `union bpf_attr`) at 0, zeroes the attribute
/// and gets the fd of `outer_array_map` by the `id` of the map
/// (`BPF_MAP_GET_FD_BY_ID` 14), creates an array of one 4-byte value, stores it
/// into the outer map at 0 and deletes it again (`BPF_MAP_DELETE_ELEM` 3),
/// closing both fds through `bpf_sys_close` and returning 1 past the four
/// calls; and the program `insns` of `load_prog`, `*(u64 *)(r10 - 8) = 0; r2 =
/// r10; r2 += -8; r1 = map ll; call bpf_map_lookup_elem; r0 = 0; exit`, read as
/// `load_prog_insns`. `prog_tests/syscall.c` states `ASSERT_OK_PTR(skel,
/// "skel_load")` on `syscall__open_and_load()`, `ASSERT_EQ(tattr.retval, 1)`
/// and `ASSERT_GT(ctx.prog_fd, 0)` with `"processed"` at the start of the
/// log: the kernel loads the three programs.
const _: () = {
    static MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 1024, 0);

    #[inline(always)]
    fn btf_load() -> i64 {
        let mut raw_btf = [0_u32; 6 + 8 + 1];
        raw_btf[0] = 0xeB9F | (1 << 16);
        raw_btf[1] = 24;
        raw_btf[2] = 0;
        raw_btf[3] = 32;
        raw_btf[4] = 32;
        raw_btf[5] = 4;
        raw_btf[6] = 0;
        raw_btf[7] = 1 << 24;
        raw_btf[8] = 8;
        raw_btf[9] = (1 << 24) | 64;
        raw_btf[10] = 0;
        raw_btf[11] = 1 << 24;
        raw_btf[12] = 8;
        raw_btf[13] = 64;
        let mut btf_load_attr = [0_u64; 18];
        store64(
            btf_load_attr.as_mut_ptr().cast(),
            0,
            address(raw_btf.as_ptr()),
        );
        store32(btf_load_attr.as_mut_ptr().cast(), 16, 60);
        bpf_sys_bpf(18, btf_load_attr.as_mut_ptr().cast(), 144).cast_signed()
    }

    #[inline(never)]
    fn load_prog(
        ctx: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
        insns: &mut [u64; 7],
    ) -> u64 {
        sleepable();
        let license = *b"GPL\0";
        let mut map_create_attr = [0_u64; 18];
        let mut map_update_attr = [0_u64; 18];
        let mut prog_load_attr = [0_u64; 18];
        let key: u64 = 12;
        let value: u64 = 34;
        let ret = btf_load();
        if ret <= 0 {
            return ret.cast_unsigned();
        }
        let ctx = core::ptr::from_mut(ctx).cast::<u8>();
        store32(ctx, 24, ret.cast_unsigned());
        let create = map_create_attr.as_mut_ptr().cast::<u8>();
        store32(create, 0, 1);
        store32(create, 4, 8);
        store32(create, 8, 8);
        store32(create, 12, load32(ctx, 12));
        store32(create, 48, ret.cast_unsigned());
        store32(create, 52, 1);
        store32(create, 56, 2);
        let load = prog_load_attr.as_mut_ptr().cast::<u8>();
        store32(load, 0, 6);
        store32(load, 4, 7);
        store64(load, 16, address(license.as_ptr()));
        store64(load, 8, address(insns.as_ptr()));
        store64(load, 32, load64(ctx, 0));
        store32(load, 28, load32(ctx, 8));
        store32(load, 24, 1);
        let ret = bpf_sys_bpf(0, create, 144).cast_signed();
        if ret <= 0 {
            return ret.cast_unsigned();
        }
        store32(ctx, 16, ret.cast_unsigned());
        store32(insns.as_mut_ptr().cast(), 3 * 8 + 4, ret.cast_unsigned());
        let update = map_update_attr.as_mut_ptr().cast::<u8>();
        store32(update, 0, ret.cast_unsigned());
        store64(update, 8, address(&raw const key));
        store64(update, 16, address(&raw const value));
        let ret = bpf_sys_bpf(2, update, 144).cast_signed();
        if ret < 0 {
            return ret.cast_unsigned();
        }
        let ret = bpf_sys_bpf(5, load, 144).cast_signed();
        if ret <= 0 {
            return ret.cast_unsigned();
        }
        store32(ctx, 20, ret.cast_unsigned());
        1
    }

    #[inline(never)]
    fn update_outer_map(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        attr: Option<&mut [u8; 144]>,
        outer_map_id: u32,
    ) -> u64 {
        sleepable();
        let zero: i32 = 0;
        let mut ret: u64 = 0;
        let mut outer_fd: i64 = -1;
        let mut inner_fd: i64 = -1;
        'out: {
            let Some(attr) = attr else {
                break 'out;
            };
            let a = attr.as_mut_ptr();
            *attr = [0; 144];
            store32(a, 0, u64::from(outer_map_id));
            outer_fd = bpf_sys_bpf(14, a, 144).cast_signed();
            if outer_fd < 0 {
                break 'out;
            }
            *attr = [0; 144];
            store32(a, 0, 2);
            store32(a, 4, 4);
            store32(a, 8, 4);
            store32(a, 12, 1);
            inner_fd = bpf_sys_bpf(0, a, 144).cast_signed();
            if inner_fd < 0 {
                break 'out;
            }
            let inner = low32(inner_fd.cast_unsigned());
            *attr = [0; 144];
            store32(a, 0, outer_fd.cast_unsigned());
            store64(a, 8, address(&raw const zero));
            store64(a, 16, address(&raw const inner));
            if bpf_sys_bpf(2, a, 144).cast_signed() != 0 {
                break 'out;
            }
            *attr = [0; 144];
            store32(a, 0, outer_fd.cast_unsigned());
            store64(a, 8, address(&raw const zero));
            if bpf_sys_bpf(3, a, 144).cast_signed() != 0 {
                break 'out;
            }
            ret = 1;
        }
        if inner_fd >= 0 {
            bpf_sys_close(u64::from(low32(inner_fd.cast_unsigned())));
        }
        if outer_fd >= 0 {
            bpf_sys_close(u64::from(low32(outer_fd.cast_unsigned())));
        }
        ret
    }

    #[inline(never)]
    fn load_prog_insns(_ctx: &XdpMd<BPF_PROG_TYPE_XDP>) -> u64 {
        let map = &raw const MAP;
        let slot: u64 = 0;
        bpf_map_lookup_elem(map, (&raw const slot).cast());
        0
    }

    holds!(load_prog_insns => [LinuxSafe, XDP]);
    pending!(update_outer_map => [LinuxSafe, XDP]);
    pending!(load_prog => [LinuxSafe, XDP]);
};

/// `tools/testing/selftests/net/sample_ret0.bpf.c:6` to `:10`, `func`: an
/// `xdp` program that returns 0. `bpf_offload.py` loads it through `ip link
/// set ... xdp`, `tc filter add ... bpf` and `bpftool prog load`, plain,
/// offloaded to a `netdevsim` device and bound to it, and states each load as
/// succeeding where the device file `bpf_bind_verifier_accept` reads 1; "Test
/// XDP load failure" and "Test TC offloads failure" set it to 0, under which
/// the offload verifier of `netdevsim` (`nsim_bpf_verify_insn`) ends the walk
/// at the first instruction, and state `fail(ret == 0, "verifier should fail
/// on load")` and `fail(ret == 0, "TC filter did not reject with TC offloads
/// enabled")` with the log line `[netdevsim] Hello from netdevsim!`: the
/// kernel loads `func` and ends the two loads at the device, which read as
/// bodies of [`ended`] alone.
const _: () = {
    #[inline(never)]
    fn func(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        0
    }

    #[inline(never)]
    fn func_xdp_load_failure(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn func_tc_offloads_failure(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        ended()
    }

    holds!(func => [LinuxSafe, XDP]);
    breaks!(
        func_xdp_load_failure,
        func_tc_offloads_failure,
        => [LinuxSafe, XDP]
    );
};

/// `tools/testing/selftests/net/sample_map_ret0.bpf.c:5` to `:34`, `func`:
/// an `xdp` program that looks the 4-byte key 0 up in the
/// `BPF_MAP_TYPE_HASH` `htab` and the 8-byte frame key 0 up in the
/// `BPF_MAP_TYPE_ARRAY` `array` (2 `long` values each, 4-byte keys),
/// returning 1 at the first null answer and 0 past both. "Test loading
/// program with maps..." of `bpf_offload.py` loads it offloaded to a
/// `netdevsim` device and states the load as succeeding: the kernel loads
/// the program.
const _: () = {
    static HTAB: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 2, 0);
    static ARRAY: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 2, 0);

    #[inline(never)]
    fn func(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let htab = &raw const HTAB;
        let array = &raw const ARRAY;
        let key64: u64 = 0;
        let key: u32 = 0;
        let value = bpf_map_lookup_elem(htab, (&raw const key).cast());
        if value.is_null() {
            return 1;
        }
        let value = bpf_map_lookup_elem(array, (&raw const key64).cast());
        if value.is_null() {
            return 1;
        }
        0
    }

    holds!(func => [LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/unload_reload.data` and `reload.data`: `mov %r0, 0; exit`
/// loaded, run, unloaded through `ubpf_unload_code` and loaded again (`--
/// unload`, `-- result 0x0`), and loaded a second time into the machine
/// that holds it (`-- reload`, `-- error Failed to load code: code has
/// already been loaded into this VM. Use ubpf_unload_code() if you need to
/// reuse this VM`). uBPF loads the first and ends the second at the loader,
/// before `validate`; the kernel loads the program of `unload_reload`.
const _: () = {
    #[inline(never)]
    fn unload_reload() -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn unload_reload_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn reload() -> u64 {
        ended()
    }

    holds!(unload_reload => [EBPF]);
    holds!(unload_reload_kernel => [LinuxSafe, XDP]);
    breaks!(reload => [EBPF]);
};

/// `3rd/ubpf/tests/errors/err-too-many-instructions.data`,
/// `err_too_many_instructions`: 65536 copies of `0x00000000000001b7` (`mov
/// %r1, 0`), then `exit` with `r0` unwritten, 65537 instructions. uBPF
/// `validate` ends the load at its limit of `UBPF_MAX_INSTS` (`-- error
/// Failed to load code: too many instructions (max 65536)`), and the kernel
/// ends the same program at its `exit` (`R0 !read_ok`): both checkers end
/// the load.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro twice($($body:tt)*) {
        $($body)* $($body)*
    }

    #[inline(never)]
    fn err_too_many_instructions() -> u64 {
        let mut _r1: u64;
        twice! { twice! { twice! { twice! {
        twice! { twice! { twice! { twice! {
        twice! { twice! { twice! { twice! {
        twice! { twice! { twice! { twice! {
            _r1 = 0;
        } } } }
        } } } }
        } } } }
        } } } }
        ended()
    }

    #[inline(never)]
    fn err_too_many_instructions_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut _r1: u64;
        twice! { twice! { twice! { twice! {
        twice! { twice! { twice! { twice! {
        twice! { twice! { twice! { twice! {
        twice! { twice! { twice! { twice! {
            _r1 = 0;
        } } } }
        } } } }
        } } } }
        } } } }
        ended()
    }

    breaks!(err_too_many_instructions => [EBPF]);
    breaks!(err_too_many_instructions_kernel => [LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/elf/ok.data` and the 20 other files of `tests/elf`: the
/// ELF object `template` of `test_framework/test_elf.py` builds (`mov %r1,
/// 1764; call 0xffffffff; exit`, the call relocated against the symbol
/// `sqrti`), patched by the `-- pyelf` section of each file. `ok.data` keeps
/// it and runs to the square root of 1764 (`-- result 0x2a`); the others
/// patch a field `ubpf_load_elf` ends the load at, before `validate`: `--
/// error Failed to load code: bad relocation offset`, `bad string table
/// section index`, `bad symbol index`, `bad symbol name`, `bad symbol table
/// section index`, `bad relocation type 3`, `bad section header offset or
/// size` (twice), `bad section offset or size` (twice), `not enough data for
/// ELF header`, `text section not found`, `function 'qrti' not found`, `too
/// many sections`, `wrong byte order`, `wrong class`, `wrong machine,
/// expected none or BPF, got 1`, `wrong OS ABI`, `wrong type, expected
/// relocatable` and `wrong version`. uBPF loads `ok.data` and ends the 20
/// loads. Each row names one file.
const _: () = {
    #[inline(never)]
    fn elf_ok() -> u64 {
        let r1: u64 = 1764;
        sqrti(r1)
    }

    holds!(elf_ok => [EBPF]);

    #[rustc_macro_transparency = "semiopaque"]
    macro elf($($name:ident;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                ended()
            }

            breaks!($name => [EBPF]);
        )+
    }

    elf! {
        elf_bad_rel_offset;
        elf_bad_rel_strtab_index;
        elf_bad_rel_symbol_index;
        elf_bad_rel_symbol_name;
        elf_bad_rel_symbol_table_section_index;
        elf_bad_rel_type;
        elf_bad_section_header_offset;
        elf_bad_section_header_size;
        elf_bad_section_offset;
        elf_bad_section_size;
        elf_ehdr_short;
        elf_no_text_section;
        elf_rel_sym_not_found;
        elf_too_many_sections;
        elf_wrong_byte_order;
        elf_wrong_class;
        elf_wrong_machine;
        elf_wrong_osabi;
        elf_wrong_type;
        elf_wrong_version;
    }
};

/// `ubpf_test_custom_local_function_stack_size_unaligned.cc` of
/// `3rd/ubpf/custom_tests/srcs`, `custom_local_function_stack_size_unaligned`:
/// the empty program under a `stack_usage_calculator` that answers 17 bytes,
/// a size off the 16-byte alignment of a frame. uBPF ends the load (`Failed
/// to load program: local function (at PC 0) has improperly sized stack use
/// (17)`, `ubpf_calculate_stack_usage_for_local_func`).
const _: () = {
    #[inline(never)]
    fn custom_local_function_stack_size_unaligned() -> u64 {
        ended()
    }

    breaks!(custom_local_function_stack_size_unaligned => [EBPF]);
};

/// `lib/test_bpf.c:8237` to `:8551`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `BPF_LDX_MEM`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:8237`, "BPF_LDX_MEM | BPF_B, base" (`{ { 0, 0 } }`): the kernel and uBPF
///   load it.
/// - `:8257`, "BPF_LDX_MEM | BPF_B, MSB set" (`{ { 0, 0 } }`): the kernel and
///   uBPF load it.
/// - `:8326`, "BPF_LDX_MEM | BPF_H, base" (`{ { 0, 0 } }`): the kernel and uBPF
///   load it.
/// - `:8346`, "BPF_LDX_MEM | BPF_H, MSB set" (`{ { 0, 0 } }`): the kernel and
///   uBPF load it.
/// - `:8431`, "BPF_LDX_MEM | BPF_W, base" (`{ { 0, 0 } }`): the kernel and uBPF
///   load it.
/// - `:8451`, "BPF_LDX_MEM | BPF_W, MSB set" (`{ { 0, 0 } }`): the kernel and
///   uBPF load it.
/// - `:8536`, "BPF_LDX_MEM | BPF_DW, base" (`{ { 0, 0 } }`): the kernel and
///   uBPF load it.
/// - `:8551`, "BPF_LDX_MEM | BPF_DW, MSB set" (`{ { 0, 0 } }`): the kernel and
///   uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn bpf_ldx_mem_bpf_b_base(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x102030405060708;
        let r2: u64 = 8;
        store64(r10, -8, r1);
        let mut r0 = load8(r10, -8);
        'insn8: {
            if r0 != r2 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_b_msb_set(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x8182838485868788;
        let r2: u64 = 136;
        store64(r10, -8, r1);
        let mut r0 = load8(r10, -8);
        'insn8: {
            if r0 != r2 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_base(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x102030405060708;
        let r2: u64 = 1800;
        store64(r10, -8, r1);
        let mut r0 = load16(r10, -8);
        'insn8: {
            if r0 != r2 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_msb_set(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x8182838485868788;
        let r2: u64 = 34696;
        store64(r10, -8, r1);
        let mut r0 = load16(r10, -8);
        'insn8: {
            if r0 != r2 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_base(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x102030405060708;
        let r2: u64 = 0x5060708;
        store64(r10, -8, r1);
        let mut r0 = load32(r10, -8);
        'insn8: {
            if r0 != r2 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_msb_set(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x8182838485868788;
        let r2: u64 = 0x85868788;
        store64(r10, -8, r1);
        let mut r0 = load32(r10, -8);
        'insn8: {
            if r0 != r2 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_base(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x102030405060708;
        store64(r10, -8, r1);
        let mut r0 = load64(r10, -8);
        'insn6: {
            if r0 != r1 {
                break 'insn6;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_msb_set(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x8182838485868788;
        store64(r10, -8, r1);
        let mut r0 = load64(r10, -8);
        'insn6: {
            if r0 != r1 {
                break 'insn6;
            }
            r0 = 0;
        }
        r0
    }

    holds!(
        bpf_ldx_mem_bpf_b_base,
        bpf_ldx_mem_bpf_b_msb_set,
        bpf_ldx_mem_bpf_h_base,
        bpf_ldx_mem_bpf_h_msb_set,
        bpf_ldx_mem_bpf_w_base,
        bpf_ldx_mem_bpf_w_msb_set,
        bpf_ldx_mem_bpf_dw_base,
        bpf_ldx_mem_bpf_dw_msb_set,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:11961`, the `INTERNAL` program of `tests[]` whose
/// description opens with `LDX_MEM_B`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:11961`, "LDX_MEM_B: operand register aliasing" (`{ { 0, 123 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn ldx_mem_b_operand_register_aliasing(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store8(r10, -8, 123);
        let r0 = r10;
        let r0 = load8(r0, -8);
        r0
    }

    holds!(ldx_mem_b_operand_register_aliasing => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:11974`, the `INTERNAL` program of `tests[]` whose
/// description opens with `LDX_MEM_H`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:11974`, "LDX_MEM_H: operand register aliasing" (`{ { 0, 12345 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn ldx_mem_h_operand_register_aliasing(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store16(r10, -8, 12345);
        let r0 = r10;
        let r0 = load16(r0, -8);
        r0
    }

    holds!(ldx_mem_h_operand_register_aliasing => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:11987`, the `INTERNAL` program of `tests[]` whose
/// description opens with `LDX_MEM_W`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:11987`, "LDX_MEM_W: operand register aliasing" (`{ { 0, 0x75bcd15 } }`):
///   the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn ldx_mem_w_operand_register_aliasing(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store32(r10, -8, 0x75bcd15);
        let r0 = r10;
        let r0 = load32(r0, -8);
        r0
    }

    holds!(ldx_mem_w_operand_register_aliasing => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12000`, the `INTERNAL` program of `tests[]` whose
/// description opens with `LDX_MEM_DW`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12000`, "LDX_MEM_DW: operand register aliasing" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn ldx_mem_dw_operand_register_aliasing(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x123456789abcdef;
        store64(r10, -8, r1);
        let r0 = r10;
        let r0 = load64(r0, -8);
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(ldx_mem_dw_operand_register_aliasing => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:8277` to `:8612`, the `INTERNAL` programs of `tests[]` that
/// store a byte, a half word, a word or a double word through `r1` and load it
/// back (`FLAG_LARGE_MEM`), which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled and runs with `r1`
/// addressing a buffer of the data size of its row:
///
/// - `:8277`, "BPF_LDX_MEM | BPF_B, negative offset" (`{ { 512, 0 } }`,
///   `FLAG_LARGE_MEM`): `r1 += 512` moves the context pointer, which the store
///   through it ends (`dereference of modified ctx ptr R1 off=512 disallowed`).
/// - `:8294`, "BPF_LDX_MEM | BPF_B, small positive offset" (`{ { 512, 0 } }`,
///   `FLAG_LARGE_MEM`): the store at `256` of the unmoved context lands past
///   the 192 bytes of `struct __sk_buff` or off the `cb[]` words
///   `sk_filter_is_valid_access` admits for a store (`invalid bpf_context
///   access off=256 size=1`).
/// - `:8310`, "BPF_LDX_MEM | BPF_B, large positive offset" (`{ { 4112, 0 } }`,
///   `FLAG_LARGE_MEM`): the store at `4096` of the unmoved context lands past
///   the 192 bytes of `struct __sk_buff` or off the `cb[]` words
///   `sk_filter_is_valid_access` admits for a store (`invalid bpf_context
///   access off=4096 size=1`).
/// - `:8366`, "BPF_LDX_MEM | BPF_H, negative offset" (`{ { 512, 0 } }`,
///   `FLAG_LARGE_MEM`): `r1 += 512` moves the context pointer, which the store
///   through it ends (`dereference of modified ctx ptr R1 off=512 disallowed`).
/// - `:8383`, "BPF_LDX_MEM | BPF_H, small positive offset" (`{ { 512, 0 } }`,
///   `FLAG_LARGE_MEM`): the store at `256` of the unmoved context lands past
///   the 192 bytes of `struct __sk_buff` or off the `cb[]` words
///   `sk_filter_is_valid_access` admits for a store (`invalid bpf_context
///   access off=256 size=2`).
/// - `:8399`, "BPF_LDX_MEM | BPF_H, large positive offset" (`{ { 8208, 0 } }`,
///   `FLAG_LARGE_MEM`): the store at `8192` of the unmoved context lands past
///   the 192 bytes of `struct __sk_buff` or off the `cb[]` words
///   `sk_filter_is_valid_access` admits for a store (`invalid bpf_context
///   access off=8192 size=2`).
/// - `:8415`, "BPF_LDX_MEM | BPF_H, unaligned positive offset" (`{ { 32, 0 }
///   }`, `FLAG_LARGE_MEM`): the store at `13` of the unmoved context lands past
///   the 192 bytes of `struct __sk_buff` or off the `cb[]` words
///   `sk_filter_is_valid_access` admits for a store (`invalid bpf_context
///   access off=13 size=2`).
/// - `:8471`, "BPF_LDX_MEM | BPF_W, negative offset" (`{ { 512, 0 } }`,
///   `FLAG_LARGE_MEM`): `r1 += 512` moves the context pointer, which the store
///   through it ends (`dereference of modified ctx ptr R1 off=512 disallowed`).
/// - `:8488`, "BPF_LDX_MEM | BPF_W, small positive offset" (`{ { 512, 0 } }`,
///   `FLAG_LARGE_MEM`): the store at `256` of the unmoved context lands past
///   the 192 bytes of `struct __sk_buff` or off the `cb[]` words
///   `sk_filter_is_valid_access` admits for a store (`invalid bpf_context
///   access off=256 size=4`).
/// - `:8504`, "BPF_LDX_MEM | BPF_W, large positive offset" (`{ { 16400, 0 } }`,
///   `FLAG_LARGE_MEM`): the store at `16384` of the unmoved context lands past
///   the 192 bytes of `struct __sk_buff` or off the `cb[]` words
///   `sk_filter_is_valid_access` admits for a store (`invalid bpf_context
///   access off=16384 size=4`).
/// - `:8520`, "BPF_LDX_MEM | BPF_W, unaligned positive offset" (`{ { 32, 0 }
///   }`, `FLAG_LARGE_MEM`): the store at `13` of the unmoved context lands past
///   the 192 bytes of `struct __sk_buff` or off the `cb[]` words
///   `sk_filter_is_valid_access` admits for a store (`invalid bpf_context
///   access off=13 size=4`).
/// - `:8566`, "BPF_LDX_MEM | BPF_DW, negative offset" (`{ { 512, 0 } }`,
///   `FLAG_LARGE_MEM`): `r1 += 512` moves the context pointer, which the store
///   through it ends (`dereference of modified ctx ptr R1 off=512 disallowed`).
/// - `:8582`, "BPF_LDX_MEM | BPF_DW, small positive offset" (`{ { 512, 0 } }`,
///   `FLAG_LARGE_MEM`): the store at `256` of the unmoved context lands past
///   the 192 bytes of `struct __sk_buff` or off the `cb[]` words
///   `sk_filter_is_valid_access` admits for a store (`invalid bpf_context
///   access off=256 size=8`).
/// - `:8597`, "BPF_LDX_MEM | BPF_DW, large positive offset" (`{ { 32768, 0 }
///   }`, `FLAG_LARGE_MEM`): the store at `32760` of the unmoved context lands
///   past the 192 bytes of `struct __sk_buff` or off the `cb[]` words
///   `sk_filter_is_valid_access` admits for a store (`invalid bpf_context
///   access off=32760 size=8`).
/// - `:8612`, "BPF_LDX_MEM | BPF_DW, unaligned positive offset" (`{ { 32, 0 }
///   }`, `FLAG_LARGE_MEM`): the store at `13` of the unmoved context lands past
///   the 192 bytes of `struct __sk_buff` or off the `cb[]` words
///   `sk_filter_is_valid_access` admits for a store (`invalid bpf_context
///   access off=13 size=8`).
///
/// The uBPF reading takes the buffer of the row as `mem`, the bytes uBPF hands
/// `r1`, every access landing inside them: uBPF loads each program. The kernel
/// reading takes the socket filter context in `r1`, whose store the kernel ends
/// for each program: the kernel reading spells the store through the moved
/// context, and reads a store at a constant offset of the unmoved context as
/// [`ended`].
const _: () = {
    #[inline(never)]
    fn bpf_ldx_mem_bpf_b_negative_offset(mem: &mut [u8; 512]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 136;
        let r1 = r1.wrapping_add(512);
        store8(r1, -256, r2);
        let mut r0 = load8(r1, -256);
        'insn9: {
            if r0 != r3 {
                break 'insn9;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_b_negative_offset_kernel(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_mut(context).cast::<u8>();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 136;
        let r1 = r1.wrapping_add(512);
        store8(r1, -256, r2);
        let mut r0 = load8(r1, -256);
        'insn9: {
            if r0 != r3 {
                break 'insn9;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_b_small_positive_offset(mem: &mut [u8; 512]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 136;
        store8(r1, 256, r2);
        let mut r0 = load8(r1, 256);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_b_small_positive_offset_kernel(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r1 = core::ptr::from_mut(context).cast::<u8>();
        let _r2: u64 = 0x8182838485868788;
        let _r3: u64 = 136;
        ended()
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_b_large_positive_offset(mem: &mut [u8; 4112]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 136;
        store8(r1, 4096, r2);
        let mut r0 = load8(r1, 4096);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_b_large_positive_offset_kernel(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r1 = core::ptr::from_mut(context).cast::<u8>();
        let _r2: u64 = 0x8182838485868788;
        let _r3: u64 = 136;
        ended()
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_negative_offset(mem: &mut [u8; 512]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 34696;
        let r1 = r1.wrapping_add(512);
        store16(r1, -256, r2);
        let mut r0 = load16(r1, -256);
        'insn9: {
            if r0 != r3 {
                break 'insn9;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_negative_offset_kernel(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_mut(context).cast::<u8>();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 34696;
        let r1 = r1.wrapping_add(512);
        store16(r1, -256, r2);
        let mut r0 = load16(r1, -256);
        'insn9: {
            if r0 != r3 {
                break 'insn9;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_small_positive_offset(mem: &mut [u8; 512]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 34696;
        store16(r1, 256, r2);
        let mut r0 = load16(r1, 256);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_small_positive_offset_kernel(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r1 = core::ptr::from_mut(context).cast::<u8>();
        let _r2: u64 = 0x8182838485868788;
        let _r3: u64 = 34696;
        ended()
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_large_positive_offset(mem: &mut [u8; 8208]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 34696;
        store16(r1, 8192, r2);
        let mut r0 = load16(r1, 8192);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_large_positive_offset_kernel(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r1 = core::ptr::from_mut(context).cast::<u8>();
        let _r2: u64 = 0x8182838485868788;
        let _r3: u64 = 34696;
        ended()
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_unaligned_positive_offset(mem: &mut [u8; 32]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 34696;
        store16(r1, 13, r2);
        let mut r0 = load16(r1, 13);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_unaligned_positive_offset_kernel(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r1 = core::ptr::from_mut(context).cast::<u8>();
        let _r2: u64 = 0x8182838485868788;
        let _r3: u64 = 34696;
        ended()
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_negative_offset(mem: &mut [u8; 512]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 0x85868788;
        let r1 = r1.wrapping_add(512);
        store32(r1, -256, r2);
        let mut r0 = load32(r1, -256);
        'insn9: {
            if r0 != r3 {
                break 'insn9;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_negative_offset_kernel(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_mut(context).cast::<u8>();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 0x85868788;
        let r1 = r1.wrapping_add(512);
        store32(r1, -256, r2);
        let mut r0 = load32(r1, -256);
        'insn9: {
            if r0 != r3 {
                break 'insn9;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_small_positive_offset(mem: &mut [u8; 512]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 0x85868788;
        store32(r1, 256, r2);
        let mut r0 = load32(r1, 256);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_small_positive_offset_kernel(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r1 = core::ptr::from_mut(context).cast::<u8>();
        let _r2: u64 = 0x8182838485868788;
        let _r3: u64 = 0x85868788;
        ended()
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_large_positive_offset(mem: &mut [u8; 16400]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 0x85868788;
        store32(r1, 16384, r2);
        let mut r0 = load32(r1, 16384);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_large_positive_offset_kernel(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r1 = core::ptr::from_mut(context).cast::<u8>();
        let _r2: u64 = 0x8182838485868788;
        let _r3: u64 = 0x85868788;
        ended()
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_unaligned_positive_offset(mem: &mut [u8; 32]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 0x85868788;
        store32(r1, 13, r2);
        let mut r0 = load32(r1, 13);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_unaligned_positive_offset_kernel(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r1 = core::ptr::from_mut(context).cast::<u8>();
        let _r2: u64 = 0x8182838485868788;
        let _r3: u64 = 0x85868788;
        ended()
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_negative_offset(mem: &mut [u8; 512]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r1 = r1.wrapping_add(512);
        store64(r1, -256, r2);
        let mut r0 = load64(r1, -256);
        'insn7: {
            if r0 != r2 {
                break 'insn7;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_negative_offset_kernel(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = core::ptr::from_mut(context).cast::<u8>();
        let r2: u64 = 0x8182838485868788;
        let r1 = r1.wrapping_add(512);
        store64(r1, -256, r2);
        let mut r0 = load64(r1, -256);
        'insn7: {
            if r0 != r2 {
                break 'insn7;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_small_positive_offset(mem: &mut [u8; 512]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        store64(r1, 256, r2);
        let mut r0 = load64(r1, 256);
        'insn6: {
            if r0 != r2 {
                break 'insn6;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_small_positive_offset_kernel(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r1 = core::ptr::from_mut(context).cast::<u8>();
        let _r2: u64 = 0x8182838485868788;
        ended()
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_large_positive_offset(mem: &mut [u8; 32768]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        store64(r1, 32760, r2);
        let mut r0 = load64(r1, 32760);
        'insn6: {
            if r0 != r2 {
                break 'insn6;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_large_positive_offset_kernel(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r1 = core::ptr::from_mut(context).cast::<u8>();
        let _r2: u64 = 0x8182838485868788;
        ended()
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_unaligned_positive_offset(mem: &mut [u8; 32]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        store64(r1, 13, r2);
        let mut r0 = load64(r1, 13);
        'insn6: {
            if r0 != r2 {
                break 'insn6;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_unaligned_positive_offset_kernel(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r1 = core::ptr::from_mut(context).cast::<u8>();
        let _r2: u64 = 0x8182838485868788;
        ended()
    }

    holds!(
        bpf_ldx_mem_bpf_b_negative_offset,
        bpf_ldx_mem_bpf_b_small_positive_offset,
        bpf_ldx_mem_bpf_b_large_positive_offset,
        bpf_ldx_mem_bpf_h_negative_offset,
        bpf_ldx_mem_bpf_h_small_positive_offset,
        bpf_ldx_mem_bpf_h_large_positive_offset,
        bpf_ldx_mem_bpf_h_unaligned_positive_offset,
        bpf_ldx_mem_bpf_w_negative_offset,
        bpf_ldx_mem_bpf_w_small_positive_offset,
        bpf_ldx_mem_bpf_w_large_positive_offset,
        bpf_ldx_mem_bpf_w_unaligned_positive_offset,
        bpf_ldx_mem_bpf_dw_negative_offset,
        bpf_ldx_mem_bpf_dw_small_positive_offset,
        bpf_ldx_mem_bpf_dw_large_positive_offset,
        bpf_ldx_mem_bpf_dw_unaligned_positive_offset,
        => [EBPF]
    );
    breaks!(
        bpf_ldx_mem_bpf_b_negative_offset_kernel,
        bpf_ldx_mem_bpf_b_small_positive_offset_kernel,
        bpf_ldx_mem_bpf_b_large_positive_offset_kernel,
        bpf_ldx_mem_bpf_h_negative_offset_kernel,
        bpf_ldx_mem_bpf_h_small_positive_offset_kernel,
        bpf_ldx_mem_bpf_h_large_positive_offset_kernel,
        bpf_ldx_mem_bpf_h_unaligned_positive_offset_kernel,
        bpf_ldx_mem_bpf_w_negative_offset_kernel,
        bpf_ldx_mem_bpf_w_small_positive_offset_kernel,
        bpf_ldx_mem_bpf_w_large_positive_offset_kernel,
        bpf_ldx_mem_bpf_w_unaligned_positive_offset_kernel,
        bpf_ldx_mem_bpf_dw_negative_offset_kernel,
        bpf_ldx_mem_bpf_dw_small_positive_offset_kernel,
        bpf_ldx_mem_bpf_dw_large_positive_offset_kernel,
        bpf_ldx_mem_bpf_dw_unaligned_positive_offset_kernel,
        => [LinuxSafe, XDP]
    );
};
