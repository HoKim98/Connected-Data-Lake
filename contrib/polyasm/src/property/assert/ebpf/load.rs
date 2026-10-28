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
//! - `prog_tests/token.c`: `prog_token` (`userns_prog_load`, its four loads).
//! - `prog_tests/unpriv_bpf_disabled.c`: `unpriv_bpf_disabled_negative`.
//! - `prog_tests/signed_loader.c`: `signed_no_fd_array` (`signed`, `tampered`),
//!   `signed_map_by_fd_rejected`, `signed_sparse_fd_array_rejected`,
//!   `signed_module_kfunc_rejected`.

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
    fn obj_name_check_bpf_prog_name_0() -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn obj_name_check_bpf_prog_name_1() -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn obj_name_check_bpf_prog_name_2() -> u64 {
        ended()
    }

    #[inline(never)]
    fn obj_name_check_bpf_prog_name_3() -> u64 {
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
    fn bpf_attr_size_prog_info_tail_zero() -> u64 {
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
    macro moves($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                rept!([0 1 1 1 1 1 1 1 1 1 1 1] let _r0: u64 = 0;);
                let r0: u64 = 0;
                r0
            }
        )+

        holds!($($name),+ => [LinuxSafe, XDP]);
    }

    moves!(signal_pending_socket_filter, signal_pending_flow_dissector);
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
    fn log_buf_bpf_prog_load_log_buf_good_fd1() -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn log_buf_bpf_prog_load_log_buf_good_fd2() -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn log_buf_bpf_prog_load_log_buf_bad_fd() -> u64 {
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
        context: *const u8,
        a: &mut [u8; 16],
    ) -> u64 {
        store32(a.as_mut_ptr(), 0, address(context));
        load32(a.as_ptr(), 4)
    }

    #[inline(never)]
    fn log_buf_obj_load_log_buf_bad_prog(a: &[u8; 16]) -> u64 {
        load32(a.as_ptr(), OFF * 4)
    }

    holds!(log_buf_obj_load_log_buf_good_prog => [LinuxSafe, XDP]);
    breaks!(log_buf_obj_load_log_buf_bad_prog => [LinuxSafe, XDP]);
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
    fn token_prog_token_token() -> u64 {
        let _r0 = bpf_jiffies64();
        let _r0 = bpf_get_current_task();
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn token_prog_token_no_token_caps() -> u64 {
        ended()
    }

    #[inline(never)]
    fn token_prog_token_no_caps_token() -> u64 {
        ended()
    }

    #[inline(never)]
    fn token_prog_token_no_caps_no_token() -> u64 {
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
    fn unpriv_bpf_disabled_unpriv_bpf_disabled_negative() -> u64 {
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
    fn signed_loader_signed_no_fd_array_signed() -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn signed_loader_signed_no_fd_array_tampered() -> u64 {
        ended()
    }

    #[inline(never)]
    fn signed_loader_signed_map_by_fd_rejected() -> u64 {
        ended()
    }

    #[inline(never)]
    fn signed_loader_signed_sparse_fd_array_rejected() -> u64 {
        ended()
    }

    #[inline(never)]
    fn signed_loader_signed_module_kfunc_rejected() -> u64 {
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
