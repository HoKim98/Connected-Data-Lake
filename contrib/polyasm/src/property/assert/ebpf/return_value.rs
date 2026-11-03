//! Return values: the range a program type admits for `r0` at the exit of
//! the main program, the scalars, pointers and unknown values the kernel
//! ends there, and the range of the argument of `bpf_set_retval`, kept
//! through state pruning.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_cgroup_inv_retcode.c`: `with_invalid_return_code_test1` to
//!   `with_invalid_return_code_test7`.
//! - `progs/verifier_netfilter_retcode.c`: `with_invalid_return_code_test1`,
//!   `with_valid_return_code_test2`, `with_valid_return_code_test3`,
//!   `with_invalid_return_code_test4`.
//! - `progs/verifier_set_retval.c`: `lsm_cgroup_set_retval_zero_valid`,
//!   `lsm_cgroup_set_retval_negative_valid`,
//!   `lsm_cgroup_set_retval_negative_invalid`,
//!   `lsm_cgroup_set_retval_positive_invalid`, `cgroup_dev_set_retval_0`,
//!   `cgroup_dev_set_retval_neg_maxerrno`, `cgroup_dev_set_retval_1`,
//!   `cgroup_dev_set_retval_neg_4096`, `cgroup_dev_set_retval_pruning_bypass`.
//! - `progs/lsm_cgroup_nonvoid.c`, with the verdict `prog_tests/lsm_cgroup.c`
//!   states on its `__open_and_load`: `nonvoid_socket_clone`.
//!
//! A `cgroup/sock`, `cgroup/dev`, `lsm_cgroup` and `netfilter` program
//! returns 0 or 1. The context of a `cgroup/sock` program is the 80 bytes of
//! `struct bpf_sock` (`bound_dev_if` 0, `family` 4), and the context of a
//! `netfilter` program the 16 bytes of `struct bpf_nf_ctx` (`state` 0).

use core::convert::identity;

use super::*;

/// `progs/verifier_cgroup_inv_retcode.c:8` to `:87`, "bpf_exit with invalid
/// return code. test1" to "test7": a `cgroup/sock` program returns the
/// 4-byte `bound_dev_if`, that value `& 1`, that value `& 3`, 1, 2, the
/// context pointer, and the product of `bound_dev_if` and `family`.
/// `__failure __msg("smin=0 smax=4294967295 should have been in [0, 1]")`,
/// `__success`, `__failure __msg("smin=0 smax=3 should have been in [0,
/// 1]")`, `__success`, `__failure __msg("smin=2 smax=2 should have been in
/// [0, 1]")`, `__failure __msg("R0 is not a known value (ctx)")` and
/// `__failure __msg("R0 has unknown scalar value should have been in [0,
/// 1]")`: the kernel loads test2 and test4 and ends the load of the other
/// five.
const _: () = {
    #[inline(never)]
    fn with_invalid_return_code_test1(
        context: &BpfSock<
            BPF_PROG_TYPE_CGROUP_SOCK,
            BPF_CGROUP_INET_SOCK_CREATE,
        >,
    ) -> u64 {
        let r0 = load32(core::ptr::from_ref(context).cast::<u8>(), 0);
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn with_invalid_return_code_test2(
        context: &BpfSock<
            BPF_PROG_TYPE_CGROUP_SOCK,
            BPF_CGROUP_INET_SOCK_CREATE,
        >,
    ) -> u64 {
        let mut r0 = load32(core::ptr::from_ref(context).cast::<u8>(), 0);
        r0 &= 1;
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn with_invalid_return_code_test3(
        context: &BpfSock<
            BPF_PROG_TYPE_CGROUP_SOCK,
            BPF_CGROUP_INET_SOCK_CREATE,
        >,
    ) -> u64 {
        let mut r0 = load32(core::ptr::from_ref(context).cast::<u8>(), 0);
        r0 &= 3;
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn with_invalid_return_code_test4(
        _context: &BpfSock<
            BPF_PROG_TYPE_CGROUP_SOCK,
            BPF_CGROUP_INET_SOCK_CREATE,
        >,
    ) -> u64 {
        let r0: u64 = 1;
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn with_invalid_return_code_test5(
        _context: &BpfSock<
            BPF_PROG_TYPE_CGROUP_SOCK,
            BPF_CGROUP_INET_SOCK_CREATE,
        >,
    ) -> u64 {
        let r0: u64 = 2;
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn with_invalid_return_code_test6(
        context: &BpfSock<
            BPF_PROG_TYPE_CGROUP_SOCK,
            BPF_CGROUP_INET_SOCK_CREATE,
        >,
    ) -> u64 {
        let r0 = address(core::ptr::from_ref(context).cast::<u8>());
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn with_invalid_return_code_test7(
        context: &BpfSock<
            BPF_PROG_TYPE_CGROUP_SOCK,
            BPF_CGROUP_INET_SOCK_CREATE,
        >,
    ) -> u64 {
        let mut r0 = load32(core::ptr::from_ref(context).cast::<u8>(), 0);
        let r2 = load32(core::ptr::from_ref(context).cast::<u8>(), 4);
        r0 = r0.wrapping_mul(r2);
        bounded(r0, 0, 1)
    }

    holds!(
        with_invalid_return_code_test2,
        with_invalid_return_code_test4,
        => [LinuxSafe, XDP]
    );
    breaks!(
        with_invalid_return_code_test1,
        with_invalid_return_code_test3,
        with_invalid_return_code_test5,
        with_invalid_return_code_test6,
        with_invalid_return_code_test7,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_netfilter_retcode.c:7` to `:49`, "bpf_exit with invalid
/// return code. test1", "bpf_exit with valid return code. test2", "...
/// test3" and "bpf_exit with invalid return code. test4": a `netfilter`
/// program returns the 8-byte `state` pointer of its context, 0, 1 and 2.
/// `__failure __msg("R0 is not a known value")`, `__success` (twice) and
/// `__failure __msg("R0 has smin=2 smax=2 should have been in [0, 1]")`: the
/// kernel loads test2 and test3 and ends the load of test1 and test4.
const _: () = {
    #[inline(never)]
    fn with_invalid_return_code_test1(
        context: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
    ) -> u64 {
        let r0 = load64(core::ptr::from_ref(context).cast::<u8>(), 0);
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn with_valid_return_code_test2(
        _context: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn with_valid_return_code_test3(
        _context: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
    ) -> u64 {
        let r0: u64 = 1;
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn with_invalid_return_code_test4(
        _context: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
    ) -> u64 {
        let r0: u64 = 2;
        bounded(r0, 0, 1)
    }

    holds!(
        with_valid_return_code_test2,
        with_valid_return_code_test3,
        => [LinuxSafe, XDP]
    );
    breaks!(
        with_invalid_return_code_test1,
        with_invalid_return_code_test4,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_set_retval.c:8` to `:78`, the argument of
/// `bpf_set_retval` in an `lsm_cgroup/socket_create` program ("lsm_cgroup
/// bpf_set_retval success", "... valid errno", "... invalid negative
/// value", "... invalid positive value"), which returns 0, and in a
/// `cgroup/dev` program ("cgroup_device bpf_set_retval success", "... valid
/// errno", "... invalid positive value", "... invalid negative value"),
/// which returns 1: the arguments 0, -12, -4096 and 1, and 0, -4095, 1 and
/// -4096. `__success` (twice), `__failure __msg("should have been in
/// [-4095, 0]")` (twice), `__success` (twice) and `__failure
/// __msg("should have been in [-4095, 0]")` (twice): the kernel loads the
/// four programs whose argument lies in `[-4095, 0]` and ends the load of
/// the other four.
const _: () = {
    #[inline(never)]
    fn lsm_cgroup_set_retval_zero_valid(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_CGROUP,
            lsm::SocketCreate,
        >,
    ) -> u64 {
        let r1: u64 = 0;
        bpf_set_retval(
            i64::from(low32(bounded32(r1, -4095, 0)).cast_signed())
                .cast_unsigned(),
        );
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn lsm_cgroup_set_retval_negative_valid(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_CGROUP,
            lsm::SocketCreate,
        >,
    ) -> u64 {
        let r1: u64 = (-12_i64).cast_unsigned();
        bpf_set_retval(
            i64::from(low32(bounded32(r1, -4095, 0)).cast_signed())
                .cast_unsigned(),
        );
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn lsm_cgroup_set_retval_negative_invalid(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_CGROUP,
            lsm::SocketCreate,
        >,
    ) -> u64 {
        let r1: u64 = (-4096_i64).cast_unsigned();
        bpf_set_retval(
            i64::from(low32(bounded32(r1, -4095, 0)).cast_signed())
                .cast_unsigned(),
        );
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn lsm_cgroup_set_retval_positive_invalid(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_CGROUP,
            lsm::SocketCreate,
        >,
    ) -> u64 {
        let r1: u64 = 1;
        bpf_set_retval(
            i64::from(low32(bounded32(r1, -4095, 0)).cast_signed())
                .cast_unsigned(),
        );
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn cgroup_dev_set_retval_0(
        _context: &BpfCgroupDevCtx<
            BPF_PROG_TYPE_CGROUP_DEVICE,
            BPF_CGROUP_DEVICE,
        >,
    ) -> u64 {
        let r1: u64 = 0;
        bpf_set_retval(
            i64::from(low32(bounded32(r1, -4095, 0)).cast_signed())
                .cast_unsigned(),
        );
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn cgroup_dev_set_retval_neg_maxerrno(
        _context: &BpfCgroupDevCtx<
            BPF_PROG_TYPE_CGROUP_DEVICE,
            BPF_CGROUP_DEVICE,
        >,
    ) -> u64 {
        let r1: u64 = (-4095_i64).cast_unsigned();
        bpf_set_retval(
            i64::from(low32(bounded32(r1, -4095, 0)).cast_signed())
                .cast_unsigned(),
        );
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn cgroup_dev_set_retval_1(
        _context: &BpfCgroupDevCtx<
            BPF_PROG_TYPE_CGROUP_DEVICE,
            BPF_CGROUP_DEVICE,
        >,
    ) -> u64 {
        let r1: u64 = 1;
        bpf_set_retval(
            i64::from(low32(bounded32(r1, -4095, 0)).cast_signed())
                .cast_unsigned(),
        );
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn cgroup_dev_set_retval_neg_4096(
        _context: &BpfCgroupDevCtx<
            BPF_PROG_TYPE_CGROUP_DEVICE,
            BPF_CGROUP_DEVICE,
        >,
    ) -> u64 {
        let r1: u64 = (-4096_i64).cast_unsigned();
        bpf_set_retval(
            i64::from(low32(bounded32(r1, -4095, 0)).cast_signed())
                .cast_unsigned(),
        );
        bounded(1, 0, 1)
    }

    holds!(
        lsm_cgroup_set_retval_zero_valid,
        lsm_cgroup_set_retval_negative_valid,
        cgroup_dev_set_retval_0,
        cgroup_dev_set_retval_neg_maxerrno,
        => [LinuxSafe, XDP]
    );
    breaks!(
        lsm_cgroup_set_retval_negative_invalid,
        lsm_cgroup_set_retval_positive_invalid,
        cgroup_dev_set_retval_1,
        cgroup_dev_set_retval_neg_4096,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_set_retval.c:80`, `cgroup_dev_set_retval_pruning_bypass`
/// ("bpf_set_retval bounds check survives state pruning"): a `cgroup/dev`
/// program takes `bpf_get_prandom_u32`; where it answers 0 the program
/// moves `r0` onto itself four times, and otherwise it takes
/// `bpf_get_prandom_u32` once more; `r0` goes to `bpf_set_retval` and the
/// program returns 1. `__failure __msg("should have been in [-4095, 0]")`:
/// the kernel ends the load on the second path.
const _: () = {
    #[inline(never)]
    fn cgroup_dev_set_retval_pruning_bypass(
        _context: &BpfCgroupDevCtx<
            BPF_PROG_TYPE_CGROUP_DEVICE,
            BPF_CGROUP_DEVICE,
        >,
        first: u64,
        second: u64,
    ) -> u64 {
        let mut r0 = first;
        if r0 != 0 {
            r0 = second;
        } else {
            r0 = identity(r0);
            r0 = identity(r0);
            r0 = identity(r0);
            r0 = identity(r0);
        }
        let r1 = r0;
        bpf_set_retval(
            i64::from(low32(bounded32(r1, -4095, 0)).cast_signed())
                .cast_unsigned(),
        );
        bounded(1, 0, 1)
    }

    breaks!(cgroup_dev_set_retval_pruning_bypass => [LinuxSafe, XDP]);
};

/// `progs/lsm_cgroup_nonvoid.c`, `nonvoid_socket_clone`: an
/// `lsm_cgroup/inet_csk_clone` program returns 0 from a hook that returns
/// `void`, whose programs the kernel bounds to return 1. "nonvoid" of
/// `prog_tests/lsm_cgroup.c` states
/// `ASSERT_NULL(lsm_cgroup_nonvoid__open_and_load(), "open succeeds")`: the
/// kernel ends the load at the exit.
const _: () = {
    #[inline(never)]
    fn nonvoid_socket_clone(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_CGROUP,
            lsm::InetCskClone,
        >,
        _newsk: *const u8,
        _req: *const u8,
    ) -> u64 {
        bounded(0, 1, 1)
    }

    breaks!(nonvoid_socket_clone => [LinuxSafe, XDP]);
};
