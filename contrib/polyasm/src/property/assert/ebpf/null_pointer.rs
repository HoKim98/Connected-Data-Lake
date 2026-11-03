use core::{mem::MaybeUninit, ptr};

use super::*;

/// `progs/raw_tp_null_fail.c:9` to `:79`, the arguments of tracepoints: the
/// first argument of `bpf_testmod_test_raw_tp_null_tp` and the second of
/// `sched_pi_setprio` (`pi_task`), both nullable, loaded through with no
/// null check; `info`, the second argument of `signal_generate`, compared
/// with 1 in a `raw_tp` and a `tp_btf` program, and loaded through past `if
/// r1 == 0`, as is the second argument of `signal_deliver` with no check,
/// the kernel typing both as scalars; and the nullable first argument of
/// `sched_process_wait` loaded through with no null check and past one.
/// `__failure __msg("R1 invalid mem access 'trusted_ptr_or_null_'")`
/// (twice), `__success` (twice), `__failure __msg("R1 invalid mem access
/// 'scalar'")` (twice), `__failure __msg("R1 invalid mem access
/// 'trusted_ptr_or_null_'")` and `__success`: the kernel loads the third,
/// the fourth and the eighth program and ends the other five.
const _: () = {
    #[inline(never)]
    fn test_raw_tp_null_sched_pi_setprio_arg_2(pi_task: *const u8) -> u64 {
        let r1 = pi_task;
        let _r1 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn test_raw_tp_signal_generate_info_scalar(info: u64) -> u64 {
        let r1 = info;
        'l2: {
            if r1 != 1 {
                break 'l2;
            }
        }
        0
    }

    #[inline(never)]
    fn test_tp_btf_signal_generate_info_scalar(info: u64) -> u64 {
        let r1 = info;
        'l2: {
            if r1 != 1 {
                break 'l2;
            }
        }
        0
    }

    #[inline(never)]
    fn test_tp_btf_signal_generate_info_no_deref(info: u64) -> u64 {
        let r1 = info;
        if r1 != 0 {
            let _r1 = ended();
        }
        0
    }

    #[inline(never)]
    fn test_tp_btf_signal_deliver_info_no_deref(info: u64) -> u64 {
        let _r1 = info;
        ended()
    }

    #[inline(never)]
    fn test_raw_tp_null_sched_process_wait_arg_1(pid: *const u8) -> u64 {
        let r1 = pid;
        let _r1 = load32(r1, 0);
        0
    }

    holds!(
        test_raw_tp_signal_generate_info_scalar,
        test_tp_btf_signal_generate_info_scalar     => [LinuxSafe, XDP]
    );
    breaks!(
        test_raw_tp_null_sched_pi_setprio_arg_2,
        test_tp_btf_signal_generate_info_no_deref,
        test_tp_btf_signal_deliver_info_no_deref,
        test_raw_tp_null_sched_process_wait_arg_1     => [LinuxSafe, XDP]
    );
};
