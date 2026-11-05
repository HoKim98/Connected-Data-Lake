use core::{
    polyasm::ebpf::{execute_with, instruction},
    ptr,
};

use super::*;

/// Scalar and nullable-memory operations from progs/raw_tp_null_fail.c.
/// Two scalar inputs are compared with 1. The encoded address accesses keep
/// all 64 input bits and read four bytes, with a zero branch in the generate
/// case. Raw-pointer inputs perform an eight-byte or four-byte read; the
/// checked optional reference performs its four-byte read in the Some branch.
/// Every completed path returns 0.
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
        const PROGRAM: [u64; 5] = [
            instruction(0xbf, 1, 0, 0, 0),
            instruction(0x15, 1, 0, 1, 0),
            instruction(0x61, 1, 1, 0, 0),
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute_with::<0, 5, 0>(&PROGRAM, info, &[])
    }

    #[inline(never)]
    fn test_tp_btf_signal_deliver_info_no_deref(info: u64) -> u64 {
        const PROGRAM: [u64; 4] = [
            instruction(0xbf, 1, 0, 0, 0),
            instruction(0x61, 1, 1, 0, 0),
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute_with::<0, 4, 0>(&PROGRAM, info, &[])
    }

    #[inline(never)]
    fn test_raw_tp_null_sched_process_wait_arg_1(pid: *const u8) -> u64 {
        let r1 = pid;
        let _r1 = load32(r1, 0);
        0
    }

    #[inline(never)]
    fn test_raw_tp_null_sched_process_wait_arg_1_checked(
        pid: Option<&u32>,
    ) -> u64 {
        if let Some(pid) = pid {
            let r1 = ptr::from_ref(pid).cast::<u8>();
            let _r1 = load32(r1, 0);
        }
        0
    }

    holds!(
        test_raw_tp_signal_generate_info_scalar,
        test_tp_btf_signal_generate_info_scalar,
        test_raw_tp_null_sched_process_wait_arg_1_checked => [LinuxSafe, XDP]
    );
    breaks!(
        test_raw_tp_null_sched_pi_setprio_arg_2,
        test_tp_btf_signal_generate_info_no_deref,
        test_tp_btf_signal_deliver_info_no_deref,
        test_raw_tp_null_sched_process_wait_arg_1     => [LinuxSafe, XDP]
    );
};
