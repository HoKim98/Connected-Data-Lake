//! Sleepable programs: the programs loaded with `BPF_F_SLEEPABLE`, which
//! the kernel admits for the attach points that may sleep (`fentry`,
//! `fexit`, `fmod_ret`, `iter`, `lsm`, `uprobe` and the faultable
//! tracepoints) and ends for a tracepoint that runs where the task may not
//! fault.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/test_sleepable_tracepoints_fail.c`: `handle_sched_switch`.
//! - `verifier/sleepable.c`: "sleepable fentry accept", "sleepable fexit
//!   accept", "sleepable fmod_ret accept", "sleepable iter accept", "sleepable
//!   lsm accept", "sleepable uprobe accept", "sleepable raw tracepoint accept",
//!   "sleepable raw tracepoint reject non-faultable".
//!
//! A sleepable program attached to a tracepoint that runs where the task
//! may not fault (`Sleepable program cannot attach to non-faultable
//! tracepoint`) reads as [`ended`].

use super::*;

/// `verifier/sleepable.c:1` to `:104`: `r0 = 0; exit` loaded with
/// `BPF_F_SLEEPABLE` as an `fentry`, an `fexit` (both `BPF_TRACE_FENTRY` on
/// `bpf_fentry_test1`), an `fmod_ret`, an `iter/task`, an `lsm/bpf`, an
/// `uprobe` and a `raw_tp/sys_enter` program, and as a `raw_tp/sched_switch`
/// program. `.result = ACCEPT` seven times and `.result = REJECT`,
/// `.errstr = "Sleepable program cannot attach to non-faultable
/// tracepoint"`: the kernel loads the seven programs and ends the eighth.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro accept($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let r0: u64 = 0;
                r0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    accept!(
        sleepable_fentry_accept,
        sleepable_fexit_accept,
        sleepable_fmod_ret_accept,
        sleepable_iter_accept,
        sleepable_lsm_accept,
        sleepable_uprobe_accept,
        sleepable_raw_tracepoint_accept
    );

    #[inline(never)]
    fn sleepable_raw_tracepoint_reject_non_faultable() -> u64 {
        ended()
    }

    breaks!(sleepable_raw_tracepoint_reject_non_faultable => [LinuxSafe, XDP]);
};

/// `progs/test_sleepable_tracepoints_fail.c:12` to `:18`: `return 0` from a
/// `tp_btf.s/sched_switch` program. `__failure __msg("Sleepable program
/// cannot attach to non-faultable tracepoint")`: the kernel ends the
/// program.
const _: () = {
    #[inline(never)]
    fn handle_sched_switch() -> u64 {
        ended()
    }

    breaks!(handle_sched_switch => [LinuxSafe, XDP]);
};
