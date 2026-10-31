//! Initialization: the registers a program reads before it writes them,
//! the register numbers outside `r0` to `r10`, the `r0` an `exit` returns
//! on every path, and the frame bytes a privileged loader reads unwritten
//! at fixed and variable offsets or after a helper writes them.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_uninit.c`: `read_uninitialized_register`,
//!   `read_invalid_register`, `t_init_r0_before_exit`,
//!   `before_exit_in_all_branches`.
//! - `progs/uninit_stack.c`: `read_uninit_stack_fixed_off`,
//!   `read_uninit_stack_var_off`, `helper_uninit_to_misc` with its local
//!   function `dummy`.

use core::mem::MaybeUninit;

use super::*;

/// `progs/verifier_uninit.c:9` to `:36`, "read uninitialized register",
/// "read invalid register" and "program doesn't init R0 before exit": `r0 =
/// r2` reads the unwritten `r2`, a `mov` names register 15 (`BPF_MOV64_REG(
/// BPF_REG_0, -1)`), and `exit` follows `r2 = r1` with `r0` unwritten.
/// `__failure __msg("R2 !read_ok") __msg("R2 has never been initialized on
/// this path")`, `__msg("R15 is invalid")` and `__msg("R0 !read_ok")`, each
/// with `__failure_unpriv`: the kernel ends each load for both loaders.
///
/// The unprivileged loader reads as `read_uninitialized_register_unprivileged`,
/// `read_invalid_register_unprivileged` and
/// `t_init_r0_before_exit_unprivileged`: the kernel ends the loads for it.
const _: () = {
    #[inline(never)]
    fn read_uninitialized_register(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn read_uninitialized_register_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        ended()
    }

    #[inline(never)]
    fn read_invalid_register(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn read_invalid_register_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        ended()
    }

    #[inline(never)]
    fn t_init_r0_before_exit(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let _r2 = context;
        ended()
    }

    #[inline(never)]
    fn t_init_r0_before_exit_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = core::ptr::from_ref(context).cast::<u8>();
        let _r2 = context;
        ended()
    }

    breaks!(
        read_uninitialized_register,
        read_uninitialized_register_unprivileged,
        read_invalid_register,
        read_invalid_register_unprivileged,
        t_init_r0_before_exit,
        t_init_r0_before_exit_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_uninit.c:48`, `before_exit_in_all_branches` ("program
/// doesn't init R0 before exit in all branches"): `if r1 >= 0` on the
/// context pointer jumps straight to `exit` with `r0` unwritten, where the
/// other path writes `r0 = 1; r0 += 2`. `__failure __msg("R0 !read_ok")
/// __msg_unpriv("R1 pointer comparison")`: the kernel ends the load for
/// both loaders.
///
/// The unprivileged loader reads as `before_exit_in_all_branches_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    #[allow(unused_comparisons)]
    #[inline(never)]
    fn before_exit_in_all_branches(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r1 = address(context);
        if r1 >= 0 {
            return ended();
        }
        let mut r0: u64 = 1;
        r0 = r0.wrapping_add(2);
        r0
    }

    #[allow(unused_comparisons)]
    #[inline(never)]
    fn before_exit_in_all_branches_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r1 = address(context);
        if r1 >= 0 {
            return ended();
        }
        let mut r0: u64 = 1;
        r0 = r0.wrapping_add(2);
        r0
    }

    breaks!(
        before_exit_in_all_branches,
        before_exit_in_all_branches_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/uninit_stack.c:8`, `read_uninit_stack_fixed_off`: the context
/// pointer spilled at `r10 - 128` sets the frame at 128 bytes, then loads
/// of 1, 2, 4 and 8 unwritten bytes at `r10 - 8`, `- 11`, `- 13`, `- 15`,
/// `- 16`, `- 32` and `- 64`, and an 8-byte load over a 4-byte spill at
/// `r10 - 72`. `SEC("socket")` under the success the loader takes by default:
/// the kernel loads the program for the privileged loader the file runs under.
const _: () = {
    #[inline(never)]
    fn read_uninit_stack_fixed_off(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        let mut r0: u64 = 0;
        store64(r10, -128, address(context));
        let r1 = load8(r10, -8);
        r0 = r0.wrapping_add(r1);
        let _r1 = load8(r10, -11);
        let _r1 = load8(r10, -13);
        let _r1 = load8(r10, -15);
        let _r1 = load16(r10, -16);
        let _r1 = load32(r10, -32);
        let r1 = load64(r10, -64);
        store32(r10, -72, r1);
        let _r1 = load64(r10, -72);
        let _ = r0;
        0
    }

    pending!(read_uninit_stack_fixed_off => [LinuxSafe, XDP]);
};

/// `progs/uninit_stack.c:35`, `read_uninit_stack_var_off`: a random `r0`
/// spilled at `r10 - 64`, negated and bounded to `[-31, -1]` by two signed
/// comparisons, moves `r10` for a 1-byte load of unwritten frame bytes.
/// `SEC("socket")` under the success the loader takes by default: the kernel
/// loads the program for the privileged loader.
const _: () = {
    #[inline(never)]
    fn read_uninit_stack_var_off(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 64]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(64);
        let mut r0 = random;
        store64(r10, -64, r0);
        r0 = r0.wrapping_neg();
        if r0.cast_signed() > -32 && r0.cast_signed() < 0 {
            let r1 = r10.wrapping_offset(r0.cast_signed() as isize);
            let _r2 = load8(r1, 0);
        }
        0
    }

    holds!(read_uninit_stack_var_off => [LinuxSafe, XDP]);
};

/// `progs/uninit_stack.c:63`, `helper_uninit_to_misc`: the context pointer
/// spilled at `r10 - 128`, then `bpf_probe_read_user` writes 32 bytes at
/// `r10 - 128`, after which the log shows the slot `r10 - 104` as data
/// (`__msg("fp-104=mmmmmmmm")`) and the program loads it. `SEC("socket")
/// __log_level(7)`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn dummy() {}

    #[inline(never)]
    fn helper_uninit_to_misc(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = MaybeUninit::<[u8; 128]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(128);
        store64(r10, -128, address(context));
        let r1 = r10.wrapping_offset(-128);
        let r2: u64 = 32;
        let r3: u64 = 0;
        bpf_probe_read_user(
            r1,
            u64::from(low32(r2)),
            core::ptr::with_exposed_provenance(offset(r3)),
        );
        dummy();
        let _r1 = load64(r10, -104);
        0
    }

    pending!(helper_uninit_to_misc => [LinuxSafe, XDP]);
};
