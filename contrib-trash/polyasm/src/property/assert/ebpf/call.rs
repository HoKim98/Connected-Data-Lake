use core::{
    mem::MaybeUninit,
    polyasm::ebpf::{
        Argument, execute, execute_context, execute_subprograms, execute_with,
        instruction, scalar_call, subprogram,
    },
    ptr,
};

use super::*;

/// `*(u64 *)(slot + 0) = pointer`: a spill of a pointer into a frame slot,
/// often the slot of a caller the program addresses through an argument,
/// which keeps the pointer for the fill.
#[inline(always)]
fn spill(slot: *mut u8, pointer: *mut u8) {
    // Pointer bits occupy one complete eight-byte eBPF slot on either target
    // width.
    store64(slot, 0, address(pointer));
}

/// `pointer = *(u64 *)(slot + 0)`: a fill of the pointer a [`spill`]
/// writes, or of the bytes the slot holds otherwise.
#[inline(always)]
fn fill(slot: *const u8) -> *mut u8 {
    // Read the same eight bytes and recover the exposed pointer provenance.
    ptr::with_exposed_provenance_mut(offset(load64(slot, 0)))
}

/// Pure scalar, memory and local-call operations from
/// `progs/verifier_subprog_topo.c:27`.
const _: () = {
    #[inline(never)]
    fn linear_b() -> u64 {
        42
    }

    #[inline(never)]
    fn linear_a() -> u64 {
        linear_b()
    }

    #[inline(never)]
    fn topo_linear() -> u64 {
        linear_a()
    }

    #[inline(never)]
    fn diamond_c() -> u64 {
        1
    }

    #[inline(never)]
    fn diamond_b() -> u64 {
        diamond_c()
    }

    #[inline(never)]
    fn diamond_a() -> u64 {
        diamond_c()
    }

    #[inline(never)]
    fn topo_diamond() -> u64 {
        diamond_a();
        diamond_b()
    }

    #[inline(never)]
    fn static_leaf() -> u64 {
        7
    }

    #[inline(never)]
    fn global_a(_x: i32) -> i32 {
        low32(static_leaf()).cast_signed()
    }

    #[inline(never)]
    fn topo_mixed() -> u64 {
        let r1: i32 = 0;
        u64::from(global_a(r1).cast_unsigned())
    }

    #[inline(never)]
    fn shared_leaf() -> u64 {
        99
    }

    #[inline(never)]
    fn global_b(_x: i32) -> i32 {
        low32(shared_leaf()).cast_signed()
    }

    #[inline(never)]
    fn topo_shared() -> u64 {
        shared_leaf();
        let r1: i32 = 0;
        u64::from(global_b(r1).cast_unsigned())
    }

    #[inline(never)]
    fn dup_leaf() -> u64 {
        0
    }

    #[inline(never)]
    fn topo_dup_calls() -> u64 {
        dup_leaf();
        dup_leaf()
    }

    #[inline(never)]
    fn topo_no_calls() -> u64 {
        0
    }

    holds!(
        topo_linear,
        topo_diamond,
        topo_mixed,
        topo_shared,
        topo_dup_calls,
        topo_no_calls     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_subprog_insn_stats.c:18` to `:84`, `stats_main_only`,
/// `stats_static_chain` and `stats_shared_roots`: `r0 = 0; exit`; a call of
/// `stats_chain_parent`, which calls `stats_chain_leaf` (`r0 = 0`); and
/// calls of `stats_shared_leaf` (`r0 = 0`) and of the global
/// `stats_global_root`, which calls `stats_shared_leaf`. `SEC("?raw_tp")
/// __success __log_level(4)` with the instruction counts per function
/// (`__msg("subprog 0 (stats_main_only) main insns_self 2 insns_total 2
/// stack 0") __msg("processed 2 insns")`, `__msg("subprog 0
/// (stats_static_chain) main insns_self 2 insns_total 6 stack 0")`,
/// `__msg("subprog {{[0-9]+}} (stats_chain_parent) static insns_self 2
/// insns_total 4 stack 0")`, `__msg("subprog {{[0-9]+}} (stats_chain_leaf)
/// static insns_self 2 insns_total 2 stack 0") __msg("processed 6 insns")`,
/// `__msg("subprog 0 (stats_shared_roots) main insns_self 3 insns_total 5
/// stack 0")`, `__msg("subprog {{[0-9]+}} (stats_shared_leaf) static
/// insns_self 4 insns_total 4 stack 0")`, `__msg("subprog {{[0-9]+}}
/// (stats_global_root) global insns_self 2 insns_total 4 stack 0")
/// __msg("processed 9 insns")`): the kernel loads the three programs.
const _: () = {
    #[inline(never)]
    fn stats_main_only() -> u64 {
        0
    }

    #[inline(never)]
    fn stats_chain_leaf() -> u64 {
        0
    }

    #[inline(never)]
    fn stats_chain_parent() -> u64 {
        stats_chain_leaf()
    }

    #[inline(never)]
    fn stats_static_chain() -> u64 {
        stats_chain_parent()
    }

    #[inline(never)]
    fn stats_shared_leaf() -> u64 {
        0
    }

    #[inline(never)]
    fn stats_global_root() -> i32 {
        low32(stats_shared_leaf()).cast_signed()
    }

    #[inline(never)]
    fn stats_shared_roots() -> u64 {
        stats_shared_leaf();
        u64::from(stats_global_root().cast_unsigned())
    }

    holds!(
        stats_main_only,
        stats_static_chain,
        stats_shared_roots     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bpf_fastcall.c:11` to `:271`, `simple`,
/// `canary_arm64_riscv64`, `canary_zero_spills`, `wrong_reg_in_pattern1` to
/// `wrong_reg_in_pattern3`, `wrong_base_in_pattern`, `wrong_insn_in_pattern`,
/// `wrong_off_in_pattern1`, `wrong_off_in_pattern2`, `wrong_size_in_pattern`
/// and `partial_pattern`: spills of `r1` to `r5` around a call of the
/// `bpf_fastcall` helper `bpf_get_smp_processor_id` and fills after it,
/// whole (`r1` to `r5` at `r10 - 16` to `r10 - 48`, `r1` at `r10 - 16`, no
/// spill at all) or broken: the fill into another register (`r2`), a
/// callee-saved register (`r6`), `r0`, the spill through `r2 = r10`, an
/// instruction between call and fill (`r2 = 1`), a fill from another slot
/// (`r10 - 8` of the spills at `- 8` and `- 16`), a 4-byte slot at `r10 - 4`
/// or `r10 - 16`, and a 4-byte spill of `r1` at `r10 - 8` beside an 8-byte
/// spill of `r2` at `r10 - 16`. `SEC("raw_tp") __success`, with
/// `__log_level(4) __msg("subprog 0 (simple) main insns_self {{[0-9]+}}
/// insns_total {{[0-9]+}} stack 8")` and `__msg("subprog 0
/// (wrong_reg_in_pattern1) main {{.*}} stack 16")` and the `__xlated` forms
/// that drop the whole patterns and keep the broken ones: the kernel loads
/// the thirteen programs.
const _: () = {
    #[inline(never)]
    fn simple(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        store64(r10, -16, r1);
        store64(r10, -24, r2);
        store64(r10, -32, r3);
        store64(r10, -40, r4);
        store64(r10, -48, r5);
        let r0 = next_scalar(scalars);
        let _r5 = load64(r10, -48);
        let _r4 = load64(r10, -40);
        let _r3 = load64(r10, -32);
        let _r2 = load64(r10, -24);
        let _r1 = load64(r10, -16);
        r0
    }

    #[inline(never)]
    fn canary_arm64_riscv64(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store64(r10, -16, r1);
        let r0 = next_scalar(scalars);
        let _r1 = load64(r10, -16);
        r0
    }

    #[inline(never)]
    fn canary_zero_spills(scalars: &mut &[u64]) -> u64 {
        next_scalar(scalars)
    }

    #[inline(never)]
    fn wrong_reg_in_pattern1(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store64(r10, -16, r1);
        let r0 = next_scalar(scalars);
        let _r2 = load64(r10, -16);
        r0
    }

    #[inline(never)]
    fn wrong_reg_in_pattern2(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r6: u64 = 1;
        store64(r10, -16, r6);
        let r0 = next_scalar(scalars);
        let _r6 = load64(r10, -16);
        r0
    }

    #[inline(never)]
    fn wrong_reg_in_pattern3(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r0: u64 = 1;
        store64(r10, -16, r0);
        let _r0 = low32(next_scalar(scalars));
        load64(r10, -16)
    }

    #[inline(never)]
    fn wrong_base_in_pattern(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        let r2 = r10;
        store64(r2, -16, r1);
        let r0 = next_scalar(scalars);
        let _r1 = load64(r10, -16);
        r0
    }

    #[inline(never)]
    fn wrong_insn_in_pattern(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store64(r10, -16, r1);
        let r0 = next_scalar(scalars);
        let _r2: u64 = 1;
        let _r1 = load64(r10, -16);
        r0
    }

    #[inline(never)]
    fn wrong_off_in_pattern1(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store64(r10, -8, r1);
        store64(r10, -16, r1);
        let r0 = next_scalar(scalars);
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn wrong_off_in_pattern2(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r1: u64 = 1;
        store32(r10, -4, r1);
        let r0 = next_scalar(scalars);
        let _r1 = load32(r10, -4);
        r0
    }

    #[inline(never)]
    fn wrong_size_in_pattern(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store32(r10, -16, r1);
        let r0 = next_scalar(scalars);
        let _r1 = load32(r10, -16);
        r0
    }

    #[inline(never)]
    fn partial_pattern(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        let r2: u64 = 2;
        store32(r10, -8, r1);
        store64(r10, -16, r2);
        let r0 = next_scalar(scalars);
        let _r2 = load64(r10, -16);
        let _r1 = load32(r10, -8);
        r0
    }

    holds!(
        simple,
        canary_arm64_riscv64,
        canary_zero_spills,
        wrong_reg_in_pattern1,
        wrong_reg_in_pattern2,
        wrong_reg_in_pattern3,
        wrong_base_in_pattern,
        wrong_insn_in_pattern,
        wrong_off_in_pattern1,
        wrong_off_in_pattern2,
        wrong_size_in_pattern,
        partial_pattern     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bpf_fastcall.c:295` to `:555`, `min_stack_offset`,
/// `bad_fixed_read`, `bad_fixed_write`, `bad_varying_read`,
/// `bad_varying_write`, `bad_write_in_subprog`, `bad_helper_write`,
/// `invalidate_one_subprog` and `subprogs_use_independent_offsets`: a
/// `bpf_fastcall` pattern of `bpf_get_smp_processor_id` whose slots the
/// program also reaches outside the pattern: a second pattern below the
/// first (`r10 - 24`, `r10 - 32`); an 8-byte load or store at `r10 - 8`
/// through `r1 = r10 - 8`; a 1-byte load or store at `r10 + r7`, `r7` in
/// `[-9, -2]` from `-((args[0] & 7) + 2)`; the local function
/// `bad_write_in_subprog_aux` storing `r0 = 1` through `r1 = r10 - 8`;
/// `bpf_probe_read_kernel(r10 - 8, 1, 42)`; the local function
/// `invalidate_one_subprog_aux` with its own pattern at `r10 - 8` past a load
/// at `r10 - 8`; and `subprogs_use_independent_offsets_aux` with a pattern at
/// `r10 - 24` and a store at its own `r10 - 16`. `SEC("raw_tp") __success`
/// with the `__xlated` forms that keep the reached patterns: the kernel
/// loads the nine programs.
const _: () = {
    #[inline(never)]
    fn min_stack_offset(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        let r1: u64 = 1;
        let r2: u64 = 2;
        store64(r10, -8, r1);
        store64(r10, -16, r2);
        let _r0 = low32(next_scalar(scalars));
        let r2 = load64(r10, -16);
        let r1 = load64(r10, -8);
        store64(r10, -24, r1);
        store64(r10, -32, r2);
        let r0 = next_scalar(scalars);
        let _r2 = load64(r10, -32);
        let _r1 = load64(r10, -24);
        r0
    }

    #[inline(never)]
    fn bad_fixed_read(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 1;
        store64(r10, -8, r1);
        let r0 = next_scalar(scalars);
        let _r1 = load64(r10, -8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let _r1 = load64(r1, 0);
        r0
    }

    #[inline(never)]
    fn bad_fixed_write(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 1;
        store64(r10, -8, r1);
        let r0 = next_scalar(scalars);
        let _r1 = load64(r10, -8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        store64(r1, 0, address(r1));
        r0
    }

    #[inline(never)]
    fn bad_varying_read(context: &[u64; 12], scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 16];
        let r10: u64 = 16;
        let mut r6 = load64(ptr::from_ref(context).cast::<u8>(), 0);
        r6 &= 0x7;
        r6 = r6.wrapping_add(0x2);
        let mut r7: u64 = 0;
        r7 = r7.wrapping_sub(r6);
        let r1: u64 = 1;
        store64(frame.as_mut_ptr(), 0, r1);
        let r0 = next_scalar(scalars);
        let _r1 = load64(frame.as_ptr(), 0);
        let mut r1 = r10;
        r1 = r1.wrapping_add(r7);
        let _r1 = u64::from(frame[offset(r1)]);
        r0
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn bad_varying_write(context: &[u64; 12], scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 16];
        let r10: u64 = 16;
        let mut r6 = load64(ptr::from_ref(context).cast::<u8>(), 0);
        r6 &= 0x7;
        r6 = r6.wrapping_add(0x2);
        let mut r7: u64 = 0;
        r7 = r7.wrapping_sub(r6);
        let r1: u64 = 1;
        store64(frame.as_mut_ptr(), 0, r1);
        let r0 = next_scalar(scalars);
        let _r1 = load64(frame.as_ptr(), 0);
        let mut r1 = r10;
        r1 = r1.wrapping_add(r7);
        frame[offset(r1)] = low8(r7);
        r0
    }

    #[inline(never)]
    fn bad_write_in_subprog_aux(r1: *mut u8) -> u64 {
        let r0: u64 = 1;
        store64(r1, 0, r0);
        r0
    }

    #[inline(never)]
    fn bad_write_in_subprog(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 1;
        store64(r10, -8, r1);
        let _r0 = low32(next_scalar(scalars));
        let _r1 = load64(r10, -8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        bad_write_in_subprog_aux(r1)
    }

    #[inline(never)]
    fn invalidate_one_subprog_aux(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 1;
        store64(r10, -8, r1);
        let r0 = next_scalar(scalars);
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn invalidate_one_subprog(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 1;
        store64(r10, -8, r1);
        let _r0 = low32(next_scalar(scalars));
        let _r1 = load64(r10, -8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let _r1 = load64(r1, 0);
        invalidate_one_subprog_aux(scalars)
    }

    #[inline(never)]
    fn subprogs_use_independent_offsets_aux(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 24];
        let r10 = frame.as_mut_ptr().wrapping_add(24);
        let r1: u64 = 1;
        store64(r10, -24, r1);
        let r0 = next_scalar(scalars);
        let r1 = load64(r10, -24);
        store64(r10, -16, r1);
        r0
    }

    #[inline(never)]
    fn subprogs_use_independent_offsets(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store64(r10, -16, r1);
        let _r0 = low32(next_scalar(scalars));
        let _r1 = load64(r10, -16);
        subprogs_use_independent_offsets_aux(scalars)
    }

    holds!(
        min_stack_offset,
        bad_fixed_read,
        bad_varying_read,
        bad_varying_write,
        bad_write_in_subprog,
        invalidate_one_subprog,
        subprogs_use_independent_offsets     => [LinuxSafe, XDP]
    );
    holds!(bad_fixed_write      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_bpf_fastcall.c:601`.
/// Positive variants start with eight initialized zero bytes. The
/// uninitialized companions preserve the branch at 42, the conditional
/// eight-byte store, each scalar-input read and the final eight-byte load.
const _: () = {
    #[inline(never)]
    fn helper_call_does_not_prevent_bpf_fastcall(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 1;
        store64(r10, -8, r1);
        let _r0 = low32(next_scalar(scalars));
        let r1 = load64(r10, -8);
        store64(r10, -8, r1);
        let r0 = next_scalar(scalars);
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn jump_to_first_spill(random: u64, scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0 = random;
        let r1: u64 = 1;
        'l0: {
            if r0 == 42 {
                break 'l0;
            }
        }
        store64(r10, -8, r1);
        let r0 = next_scalar(scalars);
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn jump_to_call(random: u64, scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r0 = random;
        let r1: u64 = 1;
        'l0: {
            if r0 == 42 {
                break 'l0;
            }
            store64(r10, -8, r1);
        }
        let r0 = next_scalar(scalars);
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn jump_to_call_uninitialized(random: u64, scalars: &mut &[u64]) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r0 = random;
        let r1: u64 = 1;
        'l0: {
            if r0 == 42 {
                break 'l0;
            }
            store64(r10, -8, r1);
        }
        let r0 = next_scalar(scalars);
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn jump_to_fill(random: u64, scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r0 = random;
        let r1: u64 = 1;
        'l0: {
            if r0 == 42 {
                break 'l0;
            }
            store64(r10, -8, r1);
            r0 = next_scalar(scalars);
        }
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn jump_to_fill_uninitialized(random: u64, scalars: &mut &[u64]) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r0 = random;
        let r1: u64 = 1;
        'l0: {
            if r0 == 42 {
                break 'l0;
            }
            store64(r10, -8, r1);
            r0 = next_scalar(scalars);
        }
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn unconditional_jump_to_fill(random: u64, scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r0 = random;
        let r1: u64 = 1;
        'l1: {
            if r0 == 42 {
                break 'l1;
            }
            store64(r10, -8, r1);
            r0 = next_scalar(scalars);
        }
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn unconditional_jump_to_fill_uninitialized(
        random: u64,
        scalars: &mut &[u64],
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r0 = random;
        let r1: u64 = 1;
        'l1: {
            if r0 == 42 {
                break 'l1;
            }
            store64(r10, -8, r1);
            r0 = next_scalar(scalars);
        }
        let _r1 = load64(r10, -8);
        r0
    }

    holds!(
        helper_call_does_not_prevent_bpf_fastcall,
        jump_to_first_spill,
        jump_to_call,
        jump_to_fill,
        unconditional_jump_to_fill     => [LinuxSafe, XDP]
    );
    breaks!(
        jump_to_call_uninitialized,
        jump_to_fill_uninitialized,
        unconditional_jump_to_fill_uninitialized => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bpf_fastcall.c:734` and `:775`,
/// `may_goto_interaction_x86_64` and `may_goto_interaction`: the pattern of
/// `bpf_get_smp_processor_id` at `r10 - 16`, then `may_goto` with offset +1
/// over an 8-byte store of `r1` at `r10 - 8`. `SEC("raw_tp") __success
/// __log_level(4)` with `__msg("subprog 0 (may_goto_interaction_x86_64)
/// main {{.*}} stack 24")` and `__msg("subprog 0 (may_goto_interaction)
/// main {{.*}} stack 24")`, the `may_goto` counter at `r10 - 24` and its
/// timestamp at `r10 - 16` in the `__xlated` forms: the kernel loads both
/// programs.
const _: () = {
    #[inline(never)]
    fn may_goto_interaction_x86_64(
        exhausted: bool,
        scalars: &mut &[u64],
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store64(r10, -16, r1);
        let r0 = next_scalar(scalars);
        let r1 = load64(r10, -16);
        if !exhausted {
            store64(r10, -8, r1);
        }
        r0
    }

    #[inline(never)]
    fn may_goto_interaction(exhausted: bool, scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r1: u64 = 1;
        store64(r10, -16, r1);
        let r0 = next_scalar(scalars);
        let r1 = load64(r10, -16);
        if !exhausted {
            store64(r10, -8, r1);
        }
        r0
    }

    holds!(
        may_goto_interaction_x86_64,
        may_goto_interaction     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bpf_fastcall.c:921`, `cumulative_stack_depth`: an 8-byte
/// store of `r1 = 42` at `r10 - 512` (`MAX_BPF_STACK`), then a call of the
/// local function `cumulative_stack_depth_subprog`, whose only frame use is
/// the pattern of `bpf_get_smp_processor_id` at `r10 - 8`, which the kernel
/// drops. `SEC("raw_tp") __success __log_level(4) __msg("stack depth max
/// 512") __msg("subprog 0 (cumulative_stack_depth) main {{.*}} stack 512")
/// __msg("subprog 1 (cumulative_stack_depth_subprog) static {{.*}} stack
/// 0")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn cumulative_stack_depth_subprog(r1: u64, scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, r1);
        let r0 = next_scalar(scalars);
        let _r1 = load64(r10, -8);
        r0
    }

    #[inline(never)]
    fn cumulative_stack_depth(scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 512];
        let r10 = frame.as_mut_ptr().wrapping_add(512);
        let r1: u64 = 42;
        store64(r10, -512, r1);
        cumulative_stack_depth_subprog(r1, scalars)
    }

    holds!(cumulative_stack_depth      => [LinuxSafe, XDP]);
};

/// `verifier/basic_call.c:1` to `:27`: CALL with the register-source bit
/// (`BPF_JMP | BPF_CALL | BPF_X`, opcode `0x8d`), CALL with reserved
/// `off = 1`. Both functions retain their complete two-slot encodings.
const _: () = {
    #[inline(never)]
    fn invalid_call_insn1() -> u64 {
        execute(&[0x0000_0000_0000_008d, 0x95])
    }

    #[inline(never)]
    fn invalid_call_insn2() -> u64 {
        execute(&[0x0000_0000_0001_0085, 0x95])
    }

    breaks!(invalid_call_insn1, invalid_call_insn2 => [LinuxSafe, XDP]);
};

/// Original six- and seven-argument calls from `progs/verifier_stack_arg.c`.
/// The native sum functions retain their inputs and wrapping u32 results.
/// Their instruction companions retain R1..R5, outgoing slots -8/-16,
/// incoming slots +8/+16, both CALLs, R6 preservation, and results 21 and 90.
const _: () = {
    #[inline(never)]
    fn subprog_6args(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32) -> i32 {
        a.wrapping_add(b)
            .wrapping_add(c)
            .wrapping_add(d)
            .wrapping_add(e)
            .wrapping_add(f)
    }

    #[inline(never)]
    fn subprog_7args(
        a: i32,
        b: i32,
        c: i32,
        d: i32,
        e: i32,
        f: i32,
        g: i32,
    ) -> i32 {
        a.wrapping_add(b)
            .wrapping_add(c)
            .wrapping_add(d)
            .wrapping_add(e)
            .wrapping_add(f)
            .wrapping_add(g)
    }

    #[inline(never)]
    fn stack_arg_6args() -> u64 {
        u64::from(subprog_6args(1, 2, 3, 4, 5, 6).cast_unsigned())
    }

    #[inline(never)]
    fn stack_arg_6args_instructions() -> u64 {
        const PROGRAM: [u64; 16] = [
            instruction(0xb7, 1, 0, 0, 1),
            instruction(0xb7, 2, 0, 0, 2),
            instruction(0xb7, 3, 0, 0, 3),
            instruction(0xb7, 4, 0, 0, 4),
            instruction(0xb7, 5, 0, 0, 5),
            instruction(0x7a, 11, 0, -8, 6),
            instruction(0x85, 0, 1, 0, 1),
            instruction(0x95, 0, 0, 0, 0),
            // Original C sum: load incoming slots, then add each u32 operand.
            instruction(0x79, 6, 11, 8, 0),
            instruction(0xbc, 0, 1, 0, 0),
            instruction(0x0c, 0, 2, 0, 0),
            instruction(0x0c, 0, 3, 0, 0),
            instruction(0x0c, 0, 4, 0, 0),
            instruction(0x0c, 0, 5, 0, 0),
            instruction(0x0c, 0, 6, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        const SUBPROGRAMS: [u64; 2] =
            [subprogram(0, &[]), subprogram(8, &[Argument::Scalar32; 6])];
        const SCALAR_CALLS: [u64; 0] = [];
        let mut scalars: &[u64] = &[];
        let result = execute_subprograms::<0, 0, 16, 2, 0>(
            &PROGRAM,
            &SUBPROGRAMS,
            &SCALAR_CALLS,
            0,
            &mut scalars,
        );
        assert!(result == 21);
        result
    }

    holds!(stack_arg_6args_instructions => [LinuxSafe, XDP]);

    #[inline(never)]
    fn stack_arg_two_subprogs() -> u64 {
        let r0 = u64::from(subprog_6args(1, 2, 3, 4, 5, 10).cast_unsigned());
        let r6 = r0;
        let r0 =
            u64::from(subprog_7args(1, 2, 3, 4, 5, 20, 30).cast_unsigned());
        r0.wrapping_add(r6)
    }

    #[inline(never)]
    fn stack_arg_two_subprogs_instructions() -> u64 {
        const PROGRAM: [u64; 36] = [
            instruction(0xb7, 1, 0, 0, 1),
            instruction(0xb7, 2, 0, 0, 2),
            instruction(0xb7, 3, 0, 0, 3),
            instruction(0xb7, 4, 0, 0, 4),
            instruction(0xb7, 5, 0, 0, 5),
            instruction(0x7a, 11, 0, -8, 10),
            instruction(0x85, 0, 1, 0, 11),
            instruction(0xbf, 6, 0, 0, 0),
            instruction(0xb7, 1, 0, 0, 1),
            instruction(0xb7, 2, 0, 0, 2),
            instruction(0xb7, 3, 0, 0, 3),
            instruction(0xb7, 4, 0, 0, 4),
            instruction(0xb7, 5, 0, 0, 5),
            instruction(0x7a, 11, 0, -16, 30),
            instruction(0x7a, 11, 0, -8, 20),
            instruction(0x85, 0, 1, 0, 10),
            instruction(0x0f, 0, 6, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
            // Original C sum: load incoming slots, then add each u32 operand.
            instruction(0x79, 6, 11, 8, 0),
            instruction(0xbc, 0, 1, 0, 0),
            instruction(0x0c, 0, 2, 0, 0),
            instruction(0x0c, 0, 3, 0, 0),
            instruction(0x0c, 0, 4, 0, 0),
            instruction(0x0c, 0, 5, 0, 0),
            instruction(0x0c, 0, 6, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
            // Original C sum: load incoming slots, then add each u32 operand.
            instruction(0x79, 6, 11, 8, 0),
            instruction(0x79, 7, 11, 16, 0),
            instruction(0xbc, 0, 1, 0, 0),
            instruction(0x0c, 0, 2, 0, 0),
            instruction(0x0c, 0, 3, 0, 0),
            instruction(0x0c, 0, 4, 0, 0),
            instruction(0x0c, 0, 5, 0, 0),
            instruction(0x0c, 0, 6, 0, 0),
            instruction(0x0c, 0, 7, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        const SUBPROGRAMS: [u64; 3] = [
            subprogram(0, &[]),
            subprogram(18, &[Argument::Scalar32; 6]),
            subprogram(26, &[Argument::Scalar32; 7]),
        ];
        const SCALAR_CALLS: [u64; 0] = [];
        let mut scalars: &[u64] = &[];
        let result = execute_subprograms::<0, 0, 36, 3, 0>(
            &PROGRAM,
            &SUBPROGRAMS,
            &SCALAR_CALLS,
            0,
            &mut scalars,
        );
        assert!(result == 90);
        result
    }

    holds!(stack_arg_two_subprogs_instructions => [LinuxSafe, XDP]);

    holds!(stack_arg_6args, stack_arg_two_subprogs      => [LinuxSafe, XDP]);
};

/// Incoming and outgoing slot initialization from
/// `progs/verifier_stack_arg.c`. The root reads R11+8 with zero incoming
/// arguments. The seven-argument call writes -16 and reaches its call
/// with -8 unwritten. Each array retains the complete root and callee.
const _: () = {
    #[inline(never)]
    fn stack_arg_read_uninitialized() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x79, 0, 11, 8, 0),
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        const SUBPROGRAMS: [u64; 1] = [subprogram(0, &[])];
        const SCALAR_CALLS: [u64; 0] = [];
        let mut scalars: &[u64] = &[];
        execute_subprograms::<0, 0, 3, 1, 0>(
            &PROGRAM,
            &SUBPROGRAMS,
            &SCALAR_CALLS,
            0,
            &mut scalars,
        )
    }

    #[inline(never)]
    fn stack_arg_gap_at_minus8() -> u64 {
        const PROGRAM: [u64; 18] = [
            instruction(0xb7, 1, 0, 0, 1),
            instruction(0xb7, 2, 0, 0, 2),
            instruction(0xb7, 3, 0, 0, 3),
            instruction(0xb7, 4, 0, 0, 4),
            instruction(0xb7, 5, 0, 0, 5),
            instruction(0x7a, 11, 0, -16, 30),
            instruction(0x85, 0, 1, 0, 1),
            instruction(0x95, 0, 0, 0, 0),
            // Original C sum: load incoming slots, then add each u32 operand.
            instruction(0x79, 6, 11, 8, 0),
            instruction(0x79, 7, 11, 16, 0),
            instruction(0xbc, 0, 1, 0, 0),
            instruction(0x0c, 0, 2, 0, 0),
            instruction(0x0c, 0, 3, 0, 0),
            instruction(0x0c, 0, 4, 0, 0),
            instruction(0x0c, 0, 5, 0, 0),
            instruction(0x0c, 0, 6, 0, 0),
            instruction(0x0c, 0, 7, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        const SUBPROGRAMS: [u64; 2] =
            [subprogram(0, &[]), subprogram(8, &[Argument::Scalar32; 7])];
        const SCALAR_CALLS: [u64; 0] = [];
        let mut scalars: &[u64] = &[];
        execute_subprograms::<0, 0, 18, 2, 0>(
            &PROGRAM,
            &SUBPROGRAMS,
            &SCALAR_CALLS,
            0,
            &mut scalars,
        )
    }

    breaks!(
        stack_arg_read_uninitialized,
        stack_arg_gap_at_minus8     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_stack_arg.c:115` and `:241`,
/// `stack_arg_pruning_type_mismatch` ("stack_arg: pruning with different
/// stack arg types") and `stack_arg_null_propagation_fail` ("stack_arg: null
/// propagation rejects deref on null branch"): `subprog_deref_arg6`, which
/// loads 8 bytes through its sixth argument, takes in `r11 - 8` the frame
/// pointer `r10 - 8` where `bpf_get_prandom_u32() s> 3` fails and the scalar
/// 42 where it holds; and takes the value of `map_hash_8b` that
/// `bpf_map_lookup_elem` answers for the zero key, on the path where that
/// answer stands null. `__failure __log_level(2)
/// __flag(BPF_F_TEST_STATE_FREQ) __msg("arg JOIN insn 9 -> 10 r1: fp0-8 + _
/// => fp0-8|fp0+0") __msg("arg JOIN insn 9 -> 10 sa0: fp0-8 + _ =>
/// fp0-8|fp0+0") __msg("R{{[0-9]}} invalid mem access 'scalar'")` and
/// `__failure __msg("R{{[0-9]}} invalid mem access 'scalar'")`: the kernel
/// ends both loads.
const _: () = {
    #[inline(never)]
    fn subprog_deref_arg6(
        _a: i64,
        _b: i64,
        _c: i64,
        _d: i64,
        _e: i64,
        f: *const i64,
    ) -> i64 {
        // SAFETY: `f` names the sixth argument, the access the kernel checks
        // against the region it points into.
        unsafe { f.read_unaligned() }
    }

    #[inline(never)]
    fn stack_arg_pruning_type_mismatch(random: u64) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r6 = random;
        let r7: u64 = 0;
        store64(r10, -8, r7);
        let arg6: *const i64;
        if r6.cast_signed() > 3 {
            arg6 = ptr::with_exposed_provenance(42);
        } else {
            let mut r1 = r10;
            r1 = r1.wrapping_offset(-8);
            arg6 = r1.cast();
        }
        let r1 = r6;
        subprog_deref_arg6(r1.cast_signed(), 0, 0, 0, 0, arg6).cast_unsigned()
    }

    #[inline(never)]
    fn stack_arg_null_propagation_fail(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let arg6: *const i64 =
            value.map_or(ptr::null(), |value| value.as_ptr().cast());
        'l0: {
            if !arg6.is_null() {
                break 'l0;
            }
            subprog_deref_arg6(0, 0, 0, 0, 0, arg6);
        }
        0
    }

    breaks!(
        stack_arg_pruning_type_mismatch,
        stack_arg_null_propagation_fail     => [LinuxSafe, XDP]
    );
};

/// Branch-specific initialization and CALL consumption from
/// `progs/verifier_stack_arg.c`. The full u64 input supplies the entry
/// scalar result in R0. Both branches retain -16 = 20 and their original
/// register resets. The native shared-store function and its instruction
/// companion initialize -8 on both branches and return zero. Sequential
/// calls retain the first call's consumption of the outgoing slots.
const _: () = {
    #[inline(never)]
    fn subprog_7args(
        a: i32,
        b: i32,
        c: i32,
        d: i32,
        e: i32,
        f: i32,
        g: i32,
    ) -> i32 {
        a.wrapping_add(b)
            .wrapping_add(c)
            .wrapping_add(d)
            .wrapping_add(e)
            .wrapping_add(f)
            .wrapping_add(g)
    }

    #[inline(never)]
    fn stack_arg_missing_store_one_branch(random: u64) -> u64 {
        const PROGRAM: [u64; 33] = [
            instruction(0xb7, 1, 0, 0, 1),
            instruction(0xb7, 2, 0, 0, 2),
            instruction(0xb7, 3, 0, 0, 3),
            instruction(0xb7, 4, 0, 0, 4),
            instruction(0xb7, 5, 0, 0, 5),
            instruction(0x7a, 11, 0, -16, 20),
            instruction(0x25, 0, 0, 8, 0),
            instruction(0x7a, 11, 0, -8, 10),
            instruction(0xb7, 1, 0, 0, 1),
            instruction(0xb7, 2, 0, 0, 2),
            instruction(0xb7, 3, 0, 0, 3),
            instruction(0xb7, 4, 0, 0, 4),
            instruction(0xb7, 5, 0, 0, 5),
            instruction(0x85, 0, 1, 0, 9),
            instruction(0x05, 0, 0, 6, 0),
            instruction(0xb7, 1, 0, 0, 1),
            instruction(0xb7, 2, 0, 0, 2),
            instruction(0xb7, 3, 0, 0, 3),
            instruction(0xb7, 4, 0, 0, 4),
            instruction(0xb7, 5, 0, 0, 5),
            instruction(0x85, 0, 1, 0, 2),
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
            // Original C sum: load incoming slots, then add each u32 operand.
            instruction(0x79, 6, 11, 8, 0),
            instruction(0x79, 7, 11, 16, 0),
            instruction(0xbc, 0, 1, 0, 0),
            instruction(0x0c, 0, 2, 0, 0),
            instruction(0x0c, 0, 3, 0, 0),
            instruction(0x0c, 0, 4, 0, 0),
            instruction(0x0c, 0, 5, 0, 0),
            instruction(0x0c, 0, 6, 0, 0),
            instruction(0x0c, 0, 7, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        const SUBPROGRAMS: [u64; 2] =
            [subprogram(0, &[]), subprogram(23, &[Argument::Scalar32; 7])];
        const SCALAR_CALLS: [u64; 0] = [];
        let mut scalars: &[u64] = &[];
        // The existing random input supplies the original entry CALL result in
        // R0.
        execute_subprograms::<0, 1, 33, 2, 0>(
            &PROGRAM,
            &SUBPROGRAMS,
            &SCALAR_CALLS,
            random,
            &mut scalars,
        )
    }

    #[inline(never)]
    fn stack_arg_shared_store(random: u64) -> u64 {
        let r0 = random;
        let arg7: i32 = 20;
        'l1: {
            if r0 > 0 {
                let arg6: i32 = 30;
                subprog_7args(1, 2, 3, 4, 5, arg6, arg7);
                break 'l1;
            }
            let arg6: i32 = 10;
            subprog_7args(1, 2, 3, 4, 5, arg6, arg7);
        }
        0
    }

    #[inline(never)]
    fn stack_arg_shared_store_instructions(random: u64) -> u64 {
        const PROGRAM: [u64; 34] = [
            instruction(0xb7, 1, 0, 0, 1),
            instruction(0xb7, 2, 0, 0, 2),
            instruction(0xb7, 3, 0, 0, 3),
            instruction(0xb7, 4, 0, 0, 4),
            instruction(0xb7, 5, 0, 0, 5),
            instruction(0x7a, 11, 0, -16, 20),
            instruction(0x25, 0, 0, 8, 0),
            instruction(0x7a, 11, 0, -8, 10),
            instruction(0xb7, 1, 0, 0, 1),
            instruction(0xb7, 2, 0, 0, 2),
            instruction(0xb7, 3, 0, 0, 3),
            instruction(0xb7, 4, 0, 0, 4),
            instruction(0xb7, 5, 0, 0, 5),
            instruction(0x85, 0, 1, 0, 10),
            instruction(0x05, 0, 0, 7, 0),
            instruction(0x7a, 11, 0, -8, 30),
            instruction(0xb7, 1, 0, 0, 1),
            instruction(0xb7, 2, 0, 0, 2),
            instruction(0xb7, 3, 0, 0, 3),
            instruction(0xb7, 4, 0, 0, 4),
            instruction(0xb7, 5, 0, 0, 5),
            instruction(0x85, 0, 1, 0, 2),
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
            // Original C sum: load incoming slots, then add each u32 operand.
            instruction(0x79, 6, 11, 8, 0),
            instruction(0x79, 7, 11, 16, 0),
            instruction(0xbc, 0, 1, 0, 0),
            instruction(0x0c, 0, 2, 0, 0),
            instruction(0x0c, 0, 3, 0, 0),
            instruction(0x0c, 0, 4, 0, 0),
            instruction(0x0c, 0, 5, 0, 0),
            instruction(0x0c, 0, 6, 0, 0),
            instruction(0x0c, 0, 7, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        const SUBPROGRAMS: [u64; 2] =
            [subprogram(0, &[]), subprogram(24, &[Argument::Scalar32; 7])];
        const SCALAR_CALLS: [u64; 0] = [];
        let mut scalars: &[u64] = &[];
        // The existing random input supplies the original entry CALL result in
        // R0.
        let result = execute_subprograms::<0, 1, 34, 2, 0>(
            &PROGRAM,
            &SUBPROGRAMS,
            &SCALAR_CALLS,
            random,
            &mut scalars,
        );
        assert!(result == 0);
        result
    }

    holds!(stack_arg_shared_store_instructions => [LinuxSafe, XDP]);

    #[inline(never)]
    fn stack_arg_sequential_calls() -> u64 {
        const PROGRAM: [u64; 27] = [
            instruction(0xb7, 1, 0, 0, 1),
            instruction(0xb7, 2, 0, 0, 2),
            instruction(0xb7, 3, 0, 0, 3),
            instruction(0xb7, 4, 0, 0, 4),
            instruction(0xb7, 5, 0, 0, 5),
            instruction(0x7a, 11, 0, -8, 6),
            instruction(0x7a, 11, 0, -16, 7),
            instruction(0x85, 0, 1, 0, 9),
            instruction(0xbf, 6, 0, 0, 0),
            instruction(0xb7, 1, 0, 0, 1),
            instruction(0xb7, 2, 0, 0, 2),
            instruction(0xb7, 3, 0, 0, 3),
            instruction(0xb7, 4, 0, 0, 4),
            instruction(0xb7, 5, 0, 0, 5),
            instruction(0x85, 0, 1, 0, 2),
            instruction(0x0f, 0, 6, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
            // Original C sum: load incoming slots, then add each u32 operand.
            instruction(0x79, 6, 11, 8, 0),
            instruction(0x79, 7, 11, 16, 0),
            instruction(0xbc, 0, 1, 0, 0),
            instruction(0x0c, 0, 2, 0, 0),
            instruction(0x0c, 0, 3, 0, 0),
            instruction(0x0c, 0, 4, 0, 0),
            instruction(0x0c, 0, 5, 0, 0),
            instruction(0x0c, 0, 6, 0, 0),
            instruction(0x0c, 0, 7, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        const SUBPROGRAMS: [u64; 2] =
            [subprogram(0, &[]), subprogram(17, &[Argument::Scalar32; 7])];
        const SCALAR_CALLS: [u64; 0] = [];
        let mut scalars: &[u64] = &[];
        execute_subprograms::<0, 0, 27, 2, 0>(
            &PROGRAM,
            &SUBPROGRAMS,
            &SCALAR_CALLS,
            0,
            &mut scalars,
        )
    }

    holds!(stack_arg_shared_store      => [LinuxSafe, XDP]);
    breaks!(
        stack_arg_missing_store_one_branch,
        stack_arg_sequential_calls     => [LinuxSafe, XDP]
    );
};

/// Outgoing area bounds from `progs/verifier_stack_arg.c`. The arrays
/// retain the store of 99 at -80 or -40, then -16 = 20, -8 = 10, the
/// seven-argument CALL, R0 = 0 and EXIT. Seven outgoing slots bound the
/// first store; the actual callee layout uses two slots in the second.
const _: () = {
    #[inline(never)]
    fn stack_arg_write_beyond_max() -> u64 {
        const PROGRAM: [u64; 21] = [
            instruction(0xb7, 1, 0, 0, 1),
            instruction(0xb7, 2, 0, 0, 2),
            instruction(0xb7, 3, 0, 0, 3),
            instruction(0xb7, 4, 0, 0, 4),
            instruction(0xb7, 5, 0, 0, 5),
            instruction(0x7a, 11, 0, -80, 99),
            instruction(0x7a, 11, 0, -16, 20),
            instruction(0x7a, 11, 0, -8, 10),
            instruction(0x85, 0, 1, 0, 2),
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
            // Original C sum: load incoming slots, then add each u32 operand.
            instruction(0x79, 6, 11, 8, 0),
            instruction(0x79, 7, 11, 16, 0),
            instruction(0xbc, 0, 1, 0, 0),
            instruction(0x0c, 0, 2, 0, 0),
            instruction(0x0c, 0, 3, 0, 0),
            instruction(0x0c, 0, 4, 0, 0),
            instruction(0x0c, 0, 5, 0, 0),
            instruction(0x0c, 0, 6, 0, 0),
            instruction(0x0c, 0, 7, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        const SUBPROGRAMS: [u64; 2] =
            [subprogram(0, &[]), subprogram(11, &[Argument::Scalar32; 7])];
        const SCALAR_CALLS: [u64; 0] = [];
        let mut scalars: &[u64] = &[];
        execute_subprograms::<0, 0, 21, 2, 0>(
            &PROGRAM,
            &SUBPROGRAMS,
            &SCALAR_CALLS,
            0,
            &mut scalars,
        )
    }

    #[inline(never)]
    fn stack_arg_write_unused_slot() -> u64 {
        const PROGRAM: [u64; 21] = [
            instruction(0xb7, 1, 0, 0, 1),
            instruction(0xb7, 2, 0, 0, 2),
            instruction(0xb7, 3, 0, 0, 3),
            instruction(0xb7, 4, 0, 0, 4),
            instruction(0xb7, 5, 0, 0, 5),
            instruction(0x7a, 11, 0, -40, 99),
            instruction(0x7a, 11, 0, -16, 20),
            instruction(0x7a, 11, 0, -8, 10),
            instruction(0x85, 0, 1, 0, 2),
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
            // Original C sum: load incoming slots, then add each u32 operand.
            instruction(0x79, 6, 11, 8, 0),
            instruction(0x79, 7, 11, 16, 0),
            instruction(0xbc, 0, 1, 0, 0),
            instruction(0x0c, 0, 2, 0, 0),
            instruction(0x0c, 0, 3, 0, 0),
            instruction(0x0c, 0, 4, 0, 0),
            instruction(0x0c, 0, 5, 0, 0),
            instruction(0x0c, 0, 6, 0, 0),
            instruction(0x0c, 0, 7, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        const SUBPROGRAMS: [u64; 2] =
            [subprogram(0, &[]), subprogram(11, &[Argument::Scalar32; 7])];
        const SCALAR_CALLS: [u64; 0] = [];
        let mut scalars: &[u64] = &[];
        execute_subprograms::<0, 0, 21, 2, 0>(
            &PROGRAM,
            &SUBPROGRAMS,
            &SCALAR_CALLS,
            0,
            &mut scalars,
        )
    }

    breaks!(
        stack_arg_write_beyond_max,
        stack_arg_write_unused_slot     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_stack_arg.c:437`.
const _: () = {
    #[inline(never)]
    fn dummy_test() -> u64 {
        0
    }

    holds!(dummy_test      => [LinuxSafe, XDP]);
};

/// Incoming-load order from `progs/verifier_stack_arg_order.c`.
/// The complete callees load R11+8 after an outgoing store or CALL.
/// Explicit scalar bindings consume the supplied stream at each original
/// CALL position, with zero on an empty stream. The conditional case keeps
/// its independent full-u64 entry input, signed R1 comparison, both jumps,
/// and the state-frequency flag.
const _: () = {
    #[inline(never)]
    fn stack_arg_load_after_store() -> u64 {
        const PROGRAM: [u64; 11] = [
            instruction(0xb7, 1, 0, 0, 1),
            instruction(0xb7, 2, 0, 0, 2),
            instruction(0xb7, 3, 0, 0, 3),
            instruction(0xb7, 4, 0, 0, 4),
            instruction(0xb7, 5, 0, 0, 5),
            instruction(0x7a, 11, 0, -8, 6),
            instruction(0x85, 0, 1, 0, 1),
            instruction(0x95, 0, 0, 0, 0),
            // Original callee instructions.
            instruction(0x7b, 11, 1, -8, 0),
            instruction(0x79, 0, 11, 8, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        const SUBPROGRAMS: [u64; 2] =
            [subprogram(0, &[]), subprogram(8, &[Argument::Scalar32; 6])];
        const SCALAR_CALLS: [u64; 0] = [];
        let mut scalars: &[u64] = &[];
        execute_subprograms::<0, 0, 11, 2, 0>(
            &PROGRAM,
            &SUBPROGRAMS,
            &SCALAR_CALLS,
            0,
            &mut scalars,
        )
    }

    #[inline(never)]
    fn stack_arg_load_after_call(scalars: &mut &[u64]) -> u64 {
        const PROGRAM: [u64; 11] = [
            instruction(0xb7, 1, 0, 0, 1),
            instruction(0xb7, 2, 0, 0, 2),
            instruction(0xb7, 3, 0, 0, 3),
            instruction(0xb7, 4, 0, 0, 4),
            instruction(0xb7, 5, 0, 0, 5),
            instruction(0x7a, 11, 0, -8, 6),
            instruction(0x85, 0, 1, 0, 1),
            instruction(0x95, 0, 0, 0, 0),
            // Original callee instructions.
            instruction(0x85, 0, 0, 0, 7),
            instruction(0x79, 0, 11, 8, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        const SUBPROGRAMS: [u64; 2] =
            [subprogram(0, &[]), subprogram(8, &[Argument::Scalar32; 6])];
        const SCALAR_CALLS: [u64; 1] = [scalar_call(8, 7)];
        // Each bound CALL consumes the next independent scalar at its actual
        // PC.
        execute_subprograms::<0, 0, 11, 2, 1>(
            &PROGRAM,
            &SUBPROGRAMS,
            &SCALAR_CALLS,
            0,
            scalars,
        )
    }

    #[inline(never)]
    fn stack_arg_pruning_load_after_call(
        random: u64,
        scalars: &mut &[u64],
    ) -> u64 {
        const PROGRAM: [u64; 13] = [
            instruction(0xbf, 1, 0, 0, 0),
            instruction(0xb7, 2, 0, 0, 2),
            instruction(0xb7, 3, 0, 0, 3),
            instruction(0xb7, 4, 0, 0, 4),
            instruction(0xb7, 5, 0, 0, 5),
            instruction(0x7a, 11, 0, -8, 6),
            instruction(0x85, 0, 1, 0, 1),
            instruction(0x95, 0, 0, 0, 0),
            // Original callee instructions.
            instruction(0x65, 1, 0, 1, 0),
            instruction(0x05, 0, 0, 1, 0),
            instruction(0x85, 0, 0, 0, 7),
            instruction(0x79, 0, 11, 8, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        const SUBPROGRAMS: [u64; 2] =
            [subprogram(0, &[]), subprogram(8, &[Argument::Scalar32; 6])];
        const SCALAR_CALLS: [u64; 1] = [scalar_call(10, 7)];
        // The existing random input supplies the original entry CALL result in
        // R0. Each bound CALL consumes the next independent scalar at its
        // actual PC.
        execute_subprograms::<8, 1, 13, 2, 1>(
            &PROGRAM,
            &SUBPROGRAMS,
            &SCALAR_CALLS,
            random,
            scalars,
        )
    }

    breaks!(
        stack_arg_load_after_store,
        stack_arg_load_after_call,
        stack_arg_pruning_load_after_call     => [LinuxSafe, XDP]
    );
};

/// Slot initialization across calls from
/// `progs/verifier_stack_arg_order.c`. The callee retains its two
/// incoming loads and EXIT. One root calls with zero written slots;
/// the other writes -8/-16 once and preserves both consecutive CALLs.
/// The pointer argument carries the original scalar-zero bits.
const _: () = {
    #[inline(never)]
    fn stack_arg_read_without_write_1() -> u64 {
        const PROGRAM: [u64; 10] = [
            instruction(0xb7, 1, 0, 0, 0),
            instruction(0xb7, 2, 0, 0, 0),
            instruction(0xb7, 3, 0, 0, 0),
            instruction(0xb7, 4, 0, 0, 0),
            instruction(0xb7, 5, 0, 0, 0),
            instruction(0x85, 0, 1, 0, 1),
            instruction(0x95, 0, 0, 0, 0),
            // Original callee instructions.
            instruction(0x79, 0, 11, 8, 0),
            instruction(0x79, 1, 11, 16, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        const SUBPROGRAMS: [u64; 2] = [
            subprogram(0, &[]),
            subprogram(
                7,
                &[
                    Argument::Pointer,
                    Argument::Scalar32,
                    Argument::Scalar32,
                    Argument::Scalar32,
                    Argument::Scalar32,
                    Argument::Scalar32,
                    Argument::Scalar32,
                ],
            ),
        ];
        const SCALAR_CALLS: [u64; 0] = [];
        let mut scalars: &[u64] = &[];
        execute_subprograms::<0, 0, 10, 2, 0>(
            &PROGRAM,
            &SUBPROGRAMS,
            &SCALAR_CALLS,
            0,
            &mut scalars,
        )
    }

    #[inline(never)]
    fn stack_arg_read_without_write_2() -> u64 {
        const PROGRAM: [u64; 13] = [
            instruction(0xb7, 1, 0, 0, 0),
            instruction(0xb7, 2, 0, 0, 0),
            instruction(0xb7, 3, 0, 0, 0),
            instruction(0xb7, 4, 0, 0, 0),
            instruction(0xb7, 5, 0, 0, 0),
            instruction(0x7a, 11, 0, -8, 0),
            instruction(0x7a, 11, 0, -16, 0),
            instruction(0x85, 0, 1, 0, 2),
            instruction(0x85, 0, 1, 0, 1),
            instruction(0x95, 0, 0, 0, 0),
            // Original callee instructions.
            instruction(0x79, 0, 11, 8, 0),
            instruction(0x79, 1, 11, 16, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        const SUBPROGRAMS: [u64; 2] = [
            subprogram(0, &[]),
            subprogram(
                10,
                &[
                    Argument::Pointer,
                    Argument::Scalar32,
                    Argument::Scalar32,
                    Argument::Scalar32,
                    Argument::Scalar32,
                    Argument::Scalar32,
                    Argument::Scalar32,
                ],
            ),
        ];
        const SCALAR_CALLS: [u64; 0] = [];
        let mut scalars: &[u64] = &[];
        execute_subprograms::<0, 0, 13, 2, 0>(
            &PROGRAM,
            &SUBPROGRAMS,
            &SCALAR_CALLS,
            0,
            &mut scalars,
        )
    }

    breaks!(
        stack_arg_read_without_write_1,
        stack_arg_read_without_write_2     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_stack_arg_order.c:170`.
const _: () = {
    #[inline(never)]
    fn dummy_test() -> u64 {
        0
    }

    holds!(dummy_test      => [LinuxSafe, XDP]);
};

/// `progs/stack_arg_fail.c`: seven complete R11 instruction streams.
/// They retain the ALU destination, four store bases at offsets -8, -4,
/// +8 and 0, and two load bases at offsets -8 and +8. The 32-bit and
/// 64-bit memory widths and each original MOV64/EXIT ending stay explicit.
const _: () = {
    #[inline(never)]
    fn r11_alu_reject() -> u64 {
        execute(&[
            0x0000_0001_0000_0b07,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn r11_store_non_dw() -> u64 {
        execute(&[
            0x0000_0000_fff8_1b63,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn r11_store_unaligned() -> u64 {
        execute(&[
            0x0000_0000_fffc_1b7b,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn r11_store_positive_off() -> u64 {
        execute(&[
            0x0000_0000_0008_1b7b,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn r11_load_negative_off() -> u64 {
        execute(&[0x0000_0000_fff8_b079, 0x0000_0000_0000_0095])
    }

    #[inline(never)]
    fn r11_load_non_dw() -> u64 {
        execute(&[0x0000_0000_0008_b061, 0x0000_0000_0000_0095])
    }

    #[inline(never)]
    fn r11_store_zero_off() -> u64 {
        execute(&[
            0x0000_0000_0000_1b7b,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ])
    }

    breaks!(
        r11_alu_reject,
        r11_store_non_dw,
        r11_store_unaligned,
        r11_store_positive_off,
        r11_load_negative_off,
        r11_load_non_dw,
        r11_store_zero_off     => [LinuxSafe, XDP]
    );
};

/// `progs/stack_arg_fail.c`, `dummy_test`: the constant-return fallback
/// yields 0. This pure function retains that return value.
const _: () = {
    #[inline(never)]
    fn test_stack_arg_big() -> u64 {
        0
    }

    holds!(test_stack_arg_big      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `verifier/calls.c:292`.
const _: () = {
    #[inline(never)]
    fn subprog_3() -> u64 {
        2
    }

    #[inline(never)]
    fn calls_basic_sanity() -> u64 {
        subprog_3();
        1
    }

    #[inline(never)]
    fn calls_not_on_unprivileged() -> u64 {
        subprog_3();
        1
    }

    holds!(calls_basic_sanity, calls_not_on_unprivileged      => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:318`, `:343` and `:367`, "calls: div by 0 in subprog",
/// "calls: multiple ret types in subprog 1" and "calls: multiple ret types
/// in subprog 2": a `tc` program calls the local function at insn 10 with
/// the context and compares its answer plus 8 with `data_end` (80) before a
/// 1-byte load through it, then returns 1. The local function divides `w3 =
/// 1` by `w2 = 0` and returns `data` (76); returns `data`, or 42 where
/// `data` stands 0; or returns `data`, or where `data` stands 0, the value
/// of `map_hash_8b` for the zero key (`data` where the lookup answers null)
/// moved by 64. `.result = ACCEPT, .retval = 1`, `.result = REJECT, .errstr
/// = "R0 invalid mem access 'scalar'"` and `.result = REJECT, .errstr = "R0
/// min value is outside of the allowed memory range"`: the kernel loads the
/// first program and ends the other two.
const _: () = {
    #[inline(never)]
    fn subprog_10_div(packet: &[u8]) -> *const u8 {
        let w2: u32 = 0;
        let mut w3: u32 = 1;
        w3 = div32(w3, w2);
        let _ = w3;
        packet.as_ptr()
    }

    #[inline(never)]
    fn calls_div_by_0_in_subprog(packet: &[u8]) -> u64 {
        let r0 = subprog_10_div(packet);
        let r1 = packet.as_ptr_range().end;
        let mut r2 = r0;
        r2 = r2.wrapping_add(8);
        'insn8: {
            if r2 > r1 {
                break 'insn8;
            }
            let _r0 = load8(r0, 0);
        }
        1
    }

    #[inline(never)]
    fn subprog_10_scalar(packet: &[u8]) -> *const u8 {
        let r0 = packet.as_ptr();
        if !r0.is_null() {
            return r0;
        }
        ptr::with_exposed_provenance(42)
    }

    #[inline(never)]
    fn calls_multiple_ret_types_in_subprog_1(packet: &[u8]) -> u64 {
        let r0 = subprog_10_scalar(packet);
        let r1 = packet.as_ptr_range().end;
        let mut r2 = r0;
        r2 = r2.wrapping_add(8);
        'insn8: {
            if r2 > r1 {
                break 'insn8;
            }
            let _r0 = load8(r0, 0);
        }
        1
    }

    #[inline(never)]
    fn subprog_10_value(packet: &[u8], value: Option<&[u8; 8]>) -> *const u8 {
        let mut r0 = packet.as_ptr();
        if !r0.is_null() {
            return r0;
        }
        let _key: u64 = 0;
        'insn21: {
            if let Some(value) = value {
                r0 = value.as_ptr();
                break 'insn21;
            }
            r0 = packet.as_ptr();
        }
        r0.wrapping_add(64)
    }

    #[inline(never)]
    fn calls_multiple_ret_types_in_subprog_2(
        packet: &[u8],
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let r0 = subprog_10_value(packet, value);
        let r1 = packet.as_ptr_range().end;
        let mut r2 = r0;
        r2 = r2.wrapping_add(8);
        'insn8: {
            if r2 > r1 {
                break 'insn8;
            }
            let _r0 = load8(r0, 0);
        }
        1
    }

    holds!(calls_div_by_0_in_subprog      => [LinuxSafe, XDP]);
    breaks!(
        calls_multiple_ret_types_in_subprog_1,
        calls_multiple_ret_types_in_subprog_2     => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:400` to `:454`: complete local-call encodings
/// for overlapping caller/callee ranges, three relative calls by -2,
/// source field 3, offset -1 and a call to its own instruction.
/// The source rejects cross-function jumps and reserved CALL fields;
/// self-recursion reports "the call stack of 9 frames is too deep".
const _: () = {
    #[inline(never)]
    fn calls_overlapping_caller_callee() -> u64 {
        execute(&[
            0x0000_0000_0000_1085,
            0x0000_0001_0000_00b7,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn calls_wrong_recursive_calls() -> u64 {
        execute(&[
            0x0000_0000_0004_0005,
            0x0000_0000_0004_0005,
            0xffff_fffe_0000_1085,
            0xffff_fffe_0000_1085,
            0xffff_fffe_0000_1085,
            0x0000_0001_0000_00b7,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn calls_wrong_src_reg() -> u64 {
        execute(&[
            0x0000_0000_0000_3085,
            0x0000_0001_0000_00b7,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn calls_wrong_off_value() -> u64 {
        execute(&[
            0x0000_0002_ffff_1085,
            0x0000_0001_0000_00b7,
            0x0000_0000_0000_0095,
            0x0000_0002_0000_00b7,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn calls_jump_back_loop() -> u64 {
        execute(&[
            0xffff_ffff_0000_1085,
            0x0000_0001_0000_00b7,
            0x0000_0000_0000_0095,
        ])
    }

    breaks!(
        calls_overlapping_caller_callee,
        calls_wrong_recursive_calls,
        calls_wrong_src_reg,
        calls_wrong_off_value,
        calls_jump_back_loop     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `verifier/calls.c:462`.
const _: () = {
    #[inline(never)]
    fn calls_conditional_call() -> u64 {
        execute(&[
            0x0000_0000_0008_1061,
            0x0000_0000_0003_0015,
            0x0000_0002_0000_1085,
            0x0000_0001_0000_00b7,
            0x0000_0000_0000_0095,
            0x0000_0002_0000_00b7,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn subprog_7() -> u64 {
        3
    }

    #[inline(never)]
    fn calls_conditional_call_2(context: &[u64; 1024]) -> u64 {
        let r0 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        if r0 == 0 {
            return 2;
        }
        subprog_7();
        1
    }

    #[inline(never)]
    fn calls_conditional_call_3(context: &[u64; 24]) -> u64 {
        let mut r0 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        loop {
            if r0 == 0 {
                r0 = 1;
                continue;
            }
            break;
        }
        let _r0: u64 = 3;
        1
    }

    #[inline(never)]
    fn calls_conditional_call_4(context: &[u64; 1024]) -> u64 {
        let r0 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        if r0 == 0 {
            let _r0: u64 = 1;
        }
        subprog_7();
        1
    }

    #[inline(never)]
    fn calls_conditional_call_5(context: &[u64; 24]) -> u64 {
        let mut r0 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        loop {
            if r0 == 0 {
                r0 = 1;
                continue;
            }
            break;
        }
        subprog_7();
        1
    }

    #[inline(never)]
    fn subprog_5(context: &[u64; 24]) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 8)
    }

    #[inline(never)]
    fn calls_conditional_call_6(context: &[u64; 24]) -> u64 {
        let r6 = context;
        loop {
            let r1 = r6;
            let r0 = subprog_5(r1);
            if r0 != 0 {
                return r0;
            }
        }
    }

    holds!(
        calls_conditional_call_2,
        calls_conditional_call_4     => [LinuxSafe, XDP]
    );
    holds!(
        calls_conditional_call_5,
        calls_conditional_call_3     => [LinuxSafe, XDP]
    );
    breaks!(
        calls_conditional_call,
        calls_conditional_call_6     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `verifier/calls.c:566`.
/// The raw local-call positive returns 2 from its callee. The empty
/// callee exits with R0 unwritten; the wrong-argument callee reads R2
/// before a write. The pointer-return pair below retains its address
/// exit and matching scalar-return companion.
const _: () = {
    #[inline(never)]
    fn calls_using_r0_returned_by_callee() -> u64 {
        let result = execute(&[
            0x0000_0001_0000_1085,
            0x0000_0000_0000_0095,
            0x0000_0002_0000_00b7,
            0x0000_0000_0000_0095,
        ]);
        assert!(result == 2);
        result
    }

    #[inline(never)]
    fn calls_using_uninit_r0_from_callee() -> u64 {
        execute(&[
            0x0000_0001_0000_1085,
            0x0000_0000_0000_0095,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn subprog_2_len(context: &[u64; 24]) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 0)
    }

    #[inline(never)]
    fn calls_callee_is_using_r1(context: &[u64; 24]) -> u64 {
        subprog_2_len(context)
    }

    #[inline(never)]
    fn subprog_2_args1(r1: *const u8) -> u64 {
        let r0 = r1;
        address(r0)
    }

    #[inline(never)]
    fn calls_callee_using_args1(context: &[u64; 24]) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        subprog_2_args1(context)
    }

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn calls_callee_using_args1_scalar_return(context: &[u64; 24]) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r0 = subprog_2_args1(context);
        r0.wrapping_sub(address(context))
    }

    #[inline(never)]
    fn calls_callee_using_wrong_args2() -> u64 {
        execute(&[
            0x0000_0001_0000_1085,
            0x0000_0000_0000_0095,
            0x0000_0000_0000_20bf,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn subprog_6_two_args(r1: u64, r2: u64) -> u64 {
        let mut r0 = r1;
        r0 = r0.wrapping_add(r2);
        r0
    }

    #[inline(never)]
    fn calls_callee_using_two_args(context: &[u64; 24]) -> u64 {
        let r6 = ptr::from_ref(context).cast::<u8>();
        let r1 = load32(r6, 0);
        let r2 = load32(r6, 0);
        subprog_6_two_args(r1, r2)
    }

    holds!(
        calls_using_r0_returned_by_callee,
        calls_callee_is_using_r1,
        calls_callee_using_two_args     => [LinuxSafe, XDP]);
    holds!(calls_callee_using_args1_scalar_return      => [LinuxSafe, XDP]);
    breaks!(
        calls_using_uninit_r0_from_callee,
        calls_callee_using_wrong_args2     => [LinuxSafe, XDP]
    );

    breaks!(calls_callee_using_args1 => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `verifier/calls.c:672`.
const _: () = {
    #[inline(never)]
    fn subprog_12(r1: *const u8) -> u64 {
        let mut r0: u64 = 0;
        'insn15: {
            if r1.is_null() {
                break 'insn15;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn calls_ptr_null_check_in_subprog(value: Option<&[u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let r0 = value.map_or(ptr::null(), |value| value.as_ptr());
        let r1 = r0;
        let r6 = r0;
        let mut r0 = subprog_12(r1);
        'insn11: {
            if r0 == 0 {
                break 'insn11;
            }
            r0 = load8(r6, 0);
        }
        r0
    }

    holds!(calls_ptr_null_check_in_subprog      => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:697`, "calls: two calls with args": the main program
/// calls the local function at insn 2, which keeps the context in `r6`,
/// calls the function at insn 10 (`len`, 0) twice and returns the sum.
/// `BPF_PROG_TYPE_SCHED_CLS`, `.result = ACCEPT, .retval = TEST_DATA_LEN +
/// TEST_DATA_LEN`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn subprog_10(context: &[u64; 24]) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 0)
    }

    #[inline(never)]
    fn subprog_2(context: &[u64; 24]) -> u64 {
        let r6 = context;
        let r0 = subprog_10(context);
        let mut r7 = r0;
        let r1 = r6;
        let r0 = subprog_10(r1);
        r7 = r7.wrapping_add(r0);
        r7
    }

    #[inline(never)]
    fn calls_two_calls_with_args(context: &[u64; 24]) -> u64 {
        subprog_2(context)
    }

    holds!(calls_two_calls_with_args      => [LinuxSafe, XDP]);
};

/// The eleven-slot streams from `verifier/calls.c:718` and `:737` retain
/// both local CALLs and all EXITs. R2 carries the entry-frame pointer through
/// the functions at slots 4 and 7. The final eight-byte store of 42 reaches
/// entry-frame offset -192 through three additions of -64, or offset -187
/// through additions of -63, -61 and -63. The latter retains the original
/// alignment boundary.
const _: () = {
    #[inline(never)]
    fn calls_calls_with_stack_arith() -> u64 {
        const PROGRAM: [u64; 11] = [
            instruction(0xbf, 2, 10, 0, 0),
            instruction(0x07, 2, 0, 0, -64),
            instruction(0x85, 0, 1, 0, 1),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x07, 2, 0, 0, -64),
            instruction(0x85, 0, 1, 0, 1),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x07, 2, 0, 0, -64),
            instruction(0xb7, 0, 0, 0, 42),
            instruction(0x7b, 2, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 42);
        result
    }

    #[inline(never)]
    fn calls_calls_with_misaligned_stack_access() -> u64 {
        const PROGRAM: [u64; 11] = [
            instruction(0xbf, 2, 10, 0, 0),
            instruction(0x07, 2, 0, 0, -63),
            instruction(0x85, 0, 1, 0, 1),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x07, 2, 0, 0, -61),
            instruction(0x85, 0, 1, 0, 1),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x07, 2, 0, 0, -63),
            instruction(0xb7, 0, 0, 0, 42),
            instruction(0x7b, 2, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    holds!(calls_calls_with_stack_arith => [LinuxSafe, XDP]);
    breaks!(calls_calls_with_misaligned_stack_access => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:757` and `:771`, "calls: calls control flow, jump
/// test" and "calls: calls control flow, jump test 2": `r0 = 42; goto +2`
/// lands on `goto -3`, which lands on `r0 = 43; goto +1` and the exit; the
/// second program holds a call of insn 2 in place of `goto -3`, so the
/// first jump crosses into that local function. `.result = ACCEPT, .retval
/// = 43` and `.result = REJECT, .errstr = "jump out of range from insn 1 to
/// 4"`: the kernel loads the first program and ends the second.
const _: () = {
    #[inline(never)]
    fn calls_calls_control_flow_jump_test() -> u64 {
        let result = execute(&[
            0x0000_002a_0000_00b7,
            0x0000_0000_0002_0005,
            0x0000_002b_0000_00b7,
            0x0000_0000_0001_0005,
            0x0000_0000_fffd_0005,
            0x0000_0000_0000_0095,
        ]);
        assert!(result == 43);
        result
    }

    #[inline(never)]
    fn calls_calls_control_flow_jump_test_2() -> u64 {
        execute(&[
            0x0000_002a_0000_00b7,
            0x0000_0000_0002_0005,
            0x0000_002b_0000_00b7,
            0x0000_0000_0001_0005,
            0xffff_fffd_0000_1085,
            0x0000_0000_0000_0095,
        ])
    }

    holds!(calls_calls_control_flow_jump_test      => [LinuxSafe, XDP]);
    breaks!(calls_calls_control_flow_jump_test_2      => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:784` to `:925`: cross-function jumps,
/// self/caller recursion reaching a rejected ninth frame, unreachable
/// instructions, out-of-range call destinations and subprogram endings.
/// The unreachable program retains all eight slots, including slots 6
/// and 7 after EXIT. The LDDW program retains both immediate slots and
/// the calls targeting its first and continuation slots.
const _: () = {
    #[inline(never)]
    fn calls_two_calls_with_bad_jump() -> u64 {
        execute(&[
            0x0000_0001_0000_1085,
            0x0000_0000_0000_0095,
            0x0000_0000_0000_16bf,
            0x0000_0006_0000_1085,
            0x0000_0000_0000_07bf,
            0x0000_0000_0000_61bf,
            0x0000_0003_0000_1085,
            0x0000_0000_0000_070f,
            0x0000_0000_0000_70bf,
            0x0000_0000_0000_0095,
            0x0000_0000_0000_1061,
            0x0000_0000_fffd_0015,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn calls_recursive_call_test1() -> u64 {
        execute(&[
            0x0000_0001_0000_1085,
            0x0000_0000_0000_0095,
            0xffff_ffff_0000_1085,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn calls_recursive_call_test2() -> u64 {
        execute(&[
            0x0000_0001_0000_1085,
            0x0000_0000_0000_0095,
            0xffff_fffd_0000_1085,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn calls_unreachable_code() -> u64 {
        execute(&[
            0x0000_0001_0000_1085,
            0x0000_0000_0000_0095,
            0x0000_0001_0000_1085,
            0x0000_0000_0000_0095,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn calls_invalid_call() -> u64 {
        execute(&[
            0x0000_0001_0000_1085,
            0x0000_0000_0000_0095,
            0xffff_fffc_0000_1085,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn calls_invalid_call_2() -> u64 {
        execute(&[
            0x0000_0001_0000_1085,
            0x0000_0000_0000_0095,
            0x7fff_ffff_0000_1085,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn calls_jumping_across_function_bodies_test1() -> u64 {
        execute(&[
            0x0000_0002_0000_1085,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
            0x0000_0000_fffd_0115,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn calls_jumping_across_function_bodies_test2() -> u64 {
        execute(&[
            0x0000_0000_0003_0115,
            0x0000_0002_0000_1085,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn calls_call_without_exit() -> u64 {
        execute(&[
            0x0000_0001_0000_1085,
            0x0000_0000_0000_0095,
            0x0000_0001_0000_1085,
            0x0000_0000_0000_0095,
            0x0000_0000_0000_00b7,
            0x0000_0000_fffe_0115,
        ])
    }

    #[inline(never)]
    fn calls_call_into_middle_of_ld_imm64() -> u64 {
        execute(&[
            0x0000_0003_0000_1085,
            0x0000_0003_0000_1085,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
            0x0000_0000_0000_0018,
            0x0000_0000_0000_0000,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn calls_call_into_middle_of_other_call() -> u64 {
        execute(&[
            0x0000_0003_0000_1085,
            0x0000_0003_0000_1085,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_00b7,
            0x0000_0000_0000_0095,
        ])
    }

    breaks!(
        calls_two_calls_with_bad_jump,
        calls_recursive_call_test1,
        calls_recursive_call_test2,
        calls_unreachable_code,
        calls_invalid_call,
        calls_invalid_call_2,
        calls_jumping_across_function_bodies_test1,
        calls_jumping_across_function_bodies_test2,
        calls_call_without_exit,
        calls_call_into_middle_of_ld_imm64,
        calls_call_into_middle_of_other_call     => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:963`: the subprogram at slot 2 ends with
/// `MOV64 R0, R0` at slot 9 and falls through into the subprogram at slot
/// 10. The complete stream retains all three calls and the final load.
const _: () = {
    #[inline(never)]
    fn calls_two_calls_with_bad_fallthrough() -> u64 {
        execute(&[
            0x0000_0001_0000_1085,
            0x0000_0000_0000_0095,
            0x0000_0000_0000_16bf,
            0x0000_0006_0000_1085,
            0x0000_0000_0000_07bf,
            0x0000_0000_0000_61bf,
            0x0000_0003_0000_1085,
            0x0000_0000_0000_070f,
            0x0000_0000_0000_70bf,
            0x0000_0000_0000_00bf,
            0x0000_0000_0000_1061,
            0x0000_0000_0000_0095,
        ])
    }

    breaks!(calls_two_calls_with_bad_fallthrough      => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:984` and `:1006`, "calls: two calls with stack read"
/// and "calls: two calls with stack write": an XDP program writes 8 zero
/// bytes at `r10 - 8` and hands `r10 - 8` to a local function, which hands
/// it twice to a function that loads 4 bytes through it and returns the
/// sum; the second program also hands `r10 - 16`, into which the middle
/// function stores the sum, and the main program returns the 8 bytes at
/// `r10 - 16`. `.result = ACCEPT` (twice): the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn subprog_13(r1: *const u8) -> u64 {
        load32(r1, 0)
    }

    #[inline(never)]
    fn subprog_5(r1: *const u8) -> u64 {
        let r6 = r1;
        let r0 = subprog_13(r1);
        let mut r7 = r0;
        let r1 = r6;
        let r0 = subprog_13(r1);
        r7 = r7.wrapping_add(r0);
        r7
    }

    #[inline(never)]
    fn calls_two_calls_with_stack_read() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        subprog_5(r1)
    }

    #[inline(never)]
    fn subprog_17(r1: *const u8) -> u64 {
        load32(r1, 0)
    }

    #[inline(never)]
    fn subprog_8(r1: *const u8, r2: *mut u8) -> u64 {
        let r6 = r1;
        let r7 = r2;
        let r0 = subprog_17(r1);
        let mut r8 = r0;
        let r1 = r6;
        let r0 = subprog_17(r1);
        r8 = r8.wrapping_add(r0);
        let r0 = r8;
        store64(r7, 0, r0);
        r0
    }

    #[inline(never)]
    fn calls_two_calls_with_stack_write() -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        store64(r10, -8, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_8(r1, r2);
        load64(r10, -16)
    }

    holds!(
        calls_two_calls_with_stack_read,
        calls_two_calls_with_stack_write     => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:1040` and `:1057`, "calls: stack overflow using two
/// frames (pre-call access)" and "... (post-call access)": an XDP program
/// stores a zero byte at `r10 - 300` before or after a call of a local
/// function that stores a zero byte at its own `r10 - 300` and returns 0.
/// `.result = REJECT`, `.errstr = "combined stack size"` (twice): the kernel
/// ends both loads, the two frames holding 600 bytes past the 512 of one
/// call chain.
const _: () = {
    #[inline(never)]
    fn subprog_3() -> u64 {
        let mut frame = [0_u8; 300];
        let r10 = frame.as_mut_ptr().wrapping_add(300);
        store8(r10, -300, 0);
        0
    }

    #[inline(never)]
    fn calls_stack_overflow_using_two_frames_pre_call_access() -> u64 {
        let mut frame = [0_u8; 300];
        let r10 = frame.as_mut_ptr().wrapping_add(300);
        store8(r10, -300, 0);
        subprog_3()
    }

    #[inline(never)]
    fn calls_stack_overflow_using_two_frames_post_call_access() -> u64 {
        let mut frame = [0_u8; 300];
        let r10 = frame.as_mut_ptr().wrapping_add(300);
        let r0 = subprog_3();
        store8(r10, -300, 0);
        r0
    }

    breaks!(
        calls_stack_overflow_using_two_frames_pre_call_access,
        calls_stack_overflow_using_two_frames_post_call_access     => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:1074` and `:1107`, "calls: stack depth check using
/// three frames. test1" and "... test2": the main program calls A and B,
/// B calls A, and each function stores a zero byte at the bottom of its
/// frame: main 32, A 256 and B 64 bytes, or main 32, A 64 and B 256 bytes,
/// so the deepest chain (main, B, A) holds 352 bytes. `.result =
/// VERBOSE_ACCEPT, .errstr = "stack depth max 352\tsubprog 0 (<unknown>)
/// main insns_self \t insns_total \t stack 32\tsubprog 1 (<unknown>) static
/// insns_self \t insns_total \t stack 256\tsubprog 2 (<unknown>) static
/// insns_self \t insns_total \t stack 64"` and `.result = ACCEPT`: the
/// kernel loads both XDP programs.
const _: () = {
    #[inline(never)]
    fn a_256() {
        let mut frame = [0_u8; 256];
        let r10 = frame.as_mut_ptr().wrapping_add(256);
        store8(r10, -256, 0);
    }

    #[inline(never)]
    fn b_64() {
        a_256();
        let mut frame = [0_u8; 64];
        let r10 = frame.as_mut_ptr().wrapping_add(64);
        store8(r10, -64, 0);
    }

    #[inline(never)]
    fn calls_stack_depth_check_using_three_frames_test1() -> u64 {
        a_256();
        b_64();
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store8(r10, -32, 0);
        0
    }

    #[inline(never)]
    fn a_64() {
        let mut frame = [0_u8; 64];
        let r10 = frame.as_mut_ptr().wrapping_add(64);
        store8(r10, -64, 0);
    }

    #[inline(never)]
    fn b_256() {
        a_64();
        let mut frame = [0_u8; 256];
        let r10 = frame.as_mut_ptr().wrapping_add(256);
        store8(r10, -256, 0);
    }

    #[inline(never)]
    fn calls_stack_depth_check_using_three_frames_test2() -> u64 {
        a_64();
        b_256();
        let mut frame = [0_u8; 32];
        let r10 = frame.as_mut_ptr().wrapping_add(32);
        store8(r10, -32, 0);
        0
    }

    holds!(
        calls_stack_depth_check_using_three_frames_test1,
        calls_stack_depth_check_using_three_frames_test2     => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:1130`, "calls: stack depth check using three frames.
/// test3": the main program (64 bytes) calls A and B with the context
/// pointer, then stores a zero byte at `r10 - 64` past `if r6 >= 0`; A stores
/// a zero byte at `r10 - 224` where `r1 < 10` before its exit; B calls A
/// where `r1 <= 2` and stores a zero byte at `r10 - 256`. `.result =
/// REJECT`, `.errstr = "combined stack"`: the kernel ends the load, the
/// chain main, B, A holding 544 bytes.
const _: () = {
    #[inline(never)]
    fn a(r1: *const u8) {
        let mut frame = [0_u8; 224];
        let r10 = frame.as_mut_ptr().wrapping_add(224);
        if address(r1) < 10 {
            store8(r10, -224, 0);
        }
    }

    #[inline(never)]
    fn b(r1: *const u8) {
        let mut frame = [0_u8; 256];
        let r10 = frame.as_mut_ptr().wrapping_add(256);
        if address(r1) <= 2 {
            a(r1);
        }
        store8(r10, -256, 0);
    }

    #[inline(never)]
    #[allow(unused_comparisons)]
    fn calls_stack_depth_check_using_three_frames_test3(
        context: &[u32; 6],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 64];
        let r10 = frame.as_mut_ptr().wrapping_add(64);
        let r6 = context;
        a(context);
        let r1 = r6;
        b(r1);
        'insn6: {
            if address(r6) >= 0 {
                break 'insn6;
            }
            store8(r10, -64, 0);
        }
        0
    }

    breaks!(calls_stack_depth_check_using_three_frames_test3      => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:1160`, "calls: stack depth check using three frames.
/// test4": `func1(0); func1(1); func2(1)`, where `func1` (A) stores a zero
/// byte at `r10 - 300` for a non-zero argument and calls `func2` (B) for
/// zero, and `func2` stores a zero byte at `r10 - 300` for a non-zero
/// argument. `.result = REJECT`, `.errstr = "combined stack"`: the kernel
/// ends the load, the chain main, A, B holding 600 bytes.
const _: () = {
    #[inline(never)]
    fn b(r1: u64) {
        let mut frame = [0_u8; 300];
        let r10 = frame.as_mut_ptr().wrapping_add(300);
        if r1 != 0 {
            store8(r10, -300, 0);
        }
    }

    #[inline(never)]
    fn a(r1: u64) {
        let mut frame = [0_u8; 300];
        let r10 = frame.as_mut_ptr().wrapping_add(300);
        if r1 == 0 {
            b(r1);
            return;
        }
        store8(r10, -300, 0);
    }

    #[inline(never)]
    fn calls_stack_depth_check_using_three_frames_test4() -> u64 {
        a(0);
        a(1);
        b(1);
        0
    }

    breaks!(calls_stack_depth_check_using_three_frames_test4      => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:1205`, "calls: stack depth check using three frames.
/// test5": the main program calls A, and each of A to O calls the next
/// function, so P, which returns 0, runs in the 17th frame. `.result =
/// REJECT`, `.errstr = "call stack"`: the kernel ends the load, a call chain
/// holding at most 8 frames.
const _: () = {
    #[inline(never)]
    fn p() -> u64 {
        0
    }

    #[inline(never)]
    fn o() -> u64 {
        p()
    }

    #[inline(never)]
    fn n() -> u64 {
        o()
    }

    #[inline(never)]
    fn m() -> u64 {
        n()
    }

    #[inline(never)]
    fn l() -> u64 {
        m()
    }

    #[inline(never)]
    fn k() -> u64 {
        l()
    }

    #[inline(never)]
    fn j() -> u64 {
        k()
    }

    #[inline(never)]
    fn i() -> u64 {
        j()
    }

    #[inline(never)]
    fn h() -> u64 {
        i()
    }

    #[inline(never)]
    fn g() -> u64 {
        h()
    }

    #[inline(never)]
    fn f() -> u64 {
        g()
    }

    #[inline(never)]
    fn e() -> u64 {
        f()
    }

    #[inline(never)]
    fn d() -> u64 {
        e()
    }

    #[inline(never)]
    fn c() -> u64 {
        d()
    }

    #[inline(never)]
    fn b() -> u64 {
        c()
    }

    #[inline(never)]
    fn a() -> u64 {
        b()
    }

    #[inline(never)]
    fn calls_stack_depth_check_using_three_frames_test5() -> u64 {
        a()
    }

    breaks!(calls_stack_depth_check_using_three_frames_test5      => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:1264`, "calls: stack depth check in dead code": the
/// main program calls A with `r1 = 0`, and A calls B only where `r1` stands
/// non-zero; B to O each call the next function, and P returns 0. `.result
/// = REJECT`, `.errstr = "call stack"`: the kernel ends the load, the call
/// chain on the dead path holding 17 frames.
const _: () = {
    #[inline(never)]
    fn p() -> u64 {
        0
    }

    #[inline(never)]
    fn o() -> u64 {
        p()
    }

    #[inline(never)]
    fn n() -> u64 {
        o()
    }

    #[inline(never)]
    fn m() -> u64 {
        n()
    }

    #[inline(never)]
    fn l() -> u64 {
        m()
    }

    #[inline(never)]
    fn k() -> u64 {
        l()
    }

    #[inline(never)]
    fn j() -> u64 {
        k()
    }

    #[inline(never)]
    fn i() -> u64 {
        j()
    }

    #[inline(never)]
    fn h() -> u64 {
        i()
    }

    #[inline(never)]
    fn g() -> u64 {
        h()
    }

    #[inline(never)]
    fn f() -> u64 {
        g()
    }

    #[inline(never)]
    fn e() -> u64 {
        f()
    }

    #[inline(never)]
    fn d() -> u64 {
        e()
    }

    #[inline(never)]
    fn c() -> u64 {
        d()
    }

    #[inline(never)]
    fn b() -> u64 {
        c()
    }

    #[inline(never)]
    fn a(r1: u64) -> u64 {
        'insn5: {
            if r1 == 0 {
                break 'insn5;
            }
            b();
        }
        0
    }

    #[inline(never)]
    fn calls_stack_depth_check_in_dead_code() -> u64 {
        let r1: u64 = 0;
        a(r1)
    }

    breaks!(calls_stack_depth_check_in_dead_code      => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:1326`, `:1342` and `:1359`, "calls: spill into caller
/// stack frame", "calls: write into caller stack frame" and "calls: write
/// into callee stack frame": a local function spills its argument `r1 = r10
/// - 8` of the caller into that slot; stores 42 as 8 bytes there, which the
/// caller loads and returns; and returns its own `r10 - 8`, into which the
/// caller stores 42. `.result = REJECT, .errstr = "cannot spill"`, `.result
/// = ACCEPT, .retval = 42` and `.result = REJECT, .errstr = "cannot return
/// stack pointer"`: the kernel loads the second XDP program and ends the
/// other two.
const _: () = {
    #[inline(never)]
    fn subprog_5(r1: *mut u8) -> u64 {
        spill(r1, r1);
        0
    }

    #[inline(never)]
    fn calls_spill_into_caller_stack_frame() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        subprog_5(r1)
    }

    #[inline(never)]
    fn subprog_6(r1: *mut u8) -> u64 {
        store64(r1, 0, 42);
        0
    }

    #[inline(never)]
    fn calls_write_into_caller_stack_frame() -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let r6 = r1;
        subprog_6(r1);
        load64(r6, 0)
    }

    #[inline(never)]
    fn subprog_3() -> *mut u8 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r0 = r10;
        r0 = r0.wrapping_offset(-8);
        r0
    }

    #[inline(never)]
    fn calls_write_into_callee_stack_frame() -> u64 {
        let r0 = subprog_3();
        store64(r0, 0, 42);
        address(r0)
    }

    holds!(calls_write_into_caller_stack_frame      => [LinuxSafe, XDP]);
    breaks!(
        calls_spill_into_caller_stack_frame,
        calls_write_into_callee_stack_frame     => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:1373`, "calls: two calls with stack write and void
/// return": the main program hands `r10 - 8` (zeroed) and `r10 - 16` to a
/// local function, which hands each to a `void` function that stores 8 zero
/// bytes through it, and returns the 8 bytes at `r10 - 16`. `.result =
/// ACCEPT`: the kernel loads the XDP program.
const _: () = {
    #[inline(never)]
    fn subprog_14(r1: *mut u8) {
        store64(r1, 0, 0);
    }

    #[inline(never)]
    fn subprog_8(r1: *mut u8, r2: *mut u8) {
        let _r6 = r1;
        let r7 = r2;
        subprog_14(r1);
        let r1 = r7;
        subprog_14(r1);
    }

    #[inline(never)]
    fn calls_two_calls_with_stack_write_and_void_return() -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        store64(r10, -8, 0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_8(r1, r2);
        load64(r10, -16)
    }

    holds!(calls_two_calls_with_stack_write_and_void_return      => [LinuxSafe, XDP]);
};

/// The ten-slot stream from `verifier/calls.c:1402` uses the same nonnull
/// 192-byte borrowed input in both local calls. The callee compares R1 with
/// zero and writes R0 = 0 on the actual nonnull path. The complete call,
/// register-copy, conditional-return and EXIT sequence uses ordinary
/// borrowed-memory semantics.
const _: () = {
    #[inline(never)]
    fn calls_ambiguous_return_value(context: &[u64; 24]) -> u64 {
        const PROGRAM: [u64; 10] = [
            instruction(0xbf, 6, 1, 0, 0),
            instruction(0x85, 0, 1, 0, 5),
            instruction(0xbf, 1, 0, 0, 0),
            instruction(0xbf, 1, 6, 0, 0),
            instruction(0x85, 0, 1, 0, 2),
            instruction(0xbf, 1, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x15, 1, 0, 1, 0),
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        // SAFETY: the shared u64 array contains 192 initialized bytes.
        // The byte view retains its nonnull allocation and 8-byte alignment.
        let memory = unsafe { &*ptr::from_ref(context).cast::<[u8; 192]>() };
        let result = execute_context::<0, 10, 192>(&PROGRAM, memory);
        assert!(result == 0);
        result
    }

    holds!(calls_ambiguous_return_value => [LinuxSafe, XDP]);
};

/// `verifier/calls.c:1421`, "calls: two calls that return map_value": the
/// main program hands `r10 - 8` and `r10 - 16` to a local function, which
/// hands each to a function that spills there the value or null that
/// `bpf_map_lookup_elem` answers for the zero key of `map_hash_8b` and
/// returns 0; the main program fills each slot and stores 8 zero bytes
/// through it past its null check. `.result = ACCEPT`: the kernel loads the
/// XDP program.
const _: () = {
    #[inline(never)]
    fn subprog_18(r1: *mut u8, value: Option<&mut [u8; 8]>) -> u64 {
        let r6 = r1;
        let _key: u64 = 0;
        let r0 = value.map_or(ptr::null_mut(), |value| value.as_mut_ptr());
        spill(r6, r0);
        0
    }

    #[inline(never)]
    fn subprog_13(
        r1: *mut u8,
        r2: *mut u8,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let _r6 = r1;
        let r7 = r2;
        subprog_18(r1, first);
        let r1 = r7;
        subprog_18(r1, second)
    }

    #[inline(never)]
    fn calls_two_calls_that_return_map_value(
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_13(r1, r2, first, second);
        let r0 = fill(r10.wrapping_offset(-8));
        'insn8: {
            if r0.is_null() {
                break 'insn8;
            }
            store64(r0, 0, 0);
        }
        let r0 = fill(r10.wrapping_offset(-16));
        'insn11: {
            if r0.is_null() {
                break 'insn11;
            }
            store64(r0, 0, 0);
        }
        0
    }

    holds!(calls_two_calls_that_return_map_value      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `verifier/calls.c:1473`.
const _: () = {
    #[inline(never)]
    fn subprog_19(r1: *mut u8, value: Option<&mut [u8; 8]>) -> u64 {
        let r6 = r1;
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        spill(r6, value.as_mut_ptr());
        1
    }

    #[inline(never)]
    fn subprog_7_bool(
        r1: *mut u8,
        r2: *mut u8,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let r6 = r1;
        let r7 = r2;
        let mut r0 = subprog_19(r1, first);
        'insn13: {
            if r0 != 1 {
                break 'insn13;
            }
            let pointer = fill(r6);
            store64(pointer, 0, 0);
        }
        let r1 = r7;
        r0 = subprog_19(r1, second);
        'insn18: {
            if r0 != 1 {
                break 'insn18;
            }
            let pointer = fill(r7);
            store64(pointer, 0, 0);
            r0 = address(pointer);
        }
        r0
    }

    #[inline(never)]
    fn calls_two_calls_that_return_map_value_with_bool_condition(
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_7_bool(r1, r2, first, second);
        0
    }

    #[inline(never)]
    fn subprog_7_incorrect(
        r1: *mut u8,
        r2: *mut u8,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let r6 = r1;
        let r7 = r2;
        let mut r0 = subprog_19(r1, first);
        'insn13: {
            if r0 != 1 {
                break 'insn13;
            }
            let pointer = fill(r6);
            store64(pointer, 0, 0);
        }
        let r1 = r7;
        r0 = subprog_19(r1, second);
        'insn18: {
            if r0 != 0 {
                break 'insn18;
            }
            let pointer = fill(r7);
            store64(pointer, 0, 0);
            r0 = address(pointer);
        }
        r0
    }

    #[inline(never)]
    fn calls_two_calls_that_return_map_value_with_incorrect_bool_check(
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_7_incorrect(r1, r2, first, second);
        0
    }

    holds!(
        calls_two_calls_that_return_map_value_with_bool_condition     => [LinuxSafe, XDP]
    );
    breaks!(
        calls_two_calls_that_return_map_value_with_incorrect_bool_check     => [LinuxSafe, XDP]
    );
};

/// `verifier/calls.c:1585` and `:1657`, "calls: two calls that receive
/// map_value via arg=ptr_stack_of_caller. test1" and "... test2": a `tc`
/// program hands `r10 - 8` and `r10 - 16` to a local function, which spills
/// there the values `map_hash_8b` holds for its own zero key at `r10 - 8`
/// where each lookup answers non-null, with `r8` and `r9` at 1 for a spill
/// and 0 otherwise, and calls a function with `(r10 - 8, r8, r10 - 16, r9)`
/// that fills each slot whose flag stands 1 and stores 8 zero bytes through
/// it, at offset 0 and at offset 2 (test1) or at offset 0 (test2) of the
/// 8-byte value. `.result = REJECT, .errstr = "invalid access to map value,
/// value_size=8 off=2 size=8"` with `F_NEEDS_EFFICIENT_UNALIGNED_ACCESS`,
/// and `.result = ACCEPT`: the kernel ends the first load and loads the
/// second.
const _: () = {
    #[inline(never)]
    fn subprog_35_off2(r1: *mut u8, r2: u64, r3: *mut u8, r4: u64) -> u64 {
        'insn39: {
            if r2 != 1 {
                break 'insn39;
            }
            let r0 = fill(r1);
            store64(r0, 0, 0);
        }
        'insn42: {
            if r4 != 1 {
                break 'insn42;
            }
            let r0 = fill(r3);
            store64(r0, 2, 0);
        }
        0
    }

    #[inline(never)]
    fn subprog_7_off2(
        r1: *mut u8,
        r2: *mut u8,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let r6 = r1;
        let r7 = r2;
        let _key: u64 = 0;
        let r8: u64 = match first {
            Some(value) => {
                spill(r6, value.as_mut_ptr());
                1
            }
            None => 0,
        };
        let r9: u64 = match second {
            Some(value) => {
                spill(r7, value.as_mut_ptr());
                1
            }
            None => 0,
        };
        subprog_35_off2(r6, r8, r7, r9)
    }

    #[inline(never)]
    fn calls_two_calls_that_receive_map_value_via_arg_ptr_stack_of_caller_test1(
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_7_off2(r1, r2, first, second);
        0
    }

    #[inline(never)]
    fn subprog_35(r1: *mut u8, r2: u64, r3: *mut u8, r4: u64) -> u64 {
        'insn39: {
            if r2 != 1 {
                break 'insn39;
            }
            let r0 = fill(r1);
            store64(r0, 0, 0);
        }
        'insn42: {
            if r4 != 1 {
                break 'insn42;
            }
            let r0 = fill(r3);
            store64(r0, 0, 0);
        }
        0
    }

    #[inline(never)]
    fn subprog_7(
        r1: *mut u8,
        r2: *mut u8,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let r6 = r1;
        let r7 = r2;
        let _key: u64 = 0;
        let r8: u64 = match first {
            Some(value) => {
                spill(r6, value.as_mut_ptr());
                1
            }
            None => 0,
        };
        let r9: u64 = match second {
            Some(value) => {
                spill(r7, value.as_mut_ptr());
                1
            }
            None => 0,
        };
        subprog_35(r6, r8, r7, r9)
    }

    #[inline(never)]
    fn calls_two_calls_that_receive_map_value_via_arg_ptr_stack_of_caller_test2(
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_7(r1, r2, first, second);
        0
    }

    holds!(
        calls_two_calls_that_receive_map_value_via_arg_ptr_stack_of_caller_test2     => [LinuxSafe, XDP]
    );
    breaks!(
        calls_two_calls_that_receive_map_value_via_arg_ptr_stack_of_caller_test1      => [
            LinuxSafe, XDP,
        ]
    );
};

/// `verifier/calls.c:1727`, "calls: two jumps that receive map_value via
/// arg=ptr_stack_of_jumper. test3": the program of "... test1" in one
/// function: jumps take the place of both calls, the spills land at `r10 -
/// 8` and `r10 - 16` of the same frame, the key at `r10 - 24`, and the
/// store at offset 2 of the 8-byte value past the second flag. `.result =
/// REJECT`, `.errstr = "invalid access to map value, value_size=8 off=2
/// size=8"`, `F_NEEDS_EFFICIENT_UNALIGNED_ACCESS`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn calls_two_jumps_that_receive_map_value_via_arg_ptr_stack_of_jumper_test3(
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 24]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(24);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        if r1.is_null() {
            return 0;
        }
        let r6 = r1;
        let r7 = r2;
        store64(r10, -24, 0);
        let r8: u64 = match first {
            Some(value) => {
                spill(r6, value.as_mut_ptr());
                1
            }
            None => 0,
        };
        let mut r0 = ptr::null_mut();
        let r9: u64 = match second {
            Some(value) => {
                r0 = value.as_mut_ptr();
                spill(r7, r0);
                1
            }
            None => 0,
        };
        let r1 = r6;
        let r2 = r8;
        let r3 = r7;
        let r4 = r9;
        if r1.is_null() {
            return address(r0);
        }
        'insn39: {
            if r2 != 1 {
                break 'insn39;
            }
            r0 = fill(r1);
            store64(r0, 0, 0);
        }
        'insn42: {
            if r4 != 1 {
                break 'insn42;
            }
            r0 = fill(r3);
            store64(r0, 2, 0);
        }
        address(r0)
    }

    breaks!(
        calls_two_jumps_that_receive_map_value_via_arg_ptr_stack_of_jumper_test3      => [
            LinuxSafe, XDP,
        ]
    );
};

/// `verifier/calls.c:1798` and `:1867`, "calls: two calls that receive
/// map_value_ptr_or_null via arg. test1" and "... test2": the local function
/// spills each answer of the two lookups into `r10 - 8` and `r10 - 16` of
/// the caller before its null check, with the flags `r8` and `r9` at 1 for
/// a non-null answer, and the callee fills and stores 8 zero bytes through
/// the first slot where its flag stands 1 and through the second where its
/// flag stands 1, or in the second program where it stands 0. `.result =
/// ACCEPT` and `.result = REJECT, .errstr = "R0 invalid mem access
/// 'scalar'"`: the kernel loads the first `tc` program and ends the second.
const _: () = {
    #[inline(never)]
    fn subprog_35(r1: *mut u8, r2: u64, r3: *mut u8, r4: u64) -> u64 {
        'insn39: {
            if r2 != 1 {
                break 'insn39;
            }
            let r0 = fill(r1);
            store64(r0, 0, 0);
        }
        'insn42: {
            if r4 != 1 {
                break 'insn42;
            }
            let r0 = fill(r3);
            store64(r0, 0, 0);
        }
        0
    }

    #[inline(never)]
    fn subprog_7(
        r1: *mut u8,
        r2: *mut u8,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let r6 = r1;
        let r7 = r2;
        let _key: u64 = 0;
        let r0 = first.map_or(ptr::null_mut(), |value| value.as_mut_ptr());
        spill(r6, r0);
        let r8: u64 = if r0.is_null() { 0 } else { 1 };
        let r0 = second.map_or(ptr::null_mut(), |value| value.as_mut_ptr());
        spill(r7, r0);
        let r9: u64 = if r0.is_null() { 0 } else { 1 };
        subprog_35(r6, r8, r7, r9)
    }

    #[inline(never)]
    fn calls_two_calls_that_receive_map_value_ptr_or_null_via_arg_test1(
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_7(r1, r2, first, second);
        0
    }

    #[inline(never)]
    fn subprog_35_zero(r1: *mut u8, r2: u64, r3: *mut u8, r4: u64) -> u64 {
        'insn39: {
            if r2 != 1 {
                break 'insn39;
            }
            let r0 = fill(r1);
            store64(r0, 0, 0);
        }
        'insn42: {
            if r4 != 0 {
                break 'insn42;
            }
            let r0 = fill(r3);
            store64(r0, 0, 0);
        }
        0
    }

    #[inline(never)]
    fn subprog_7_zero(
        r1: *mut u8,
        r2: *mut u8,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let r6 = r1;
        let r7 = r2;
        let _key: u64 = 0;
        let r0 = first.map_or(ptr::null_mut(), |value| value.as_mut_ptr());
        spill(r6, r0);
        let r8: u64 = if r0.is_null() { 0 } else { 1 };
        let r0 = second.map_or(ptr::null_mut(), |value| value.as_mut_ptr());
        spill(r7, r0);
        let r9: u64 = if r0.is_null() { 0 } else { 1 };
        subprog_35_zero(r6, r8, r7, r9)
    }

    #[inline(never)]
    fn calls_two_calls_that_receive_map_value_ptr_or_null_via_arg_test2(
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-8);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-16);
        subprog_7_zero(r1, r2, first, second);
        0
    }

    holds!(
        calls_two_calls_that_receive_map_value_ptr_or_null_via_arg_test1     => [LinuxSafe, XDP]
    );
    breaks!(
        calls_two_calls_that_receive_map_value_ptr_or_null_via_arg_test2      => [
            LinuxSafe, XDP,
        ]
    );
};

/// `verifier/calls.c:1937` to `:2069`, "calls: pkt_ptr spill into caller
/// stack" and "... 2" to "... 4": a `tc` program hands `r4 = r10 - 8` to a
/// local function, which loads `data` (76) and `data_end` (80), spills
/// `data` through `r4` and checks `data + 8 > data_end`: the first returns
/// `data + 8` past a 4-byte store of 0 through the fill where the check
/// fails; the second does the same while the caller fills the slot and
/// stores through it unchecked; the third and fourth return 1 past the
/// store through the fill or through `data` where the check fails and 0
/// otherwise, and the caller fills the slot and stores through it where
/// the answer stands non-zero. `.result = ACCEPT, .retval = POINTER_VALUE`,
/// `.result = REJECT, .errstr = "invalid access to packet"`, and `.result =
/// ACCEPT, .retval = 1` (twice), each with
/// `F_NEEDS_EFFICIENT_UNALIGNED_ACCESS`: the kernel loads the first, third
/// and fourth programs and ends the second.
/// The original accepts these address exits for its declared program type.
/// Here, scalar-exit rules make those paths negative; the scalar-return
/// companions preserve their input and memory boundaries as positive cases.
const _: () = {
    #[inline(never)]
    fn subprog_4(packet: &mut [u8], r4: *mut u8) -> u64 {
        let range = packet.as_mut_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(8);
        spill(r4, r2);
        'insn10: {
            if r0 > r3 {
                break 'insn10;
            }
            let r2 = fill(r4);
            store32(r2, 0, 0);
        }
        address(r0)
    }

    // The callee returns the computed byte offset after its spill and guarded
    // store.
    #[inline(never)]
    fn subprog_4_scalar_return(packet: &mut [u8], r4: *mut u8) -> u64 {
        let range = packet.as_mut_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(8);
        spill(r4, r2);
        'insn10: {
            if r0 > r3 || packet.len() < 8 {
                break 'insn10;
            }
            let r2 = fill(r4);
            store32(r2, 0, 0);
        }
        r0.addr().wrapping_sub(range.start.addr()) as u64
    }

    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack(packet: &mut [u8]) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        subprog_4(packet, r4)
    }

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_scalar_return(
        packet: &mut [u8],
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        subprog_4_scalar_return(packet, r4)
    }

    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_2(packet: &mut [u8]) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        let r0 = subprog_4(packet, r4);
        let r4 = fill(r10.wrapping_offset(-8));
        store32(r4, 0, 0);
        r0
    }

    #[inline(never)]
    fn subprog_7_flag(packet: &mut [u8], r4: *mut u8) -> u64 {
        let range = packet.as_mut_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(8);
        spill(r4, r2);
        let mut r5: u64 = 0;
        'insn15: {
            if r0 > r3 || packet.len() < 8 {
                break 'insn15;
            }
            r5 = 1;
            let r2 = fill(r4);
            store32(r2, 0, 0);
        }
        r5
    }

    // Preserve the original comparison for an empty slice at usize::MAX - 7.
    #[inline(never)]
    fn subprog_7_flag_wrap(packet: &mut [u8], r4: *mut u8) -> u64 {
        let range = packet.as_mut_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(8);
        spill(r4, r2);
        let mut r5: u64 = 0;
        'insn15: {
            if r0 > r3 {
                break 'insn15;
            }
            r5 = 1;
            let r2 = fill(r4);
            store32(r2, 0, 0);
        }
        r5
    }

    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_3(packet: &mut [u8]) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        let r0 = subprog_7_flag(packet, r4);
        'insn6: {
            if r0 == 0 {
                break 'insn6;
            }
            let r4 = fill(r10.wrapping_offset(-8));
            store32(r4, 0, 0);
        }
        r0
    }

    // Keep the caller's spill, returned flag, fill, and conditional write.
    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_3_wrap(packet: &mut [u8]) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        let r0 = subprog_7_flag_wrap(packet, r4);
        'insn6: {
            if r0 == 0 {
                break 'insn6;
            }
            let r4 = fill(r10.wrapping_offset(-8));
            store32(r4, 0, 0);
        }
        r0
    }

    #[inline(never)]
    fn subprog_7_direct(packet: &mut [u8], r4: *mut u8) -> u64 {
        let range = packet.as_mut_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(8);
        spill(r4, r2);
        let mut r5: u64 = 0;
        'insn14: {
            if r0 > r3 || packet.len() < 8 {
                break 'insn14;
            }
            r5 = 1;
            store32(r2, 0, 0);
        }
        r5
    }

    // Preserve the original comparison for an empty slice at usize::MAX - 7.
    #[inline(never)]
    fn subprog_7_direct_wrap(packet: &mut [u8], r4: *mut u8) -> u64 {
        let range = packet.as_mut_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(8);
        spill(r4, r2);
        let mut r5: u64 = 0;
        'insn14: {
            if r0 > r3 {
                break 'insn14;
            }
            r5 = 1;
            store32(r2, 0, 0);
        }
        r5
    }

    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_4(packet: &mut [u8]) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        let r0 = subprog_7_direct(packet, r4);
        'insn6: {
            if r0 == 0 {
                break 'insn6;
            }
            let r4 = fill(r10.wrapping_offset(-8));
            store32(r4, 0, 0);
        }
        r0
    }

    // Keep the caller's spill, returned flag, fill, and conditional write.
    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_4_wrap(packet: &mut [u8]) -> u64 {
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        let r0 = subprog_7_direct_wrap(packet, r4);
        'insn6: {
            if r0 == 0 {
                break 'insn6;
            }
            let r4 = fill(r10.wrapping_offset(-8));
            store32(r4, 0, 0);
        }
        r0
    }

    holds!(
        calls_pkt_ptr_spill_into_caller_stack_scalar_return,
        calls_pkt_ptr_spill_into_caller_stack_3,
        calls_pkt_ptr_spill_into_caller_stack_4     => [LinuxSafe, XDP]);
    breaks!(calls_pkt_ptr_spill_into_caller_stack_2      => [LinuxSafe, XDP]);

    breaks!(calls_pkt_ptr_spill_into_caller_stack => [LinuxSafe, XDP]);

    breaks!(
        calls_pkt_ptr_spill_into_caller_stack_3_wrap,
        calls_pkt_ptr_spill_into_caller_stack_4_wrap => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `verifier/calls.c:2069`.
/// The original accepts these address exits for its declared program type.
/// Here, scalar-exit rules make those paths negative; the scalar-return
/// companions preserve their input and memory boundaries as positive cases.
const _: () = {
    #[inline(never)]
    fn subprog_7(packet: &mut [u8], r4: *mut u8) -> u64 {
        let range = packet.as_mut_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(8);
        let mut r5: u64 = 0;
        'insn17: {
            if r0 > r3 {
                break 'insn17;
            }
            spill(r4, r2);
            r5 = 1;
            store32(r2, 0, 0);
        }
        r5
    }

    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_5(
        context: &mut [u64; 24],
        packet: &mut [u8],
    ) -> u64 {
        let context = ptr::from_mut(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        spill(r4, context);
        subprog_7(packet, r4);
        let r4 = fill(r10.wrapping_offset(-8));
        load32(r4, 0)
    }

    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_6(packet: &mut [u8]) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r2 = packet.as_mut_ptr_range().end;
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        spill(r4, r2);
        subprog_7(packet, r4);
        let r4 = fill(r10.wrapping_offset(-8));
        load32(r4, 0)
    }

    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_7(packet: &mut [u8]) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r2: u64 = 0;
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        store64(r4, 0, r2);
        subprog_7(packet, r4);
        let r4 = fill(r10.wrapping_offset(-8));
        load32(r4, 0)
    }

    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_8(packet: &mut [u8]) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let range = packet.as_mut_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(8);
        if r0 > r3 {
            return address(r0);
        }
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        spill(r4, r2);
        subprog_7(packet, r4);
        let r4 = fill(r10.wrapping_offset(-8));
        load32(r4, 0)
    }

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_8_scalar_return(
        packet: &mut [u8],
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let range = packet.as_mut_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(8);
        if r0 > r3 || packet.len() < 8 {
            return packet.len() as u64;
        }
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        spill(r4, r2);
        subprog_7(packet, r4);
        let r4 = fill(r10.wrapping_offset(-8));
        load32(r4, 0)
    }

    #[inline(never)]
    fn subprog_7_early(packet: &mut [u8], r4: *mut u8) -> u64 {
        let range = packet.as_mut_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(8);
        let mut r5: u64 = 0;
        spill(r4, r2);
        'insn18: {
            if r0 > r3 {
                break 'insn18;
            }
            r5 = 1;
            store32(r2, 0, 0);
        }
        r5
    }

    #[inline(never)]
    fn calls_pkt_ptr_spill_into_caller_stack_9(packet: &mut [u8]) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let range = packet.as_mut_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(8);
        if r0 > r3 {
            return address(r0);
        }
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        spill(r4, r2);
        subprog_7_early(packet, r4);
        let r4 = fill(r10.wrapping_offset(-8));
        load32(r4, 0)
    }

    holds!(calls_pkt_ptr_spill_into_caller_stack_8_scalar_return      => [LinuxSafe, XDP]);
    breaks!(
        calls_pkt_ptr_spill_into_caller_stack_5,
        calls_pkt_ptr_spill_into_caller_stack_6,
        calls_pkt_ptr_spill_into_caller_stack_7,
        calls_pkt_ptr_spill_into_caller_stack_9     => [LinuxSafe, XDP]
    );

    breaks!(calls_pkt_ptr_spill_into_caller_stack_8 => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `verifier/calls.c:2257`.
const _: () = {
    #[inline(never)]
    fn subprog_9(r1: *const u8, r2: *mut u8, value: Option<&mut [u8; 8]>) {
        if r1.is_null() {
            return;
        }
        let r6 = r2;
        let _key: u64 = 0;
        let r0 = value.map_or(ptr::null_mut(), |value| value.as_mut_ptr());
        spill(r6, r0);
    }

    #[inline(never)]
    fn calls_caller_stack_init_to_zero_or_map_value_or_null(
        context: &[u32; 6],
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0: u64 = 0;
        store64(r10, -8, r0);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        subprog_9(context.cast(), r2, value);
        let r0 = fill(r10.wrapping_offset(-8));
        'insn8: {
            if r0.is_null() {
                break 'insn8;
            }
            store32(r0, 0, 0);
        }
        address(r0)
    }
    holds!(
        calls_caller_stack_init_to_zero_or_map_value_or_null     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `verifier/calls.c:2320`.
const _: () = {
    #[inline(never)]
    fn subprog_7(context: &[u64; 24]) -> u64 {
        let _r9 = load8(ptr::from_ref(context).cast::<u8>(), 0);
        0
    }

    #[inline(never)]
    fn calls_ctx_read_at_start_of_subprog(context: &[u64; 24]) -> u64 {
        let r6 = context;
        let r0 = subprog_7(context);
        'insn3: {
            if r0.cast_signed() > r0.cast_signed() {
                break 'insn3;
            }
        }
        let r1 = r6;
        let r0 = subprog_7(r1);
        let _r1 = r0;
        r0
    }

    holds!(calls_ctx_read_at_start_of_subprog      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `verifier/calls.c:2339`.
const _: () = {
    #[inline(never)]
    fn subprog_10(r1: u64) {
        'insn11: {
            if r1 == 0 {
                break 'insn11;
            }
        }
    }

    #[inline(never)]
    fn calls_cross_frame_pruning(random: u64) -> u64 {
        const PROGRAM: [u64; 11] = [
            instruction(0xb7, 8, 0, 0, 0),
            instruction(0x55, 0, 0, 1, 0),
            instruction(0xb7, 8, 0, 0, 1),
            instruction(0xbf, 1, 8, 0, 0),
            instruction(0x85, 0, 1, 0, 4),
            instruction(0x15, 8, 0, 1, 1),
            instruction(0x71, 9, 1, 0, 0),
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x15, 1, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute_with::<0, 11, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn subprog_14(r1: u64) {
        'insn15: {
            if r1 == 0 {
                break 'insn15;
            }
        }
    }

    #[inline(never)]
    fn calls_cross_frame_pruning_liveness_propagation(
        first: u64,
        second: u64,
    ) -> u64 {
        const PROGRAM: [u64; 17] = [
            instruction(0xb7, 8, 0, 0, 0),
            instruction(0x55, 0, 0, 1, 0),
            instruction(0xb7, 8, 0, 0, 1),
            instruction(0x18, 0, 2, 0, 0),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0x79, 0, 0, 0, 0),
            instruction(0xb7, 9, 0, 0, 0),
            instruction(0x55, 0, 0, 1, 0),
            instruction(0xb7, 9, 0, 0, 1),
            instruction(0xbf, 1, 0, 0, 0),
            instruction(0x85, 0, 1, 0, 4),
            instruction(0x15, 8, 0, 1, 1),
            instruction(0x71, 1, 2, 0, 0),
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
            instruction(0x15, 1, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        #[repr(align(8))]
        struct Input([u8; 8]);
        let memory = Input(second.to_le_bytes());
        execute_with::<0, 17, 8>(&PROGRAM, first, &memory.0)
    }

    breaks!(
        calls_cross_frame_pruning,
        calls_cross_frame_pruning_liveness_propagation     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `verifier/calls.c:2393`.
const _: () = {
    #[inline(never)]
    fn foo(r1: *mut u8, r2: *mut u8, first_ns: u64, second_ns: u64) -> u64 {
        let mut r9 = r1;
        let mut r8 = r2;
        let r7 = first_ns;
        let r6 = second_ns;
        'insn18: {
            if r6 > r7 {
                break 'insn18;
            }
            r9 = r8;
        }
        let r9 = fill(r9);
        'insn21: {
            if r9.is_null() {
                break 'insn21;
            }
            r8 = fill(r8);
        }
        let _r0 = load64(r8, 0);
        0
    }

    #[inline(never)]
    fn calls_check_ids_across_call_boundary(
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
        first_ns: u64,
        second_ns: u64,
    ) -> u64 {
        let mut frame = MaybeUninit::<[u8; 32]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(32);
        store64(r10, -8, 0);
        let r0 = first.map_or(ptr::null_mut(), |value| value.as_mut_ptr());
        spill(r10.wrapping_offset(-24), r0);
        let r0 = second.map_or(ptr::null_mut(), |value| value.as_mut_ptr());
        spill(r10.wrapping_offset(-32), r0);
        let mut r1 = r10;
        r1 = r1.wrapping_offset(-24);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-32);
        foo(r1, r2, first_ns, second_ns);
        0
    }

    breaks!(
        calls_check_ids_across_call_boundary     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/stack_arg.c:8`,
/// `prog_tests/stack_arg.c`.
const _: () = {
    static mut TIMER_RESULT: i32 = 0;

    #[repr(C)]
    struct TestData {
        x: i64,
        y: i64,
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro sum($first:expr $(, $rest:expr)* $(,)?) {
        $first$(.wrapping_add($rest))*
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn static_func_many_args(
        a: i32,
        b: i32,
        c: i32,
        d: i32,
        e: i32,
        f: i32,
        g: i32,
        h: i32,
        i: i32,
        j: i32,
    ) -> i32 {
        sum!(a, b, c, d, e, f, g, h, i, j)
    }

    #[inline(never)]
    fn global_calls_many_args(a: i32, b: i32, c: i32) -> i32 {
        static_func_many_args(
            a,
            b,
            c,
            a.wrapping_add(3),
            a.wrapping_add(4),
            a.wrapping_add(5),
            a.wrapping_add(6),
            a.wrapping_add(7),
            a.wrapping_add(8),
            a.wrapping_add(9),
        )
    }

    #[inline(never)]
    fn test_global_many_args() -> u64 {
        u64::from(global_calls_many_args(1, 2, 3).cast_unsigned())
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn func_with_ptr_stack_arg(
        a: i64,
        b: i64,
        c: i64,
        d: i64,
        e: i64,
        f: i64,
        g: i64,
        h: i64,
        i: i64,
        p: &TestData,
    ) -> i64 {
        sum!(a, b, c, d, e, f, g, h, i, p.x, p.y)
    }

    #[inline(never)]
    fn global_ptr_stack_arg(a: i64, b: i64, c: i64, d: i64, e: i64) -> i64 {
        let data = TestData { x: 10, y: 20 };
        func_with_ptr_stack_arg(
            a,
            b,
            c,
            d,
            e,
            a.wrapping_add(5),
            a.wrapping_add(6),
            a.wrapping_add(7),
            a.wrapping_add(8),
            &data,
        )
    }

    #[inline(never)]
    fn test_bpf2bpf_ptr_stack_arg() -> u64 {
        u64::from(low32(global_ptr_stack_arg(1, 2, 3, 4, 5).cast_unsigned()))
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn func_with_mix_stack_args(
        a: i64,
        b: i64,
        c: i64,
        d: i64,
        e: i64,
        f: i64,
        g: i64,
        p: &TestData,
        h: i64,
        q: &TestData,
    ) -> i64 {
        sum!(a, b, c, d, e, f, g, p.x, h, q.y)
    }

    #[inline(never)]
    fn global_mix_stack_args(a: i64, b: i64, c: i64, d: i64, e: i64) -> i64 {
        let p = TestData { x: 10, y: 0 };
        let q = TestData { x: 0, y: 20 };
        func_with_mix_stack_args(
            a,
            b,
            c,
            d,
            e,
            e.wrapping_add(1),
            e.wrapping_add(2),
            &p,
            e.wrapping_add(3),
            &q,
        )
    }

    #[inline(never)]
    fn test_bpf2bpf_mix_stack_args() -> u64 {
        u64::from(low32(global_mix_stack_args(1, 2, 3, 4, 5).cast_unsigned()))
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn func_inner_ptr(
        a: i64,
        b: i64,
        c: i64,
        d: i64,
        e: i64,
        f: i64,
        g: i64,
        h: i64,
        i: i64,
        p: &TestData,
    ) -> i64 {
        sum!(a, b, c, d, e, f, g, h, i, p.x, p.y)
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn func_outer_ptr(
        a: i64,
        b: i64,
        c: i64,
        d: i64,
        e: i64,
        f: i64,
        g: i64,
        h: i64,
        i: i64,
        p: &TestData,
    ) -> i64 {
        func_inner_ptr(
            a.wrapping_add(1),
            b.wrapping_add(1),
            c.wrapping_add(1),
            d.wrapping_add(1),
            e.wrapping_add(1),
            f.wrapping_add(1),
            g.wrapping_add(1),
            h.wrapping_add(1),
            i.wrapping_add(1),
            p,
        )
    }

    #[inline(never)]
    fn global_nesting_ptr(a: i64, b: i64, c: i64, d: i64, e: i64) -> i64 {
        let data = TestData { x: 10, y: 20 };
        func_outer_ptr(
            a,
            b,
            c,
            d,
            e,
            a.wrapping_add(5),
            a.wrapping_add(6),
            a.wrapping_add(7),
            a.wrapping_add(8),
            &data,
        )
    }

    #[inline(never)]
    fn test_bpf2bpf_nesting_stack_arg() -> u64 {
        u64::from(low32(global_nesting_ptr(1, 2, 3, 4, 5).cast_unsigned()))
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn foo1(
        a: i32,
        b: i32,
        c: i32,
        d: i32,
        e: i32,
        f: i32,
        g: i32,
        h: i32,
        i: i32,
        j: i32,
    ) -> i32 {
        sum!(a, b, c, d, e, f, g, h, i, j)
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn foo2(
        a: i32,
        b: i32,
        c: i32,
        d: i32,
        e: i32,
        f: i32,
        g: i32,
        h: i32,
        i: i32,
        j: i32,
        k: i32,
        l: i32,
    ) -> i32 {
        sum!(a, b, c, d, e, f, g, h, i, j, k, l)
    }

    #[inline(never)]
    fn global_two_callees(a: i32, b: i32, c: i32, d: i32, e: i32) -> i32 {
        let ret = foo1(
            a,
            b,
            c,
            d,
            e,
            a.wrapping_add(5),
            a.wrapping_add(6),
            a.wrapping_add(7),
            a.wrapping_add(8),
            a.wrapping_add(9),
        );
        ret.wrapping_add(foo2(
            a,
            b,
            c,
            d,
            e,
            a.wrapping_add(5),
            a.wrapping_add(6),
            a.wrapping_add(7),
            a.wrapping_add(8),
            a.wrapping_add(9),
            a.wrapping_add(10),
            a.wrapping_add(11),
        ))
    }

    #[inline(never)]
    fn test_two_callees() -> u64 {
        u64::from(global_two_callees(1, 2, 3, 4, 5).cast_unsigned())
    }

    holds!(
        test_global_many_args,
        test_bpf2bpf_ptr_stack_arg,
        test_bpf2bpf_mix_stack_args,
        test_bpf2bpf_nesting_stack_arg,
        test_two_callees     => [LinuxSafe, XDP]
    );
};

/// `progs/stack_arg.c:178` to `:216` and `progs/stack_arg_kfunc.c:93` to
/// `:136`, the programs of a target without `__BPF_FEATURE_STACK_ARGUMENT`
/// (`has_stack_arg` false), each returning 0. `prog_tests/stack_arg.c`
/// skips its runs on them and loads them with the object: the kernel loads
/// the fifteen `tc` programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro zero($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    zero!(
        test_global_many_args,
        test_bpf2bpf_ptr_stack_arg,
        test_bpf2bpf_mix_stack_args,
        test_bpf2bpf_nesting_stack_arg,
        test_bpf2bpf_dynptr_stack_arg,
        test_two_callees,
        test_async_cb_many_args
    );
};

/// The programs of `progs/stack_arg_kfunc.c` without
/// `__BPF_FEATURE_STACK_ARGUMENT`, each returning 0.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro zero($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    zero!(
        test_stack_arg_scalar,
        test_stack_arg_ptr,
        test_stack_arg_mix,
        test_stack_arg_dynptr,
        test_stack_arg_mem,
        test_stack_arg_iter,
        test_stack_arg_const_str,
        test_stack_arg_timer
    );
};

/// Scalar and memory operations from `progs/test_subprogs.c:9`,
/// `progs/test_subprogs_unused.c`, `prog_tests/subprogs.c`.
const _: () = {
    #[inline(never)]
    fn main_prog() -> u64 {
        0
    }

    holds!(main_prog      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/linked_funcs1.c`,
/// `progs/linked_funcs2.c`, `prog_tests/linked_funcs.c`.
const _: () = {
    static mut OUTPUT_VAL1: i32 = 0;
    static mut OUTPUT_VAL2: i32 = 0;
    static mut OUTPUT_CTX1: i32 = 0;
    static mut OUTPUT_CTX2: i32 = 0;
    static mut OUTPUT_WEAK1: i32 = 0;
    static mut WHATEVER: i32 = 0;

    #[inline(never)]
    fn subprog1(x: i32) -> i32 {
        x.wrapping_mul(1)
    }

    #[inline(never)]
    fn subprog2(x: i32) -> i32 {
        x.wrapping_mul(2)
    }

    #[inline(never)]
    fn set_output_val1(x: i32) -> i32 {
        // SAFETY: the global functions alone write the globals.
        unsafe { *(&raw mut OUTPUT_VAL1) = x.wrapping_add(subprog1(x)) };
        x
    }

    #[inline(never)]
    fn set_output_val2(x: i32) -> i32 {
        // SAFETY: the global functions alone write the globals.
        unsafe {
            *(&raw mut OUTPUT_VAL2) =
                x.wrapping_mul(2).wrapping_add(subprog2(x).wrapping_mul(2));
        };
        x.wrapping_mul(2)
    }

    #[inline(never)]
    fn set_output_ctx1(ctx: &[u64; 12]) {
        // SAFETY: the functions of the object alone write the globals.
        unsafe {
            *(&raw mut OUTPUT_CTX1) =
                low32(load64(ptr::from_ref(ctx).cast::<u8>(), 8)).cast_signed()
        };
    }

    #[inline(never)]
    fn set_output_ctx2(ctx: &[u64; 12]) {
        // SAFETY: the functions of the object alone write the globals.
        unsafe {
            *(&raw mut OUTPUT_CTX2) =
                low32(load64(ptr::from_ref(ctx).cast::<u8>(), 8)).cast_signed()
        };
    }

    #[inline(never)]
    fn set_output_weak(x: i32) -> i32 {
        // SAFETY: the global functions alone write the globals.
        unsafe {
            (&raw mut WHATEVER).write_volatile(9920);
            *(&raw mut OUTPUT_WEAK1) = x;
        }
        x
    }

    #[inline(never)]
    fn handler1(
        ctx: &[u64; 12],
        pid_tgid: u64,
        my_tid: u32,
        selector: &i64,
        whatever: &mut i32,
    ) -> u64 {
        let id = load64(ptr::from_ref(ctx).cast::<u8>(), 8).cast_signed();
        if my_tid != low32(pid_tgid) || id != *selector {
            return 0;
        }
        // SAFETY: `whatever` names the volatile static of the program.
        unsafe { ptr::from_mut(whatever).write_volatile(9920) };
        set_output_val2(1000);
        set_output_ctx2(ctx);
        set_output_weak(42);
        0
    }

    #[inline(never)]
    fn handler2(
        ctx: &[u64; 12],
        pid_tgid: u64,
        my_tid: i32,
        selector: &i64,
        whatever: &mut i32,
    ) -> u64 {
        let id = load64(ptr::from_ref(ctx).cast::<u8>(), 8).cast_signed();
        if my_tid != low32(pid_tgid).cast_signed() || id != *selector {
            return 0;
        }
        // SAFETY: `whatever` names the volatile static of the program.
        unsafe { ptr::from_mut(whatever).write_volatile(9920) };
        set_output_val1(2000);
        set_output_ctx1(ctx);
        set_output_weak(42);
        0
    }

    holds!(handler1, handler2      => [LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/factorial.data`, `factorial`: `mov %r1, 1; mov %r2, 20;
/// call local exponential; exit`, and `exponential: mul %r1, %r2; sub %r2,
/// 1; jne %r2, 0, exponential; mov %r0, %r1; exit`, the product of 20 down to
/// 1 (`-- result 0x21C3677C82B40000`); and
/// `3rd/ubpf/tests/extensions/call_local_use_stack.data`,
/// `call_local_use_stack`: `mov %r0, 0x55; stxw [%r10-4], %r0; call local
/// func1; ldxw %r0, [%r10-4]; exit`, and `func1: mov %r0, 0x66; stxw
/// [%r10-4], %r0; exit`, whose frame lies 256 bytes below the frame of the
/// program (`-- result 0x55`): uBPF loads both programs. The kernel loads the
/// same forms, a local call that loops on a counter it bounds and a local
/// function with a frame of its own.
const _: () = {
    #[inline(never)]
    fn exponential(r1: u64, r2: u64) -> u64 {
        let mut r1 = r1;
        let mut r2 = r2;
        loop {
            r1 = r1.wrapping_mul(r2);
            r2 = r2.wrapping_sub(1);
            if r2 == 0 {
                break;
            }
        }
        let r0 = r1;
        r0
    }

    #[inline(never)]
    fn factorial() -> u64 {
        let r1: u64 = 1;
        let r2: u64 = 20;
        exponential(r1, r2)
    }

    #[inline(never)]
    fn factorial_kernel() -> u64 {
        let r1: u64 = 1;
        let r2: u64 = 20;
        exponential(r1, r2)
    }

    #[inline(never)]
    fn func1() -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r0: u64 = 0x66;
        store32(r10, -4, r0);
        r0
    }

    #[inline(never)]
    fn call_local_use_stack() -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r0: u64 = 0x55;
        store32(r10, -4, r0);
        let _r0 = func1();
        load32(r10, -4)
    }

    #[inline(never)]
    fn call_local_use_stack_kernel() -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r0: u64 = 0x55;
        store32(r10, -4, r0);
        let _r0 = func1();
        load32(r10, -4)
    }

    holds!(call_local_use_stack      => [EBPF]);
    holds!(factorial      => [EBPF]);
    holds!(call_local_use_stack_kernel      => [LinuxSafe, XDP]);
    holds!(factorial_kernel      => [LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/call-local-tail-jump.data`, `call_local_tail_jump`: `mov
/// %r0, 0; call local body; exit`, and `body: mov %r0, 1; exit; add %r0, 1;
/// ja body`, two instructions past the `exit` of `body` that no path reaches,
/// the local function ending in the unconditional jump uBPF admits as its
/// end (`-- result 0x1`): uBPF loads the program. The kernel ends the same
/// form before it walks a path (`unreachable insn`, `progs/verifier_cfg.c`,
/// "unreachable"): the kernel ends the load.
const _: () = {
    const PROGRAM: [u64; 7] = [
        instruction(0xb7, 0, 0, 0, 0),
        instruction(0x85, 0, 1, 0, 1),
        instruction(0x95, 0, 0, 0, 0),
        instruction(0xb7, 0, 0, 0, 1),
        instruction(0x95, 0, 0, 0, 0),
        instruction(0x07, 0, 0, 0, 1),
        instruction(0x05, 0, 0, -4, 0),
    ];

    #[inline(never)]
    fn call_local_tail_jump() -> u64 {
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn call_local_tail_jump_kernel() -> u64 {
        execute(&PROGRAM)
    }

    holds!(call_local_tail_jump      => [EBPF]);
    breaks!(call_local_tail_jump_kernel      => [LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/errors/err-call0.data`, `err-call-invalid-jump.data`
/// and `err-call-tail-conditional.data`: the main program ends with
/// a local CALL at PC 1, a callee jumps back into the caller at PC 4,
/// and a callee ends with a conditional jump at PC 5. The raw arrays
/// retain the EXIT after the back jump and the conditional jump after
/// the callee EXIT. Each EBPF/kernel pair uses the same complete array.
const _: () = {
    #[inline(never)]
    fn err_call0() -> u64 {
        execute(&[
            0x1234_5678_0000_00b7,
            0x0000_0000_0000_1085,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn err_call0_kernel() -> u64 {
        execute(&[
            0x1234_5678_0000_00b7,
            0x0000_0000_0000_1085,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn err_call_invalid_jump() -> u64 {
        execute(&[
            0x1234_5678_0000_01b7,
            0x0000_0001_0000_1085,
            0x0000_0000_0000_0095,
            0x0000_0001_0000_0107,
            0x0000_0000_fffb_0005,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn err_call_invalid_jump_kernel() -> u64 {
        execute(&[
            0x1234_5678_0000_01b7,
            0x0000_0001_0000_1085,
            0x0000_0000_0000_0095,
            0x0000_0001_0000_0107,
            0x0000_0000_fffb_0005,
            0x0000_0000_0000_0095,
        ])
    }

    #[inline(never)]
    fn err_call_tail_conditional() -> u64 {
        execute(&[
            0x0000_0000_0000_00b7,
            0x0000_0001_0000_1085,
            0x0000_0000_0000_0095,
            0x0000_0001_0000_00b7,
            0x0000_0000_0000_0095,
            0x0000_0000_fffd_0055,
        ])
    }

    #[inline(never)]
    fn err_call_tail_conditional_kernel() -> u64 {
        execute(&[
            0x0000_0000_0000_00b7,
            0x0000_0001_0000_1085,
            0x0000_0000_0000_0095,
            0x0000_0001_0000_00b7,
            0x0000_0000_0000_0095,
            0x0000_0000_fffd_0055,
        ])
    }

    breaks!(err_call0, err_call_invalid_jump, err_call_tail_conditional => [EBPF]);
    breaks!(err_call0_kernel, err_call_invalid_jump_kernel, err_call_tail_conditional_kernel => [LinuxSafe, XDP]);
};

/// `ubpf_test_default_local_function_stack_size.cc` and
/// `ubpf_test_custom_local_function_stack_size.cc` of
/// `3rd/ubpf/custom_tests/srcs` with their programs
/// of `custom_tests/data/*.input`: four byte stores into `r10 - 1` to `r10 -
/// 4` (1 to 4), `call local` of a local function that stores 0x11 to 0x14
/// (or 5 to 8) into its own `r10 - 1` to `r10 - 4`, then `mov %r0, 0;
/// exit`. The local function takes the 256 bytes of
/// `UBPF_EBPF_LOCAL_FUNCTION_STACK_SIZE`, or the 16 bytes the registered
/// `stack_usage_calculator` answers, and the stack holds both frames apart
/// (the source compares the bytes of `external_stack`): uBPF loads both
/// programs. The kernel loads the same form, a local function with a frame
/// of its own that leaves `r0` unwritten (`prepare_func_exit` reads no
/// `r0` of a static function).
const _: () = {
    #[inline(never)]
    fn func1() {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store8(r10, -1, 0x11);
        store8(r10, -2, 0x12);
        store8(r10, -3, 0x13);
        store8(r10, -4, 0x14);
    }

    #[inline(never)]
    fn default_local_function_stack_size() -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store8(r10, -1, 0x1);
        store8(r10, -2, 0x2);
        store8(r10, -3, 0x3);
        store8(r10, -4, 0x4);
        func1();
        0
    }

    #[inline(never)]
    fn default_local_function_stack_size_kernel() -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store8(r10, -1, 0x1);
        store8(r10, -2, 0x2);
        store8(r10, -3, 0x3);
        store8(r10, -4, 0x4);
        func1();
        0
    }

    #[inline(never)]
    fn inner() {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store8(r10, -4, 0x05);
        store8(r10, -3, 0x06);
        store8(r10, -2, 0x07);
        store8(r10, -1, 0x08);
    }

    #[inline(never)]
    fn custom_local_function_stack_size() -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store8(r10, -4, 0x01);
        store8(r10, -3, 0x02);
        store8(r10, -2, 0x03);
        store8(r10, -1, 0x04);
        inner();
        0
    }

    #[inline(never)]
    fn custom_local_function_stack_size_kernel() -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store8(r10, -4, 0x01);
        store8(r10, -3, 0x02);
        store8(r10, -2, 0x03);
        store8(r10, -1, 0x04);
        inner();
        0
    }

    holds!(
        default_local_function_stack_size,
        custom_local_function_stack_size     => [EBPF]
    );
    holds!(
        default_local_function_stack_size_kernel,
        custom_local_function_stack_size_kernel     => [LinuxSafe, XDP]
    );
};

/// `ubpf_test_custom_local_function_stack_size_zero.cc` of
/// `3rd/ubpf/custom_tests/srcs` with its program of
/// `custom_tests/data/*.input`: the program of
/// `ubpf_test_custom_local_function_stack_size.cc` with a
/// `stack_usage_calculator` that answers 0, so the local function shares the
/// frame of the program and its four stores land on the bytes the program
/// wrote (the source compares the bytes of `external_stack`): uBPF loads the
/// program.
const _: () = {
    #[inline(never)]
    fn inner(r10: *mut u8) {
        store8(r10, -4, 0x05);
        store8(r10, -3, 0x06);
        store8(r10, -2, 0x07);
        store8(r10, -1, 0x08);
    }

    #[inline(never)]
    fn custom_local_function_stack_size_zero() -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        store8(r10, -4, 0x01);
        store8(r10, -3, 0x02);
        store8(r10, -2, 0x03);
        store8(r10, -1, 0x04);
        inner(r10);
        0
    }

    holds!(custom_local_function_stack_size_zero      => [EBPF]);
};

/// `3rd/ubpf/custom_tests/srcs/ubpf_test_frame_pointer.cc` with
/// `custom_tests/data/ubpf_test_frame_pointer.input`: `mov` 10 into `r6` to
/// `r9`, `mov %r1, 5; stxdw [%r10-8], %r1`, `call local` of a function that
/// runs `mov %r1, 0x37; stxdw [%r10-8], %r1; exit`, then `ldxdw %r0,
/// [%r10-8]; exit`, run under a `stack_usage_calculator` of 16 bytes
/// (`frame_pointer`, its own frame, the program answering 5) and of 0 bytes
/// (`frame_pointer_overwrite`, the frame of the program, answering `0x37`):
/// uBPF loads the program under both. The kernel loads the form of
/// `frame_pointer`, a local function with a frame of its own.
const _: () = {
    #[inline(never)]
    fn callee() {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x37;
        store64(r10, -8, r1);
    }

    #[inline(never)]
    fn frame_pointer() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let _r6: u64 = 10;
        let _r7: u64 = 10;
        let _r8: u64 = 10;
        let _r9: u64 = 10;
        let r1: u64 = 5;
        store64(r10, -8, r1);
        callee();
        load64(r10, -8)
    }

    #[inline(never)]
    fn frame_pointer_kernel() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let _r6: u64 = 10;
        let _r7: u64 = 10;
        let _r8: u64 = 10;
        let _r9: u64 = 10;
        let r1: u64 = 5;
        store64(r10, -8, r1);
        callee();
        load64(r10, -8)
    }

    #[inline(never)]
    fn callee_overwrite(r10: *mut u8) {
        let r1: u64 = 0x37;
        store64(r10, -8, r1);
    }

    #[inline(never)]
    fn frame_pointer_overwrite() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let _r6: u64 = 10;
        let _r7: u64 = 10;
        let _r8: u64 = 10;
        let _r9: u64 = 10;
        let r1: u64 = 5;
        store64(r10, -8, r1);
        callee_overwrite(r10);
        load64(r10, -8)
    }

    holds!(frame_pointer      => [EBPF]);
    holds!(frame_pointer_kernel      => [LinuxSafe, XDP]);
    holds!(frame_pointer_overwrite      => [EBPF]);
};
