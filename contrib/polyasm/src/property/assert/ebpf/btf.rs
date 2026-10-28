//! BTF: the types the kernel reads a pointer through, which decide whether
//! a pointer a program walks to from a trusted object stays trusted (the
//! nested-trust allowlist of its fields), which typedef a load resolves,
//! where a struct ends for a field load, and which pointer a kfunc answers
//! as trusted.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/nested_trust_failure.c`: `test_invalid_nested_user_cpus`,
//!   `test_invalid_skb_field`.
//! - `progs/nested_trust_success.c`: `test_read_cpumask`, `test_skb_field`,
//!   `test_nested_offset`.
//! - `progs/verifier_default_trusted_ptr.c`: `test_default_trusted_ptr`.
//! - `progs/verifier_btf_flex_array.c`: "btf walk into flexible array of
//!   zero-sized elements" (`stash_and_peek`).
//! - `progs/verifier_typedef.c`: "typedef: resolve" (`resolve_typedef`).
//! - `progs/verifier_percpu_addr.c`: "per-CPU address resolution"
//!   (`percpu_addr`).
//! - `prog_tests/core_reloc_raw.c`: `test_early_core_relo`, the paths
//!   `without_func_info`, `before_subprog_validation`, `truncated_ldimm64` and
//!   `poison_exit` to `poison_ldimm64`, each load (`control_load`,
//!   `poisoned_load`, `dead_poison_load`, `invalid_poison_load`,
//!   `truncated_load`) under its path.
//! - `prog_tests/btf.c`: the 22 programs of `info_raw_tests[]` that
//!   `do_test_info_raw` loads with their `func_info` and `line_info`,
//!   "func_type (main func + one sub)" to "line_info (dead end + subprog start
//!   w/ no linfo)".
//! - `progs/test_btf_decl_tag.c`, `progs/btf_type_tag.c`,
//!   `progs/btf_type_tag_user.c`, `progs/btf_type_tag_percpu.c`, with the
//!   verdicts `prog_tests/btf_tag.c` states on their loads: `sub` (twice),
//!   `test_user1`, `test_user2`, `test_sys_getsockname`, `test_percpu1`,
//!   `test_percpu2`, `test_percpu_load`, `test_percpu_helper`.
//!
//! A pointer field of a trusted kernel object that the nested-trust
//! allowlist keeps trusted (`task->cpus_ptr`, `skb->sk`) and the address of
//! a field a trusted object embeds (`&task->cpus_mask`) read as raw pointer
//! arguments of the body under the name of the field, and a field the
//! allowlist leaves out (`task->user_cpus_ptr`, `skb->next`) answers an
//! untrusted pointer, which a kfunc or helper taking a trusted pointer ends
//! (`R2 must be`, `R2 type=untrusted_ptr_ expected=ptr_, trusted_ptr_,
//! rcu_ptr_`), so its call reads as [`ended`].

use core::ptr;

use super::*;

/// `progs/nested_trust_failure.c:26` to `:41` and
/// `progs/nested_trust_success.c:20` to `:42`, the pointers a
/// `tp_btf/task_newtask` and a `tp_btf/tcp_probe` program walk to:
/// `bpf_cpumask_test_cpu(0, task->user_cpus_ptr)`;
/// `bpf_sk_storage_get(&sk_storage_map, skb->next, 0, 0)`;
/// `bpf_cpumask_test_cpu(0, task->cpus_ptr)`;
/// `bpf_sk_storage_get(&sk_storage_map, skb->sk, 0, 0)`; and
/// `bpf_cpumask_first_zero(&task->cpus_mask)`. `__failure __msg("R2 must
/// be")`, `__failure __msg("R2 type=untrusted_ptr_ expected=ptr_,
/// trusted_ptr_, rcu_ptr_")` and `__success` three times: the kernel ends
/// the first two calls and loads the other three programs.
const _: () = {
    #[inline(never)]
    fn test_invalid_nested_user_cpus(_task: &TaskStruct) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn test_invalid_skb_field(_sk_storage_map: *const u8) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn test_read_cpumask(cpus_ptr: *const u8) -> u64 {
        bpf_cpumask_test_cpu(0, cpus_ptr);
        0
    }

    #[inline(never)]
    fn test_skb_field(sk_storage_map: *const u8, sk: *const u8) -> u64 {
        bpf_sk_storage_get(sk_storage_map, sk, ptr::null_mut(), 0);
        0
    }

    #[inline(never)]
    fn test_nested_offset(cpus_mask: *const u8) -> u64 {
        bpf_cpumask_first_zero(cpus_mask);
        0
    }

    breaks!(test_invalid_nested_user_cpus, test_invalid_skb_field, => [LinuxSafe, XDP]);
    holds!(test_read_cpumask, test_skb_field, test_nested_offset, => [LinuxSafe, XDP]);
};

/// `progs/verifier_default_trusted_ptr.c:13` to `:27`: the pointer
/// `bpf_kfunc_get_default_trusted_ptr_test()` answers, trusted, handed to a
/// kfunc taking a trusted argument. `SEC("syscall") __success
/// __retval(0)`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn test_default_trusted_ptr() -> u64 {
        let trusted_ptr = bpf_kfunc_get_default_trusted_ptr_test();
        bpf_kfunc_put_default_trusted_ptr_test(trusted_ptr);
        0
    }

    holds!(test_default_trusted_ptr => [LinuxSafe, XDP]);
};

/// `progs/verifier_btf_flex_array.c:27` to `:54`, "btf walk into flexible
/// array of zero-sized elements": a `struct test_flex_batch` (`int nr` and
/// the empty `events[]`, 4 bytes) allocated with `nr = 1`, swapped into the
/// kptr `batch` of the value of `batches` (8 bytes), loaded back past its
/// null check, and `nr` plus the byte at `&b->events[0]` (offset 4)
/// returned. `SEC("syscall") __failure __msg("access beyond struct
/// test_flex_batch at off 4 size 1")`: the kernel ends the load of the
/// byte.
const _: () = {
    #[inline(never)]
    fn stash_and_peek(v: Option<&mut [u8; 8]>, local_type_id: u64) -> u64 {
        let _key: i32 = 0;
        let Some(v) = v else {
            return 0;
        };
        let b = bpf_obj_new(local_type_id);
        if b.is_null() {
            return 0;
        }
        store32(b, 0, 1);
        let old = bpf_kptr_xchg(v.as_mut_ptr(), b);
        if !old.is_null() {
            bpf_obj_drop(old);
        }
        let b = load_kptr(v.as_ptr(), 0);
        if b.is_null() {
            return 0;
        }
        let _nr = load32(b, 0);
        ended()
    }

    breaks!(stash_and_peek => [LinuxSafe, XDP]);
};

/// `progs/verifier_typedef.c:7` to `:21`, "typedef: resolve": the `struct
/// skb_shared_info *` of an `fentry/bpf_fentry_test_sinfo` program loaded
/// from its argument array, and the 8 bytes at
/// `offsetof(struct skb_shared_info, frags)` (48 on x86-64), the first
/// `skb_frag_t` whose typedef the kernel resolves, loaded through it as the
/// probe load of a BTF pointer. `__success __retval(0)`: the kernel loads
/// the program.
const _: () = {
    #[inline(never)]
    fn resolve_typedef(context: &[u8; 8]) -> u64 {
        let r1: *const u8 =
            ptr::with_exposed_provenance(offset(load64(context.as_ptr(), 0)));
        let mut r2 = 0_u64;
        bpf_probe_read_kernel((&raw mut r2).cast(), 8, r1.wrapping_add(48));
        0
    }

    holds!(resolve_typedef => [LinuxSafe, XDP]);
};

/// `progs/verifier_percpu_addr.c:16` to `:58`, "per-CPU address resolution":
/// `r0` to `r9` each loaded with the address of the `.percpu` global
/// `percpu_data` (`ld_imm64` followed by the per-CPU address the JIT adds,
/// `__jited("addq %gs:{{.*}}, %rax")` and the rest), then `r0 = 0`.
/// `SEC("raw_tp") __success __arch_x86_64`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn percpu_addr(percpu_data: &i32) -> u64 {
        let _r0 = ptr::from_ref(percpu_data);
        let _r1 = ptr::from_ref(percpu_data);
        let _r2 = ptr::from_ref(percpu_data);
        let _r3 = ptr::from_ref(percpu_data);
        let _r4 = ptr::from_ref(percpu_data);
        let _r5 = ptr::from_ref(percpu_data);
        let _r6 = ptr::from_ref(percpu_data);
        let _r7 = ptr::from_ref(percpu_data);
        let _r8 = ptr::from_ref(percpu_data);
        let _r9 = ptr::from_ref(percpu_data);
        0
    }

    holds!(percpu_addr => [LinuxSafe, XDP]);
};

/// `prog_tests/core_reloc_raw.c:51`, `test_early_core_relo`, the CO-RE
/// relocations the kernel applies at load (`core_relos`,
/// `BPF_CORE_ENUMVAL_VALUE` of the enumerator `0` of `enum
/// core_relo_poison_missing`, an enum the kernel BTF lacks, so the kernel
/// poisons the relocated instruction with a call it ends where a path reaches
/// it, "substituting insn #2"). Each `socket_filter` program of the `tests[]`
/// rows runs `r0 = 0; if r0 == 0 goto +1` (`+2` around a 16-byte `ld_imm64`),
/// the instruction of the row as insn #2 on the dead path, then `r0 = 0; exit`;
/// `core_only` of `without_func_info` runs `r0 = 0; if r0 == 0 goto +1; r0 = 0;
/// exit`. `control_load`, the program without the relocation, and
/// `dead_poison_load`, the program whose relocated instruction the kernel
/// poisons on the dead path (`BPF_MOV32_IMM`, `BPF_MOV64_IMM`, `BPF_LDX_MEM`,
/// `BPF_ST_MEM`, `BPF_STX_MEM`, `BPF_LD_IMM64`, "substituting insn #3" for its
/// second half), and both loads of `without_func_info`: `ASSERT_GE(prog_fd,
/// 0)`, the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn without_func_info_control_load() -> u64 {
        let mut r0: u64 = 0;
        if r0 != 0 {
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn without_func_info_poisoned_load() -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            let _poison = ended();
        }
        r0
    }

    #[inline(never)]
    fn poison_exit_control_load() -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            return r0;
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_ja_control_load() -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            return r0;
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_jmp_control_load() -> u64 {
        let r0: u64 = 0;
        if r0 != 0 && r0 == 0 {
            return r0;
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_jmp32_control_load() -> u64 {
        let r0: u64 = 0;
        if r0 != 0 && low32(r0) == 0 {
            return r0;
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_call_control_load(random: u32) -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            let _r0 = u64::from(random);
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_alu_reg_control_load(context: *const u8) -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            let _r0 = u64::from(low32(address(context)));
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_alu64_reg_control_load(context: *const u8) -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            let _r0 = context;
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_ld_abs_control_load(packet: &[u8]) -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            let Some(_r0) = legacy_load::<4>(packet, 0) else {
                return 0;
            };
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_alu_imm_control_load() -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            let _r0 = u64::from(0_u32);
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_alu64_imm_control_load() -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            let _r0: u64 = 0;
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_ldx_control_load(context: &[u8; 192]) -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            let _r0 = load32(context.as_ptr(), 0);
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_st_control_load() -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            let _slot: u32 = 0;
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_stx_control_load() -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            let _slot = low32(r0);
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_ldimm64_control_load() -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            let r0: u64 = 0;
            return r0;
        }
        r0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro dead_poison($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let r0: u64 = 0;
                if r0 != 0 {
                    let _poison = ended();
                }
                let r0: u64 = 0;
                r0
            }
        )+
    }

    dead_poison!(
        poison_alu_imm_dead_poison_load,
        poison_alu64_imm_dead_poison_load,
        poison_ldx_dead_poison_load,
        poison_st_dead_poison_load,
        poison_stx_dead_poison_load,
        poison_ldimm64_dead_poison_load,
    );

    holds!(
        without_func_info_control_load,
        without_func_info_poisoned_load,
        poison_exit_control_load,
        poison_ja_control_load,
        poison_jmp_control_load,
        poison_jmp32_control_load,
        poison_call_control_load,
        poison_alu_reg_control_load,
        poison_alu64_reg_control_load,
        poison_ld_abs_control_load,
        poison_alu_imm_control_load,
        poison_alu64_imm_control_load,
        poison_ldx_control_load,
        poison_st_control_load,
        poison_stx_control_load,
        poison_ldimm64_control_load,
        poison_alu_imm_dead_poison_load,
        poison_alu64_imm_dead_poison_load,
        poison_ldx_dead_poison_load,
        poison_st_dead_poison_load,
        poison_stx_dead_poison_load,
        poison_ldimm64_dead_poison_load,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/core_reloc_raw.c:51`, `test_early_core_relo`, the relocations
/// the kernel ends before it walks a path: `invalid_poison_load` of the rows
/// whose instruction lies outside the forms the kernel poisons
/// (`BPF_EXIT_INSN`, `BPF_JMP_A(1)`, `BPF_JMP_IMM`, `BPF_JMP32_IMM`,
/// `BPF_EMIT_CALL`, `BPF_MOV32_REG`, `BPF_MOV64_REG`: "trying to relocate
/// unrecognized insn #2"; `BPF_LD_ABS`: "insn #2 (LDIMM64) has unexpected
/// form"); `before_subprog_validation`, whose main function `call +2; r0 = 0`
/// ends in the poisoned insn #2 ahead of the local function at insn #3
/// ("substituting insn #2", "last insn is not an exit or jmp"); and
/// `truncated_ldimm64`, the first half of an `ld_imm64` alone ("invalid
/// bpf_ld_imm64 insn"). `ASSERT_LT(prog_fd, 0)` with those log lines: the
/// kernel ends each load.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro relocation_ended($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                ended()
            }
        )+

        breaks!($($name),+ => [LinuxSafe, XDP]);
    }

    relocation_ended!(
        poison_exit_invalid_poison_load,
        poison_ja_invalid_poison_load,
        poison_jmp_invalid_poison_load,
        poison_jmp32_invalid_poison_load,
        poison_call_invalid_poison_load,
        poison_alu_reg_invalid_poison_load,
        poison_alu64_reg_invalid_poison_load,
        poison_ld_abs_invalid_poison_load,
        before_subprog_validation_poisoned_load,
        truncated_ldimm64_truncated_load,
    );
};

/// `prog_tests/btf.c:5776` to `:6562`, the `info_raw_tests[]` that
/// `do_test_info_raw` loads as `tracepoint` programs with the BTF of their
/// `raw_types`, `func_info` and `line_info` ("func_type (main func + one
/// sub)" to "line_info (dead end + subprog start w/ no linfo)"). The kernel
/// checks the two tables in `check_btf_info` before it walks a path: a
/// `func_info_rec_size` of 4 (`invalid func info rec size 4`), a
/// `func_info_cnt` of 1 for two functions (`number of funcs in func_info
/// doesn't match number of subprogs`), a second function that `func_info`
/// places at instruction 2 (`func_info BTF section doesn't match subprog
/// layout in BPF program`), a `line_info` record at instruction 4 of 4
/// (`line_info[4].insn_off`), on the second half of an `ld_imm64` (`Invalid
/// insn code at line_info[1]`), with a nonzero tail (`nonzero tailing record in
/// line_info`), out of order (`Invalid line_info[2].insn_off`) or missing at
/// the start of a function (`missing bpf_line_info for func#0`, `missing
/// bpf_line_info for func#1`) each read as a body of [`ended`] alone. The
/// programs the tables admit: `call +2` of the function at instruction 3 (`r0
/// = 2; exit`) before `r0 = 1; exit`; `r0 = 1; r1 = 2; r0 += r1; exit`; `r2 =
/// 1; r2 += 1; r1 = r2` and a call of the function at instruction 5 (`r0 =
/// r1; r0 += 1; exit`) whose answer the program returns; the first behind a
/// `goto +0`; the second past `if r0 >= 10 goto +1`, which `r0 = 3` never
/// takes, over a dead `exit`; `if r2 >= 0 goto +8` over 8 dead `r2 = 1`
/// before the call of the function at instruction 14; `if r2 >= 0 goto +1`
/// over a call of the dead function `dead` (`r0 = 0` and a call of `func`)
/// before a call of `func` (`r0 = r2; r0 += 1; exit`) and `r0 = 0; exit`,
/// also with `goto +0` at the start of `main` and of `func`, or of `func`
/// alone; `if r2 >= 0 goto +1` over a call of the dead last function `dead`
/// (`r0 = 0; exit`); and `r0 = 0; if r0 >= 1 goto +3` over a call of `func`
/// (`goto +0; exit`, its `r0` unwritten and unread) and `r0 = 0; exit`, the
/// target of the jump an `exit`. `.expected_prog_load_failure = true` with the
/// `.err_str` above for the nine, and a load for the other thirteen: the kernel
/// loads thirteen programs and ends the load of nine.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro table_ended($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                ended()
            }
        )+

        breaks!($($name),+ => [LinuxSafe, XDP]);
    }

    table_ended!(
        btf_func_type_incorrect_func_info_rec_size,
        btf_func_type_incorrect_func_info_cnt,
        btf_func_type_incorrect_bpf_func_info_insn_off,
        btf_line_info_no_subprog_insn_off_prog_len,
        btf_line_info_zero_bpf_insn_code,
        btf_line_info_no_subprog_nonzero_tailing_line_info,
        btf_line_info_subprog_missing_1st_func_line_info,
        btf_line_info_subprog_missing_2nd_func_line_info,
        btf_line_info_subprog_unordered_insn_offset,
    );
};

/// `prog_tests/btf.c:5776` to `:6562`, eight `info_raw_tests[]` programs
/// whose `func_info` and `line_info` the kernel admits, read as the block above
/// names them, each function under the name its `func_info` gives it (`funcB`
/// as `func_b`) or under its instruction where it has none. A load for each:
/// the kernel loads the eight programs.
const _: () = {
    #[inline(never)]
    fn func_b() -> u64 {
        let r0: u64 = 2;
        r0
    }

    #[inline(never)]
    fn btf_func_type_main_func_one_sub() -> u64 {
        let _r0 = func_b();
        let r0: u64 = 1;
        r0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro add($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let mut r0: u64 = 1;
                let r1: u64 = 2;
                r0 = r0.wrapping_add(r1);
                r0
            }
        )+
    }

    add!(
        btf_line_info_no_subprog,
        btf_line_info_no_subprog_zero_tailing_line_info,
    );

    #[inline(never)]
    fn subprog_5(r1: u64) -> u64 {
        let mut r0 = r1;
        r0 = r0.wrapping_add(1);
        r0
    }

    #[inline(never)]
    fn btf_line_info_subprog() -> u64 {
        let mut r2: u64 = 1;
        r2 = r2.wrapping_add(1);
        let r1 = r2;
        subprog_5(r1)
    }

    #[inline(never)]
    fn sub(r1: u64) -> u64 {
        let mut r0 = r1;
        r0 = r0.wrapping_add(1);
        r0
    }

    #[inline(never)]
    fn btf_line_info_subprog_func_info() -> u64 {
        let mut r2: u64 = 1;
        r2 = r2.wrapping_add(1);
        let r1 = r2;
        sub(r1)
    }

    #[inline(never)]
    fn btf_line_info_dead_start() -> u64 {
        // insn 0: `goto +0`
        let mut r0: u64 = 1;
        let r1: u64 = 2;
        r0 = r0.wrapping_add(r1);
        r0
    }

    #[inline(never)]
    fn btf_line_info_dead_end() -> u64 {
        let mut r0: u64 = 1;
        let r1: u64 = 2;
        r0 = r0.wrapping_add(r1);
        if r0 >= 10 {
            return r0;
        }
        r0
    }

    #[inline(never)]
    #[allow(unused_comparisons)]
    fn btf_line_info_dead_code_subprog_func_info() -> u64 {
        let mut r2: u64 = 1;
        r2 = r2.wrapping_add(1);
        let r1 = r2;
        if !(r2 >= 0) {
            let _r2: u64 = 1;
            let _r2: u64 = 1;
            let _r2: u64 = 1;
            let _r2: u64 = 1;
            let _r2: u64 = 1;
            let _r2: u64 = 1;
            let _r2: u64 = 1;
            let _r2: u64 = 1;
        }
        sub(r1)
    }

    holds!(
        btf_func_type_main_func_one_sub,
        btf_line_info_no_subprog,
        btf_line_info_no_subprog_zero_tailing_line_info,
        btf_line_info_subprog,
        btf_line_info_subprog_func_info,
        btf_line_info_dead_start,
        btf_line_info_dead_end,
        btf_line_info_dead_code_subprog_func_info,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/btf.c:6322` to `:6562`, "line_info (dead subprog)", "line_info
/// (dead last subprog)", "line_info (dead subprog + dead start)", "line_info
/// (dead subprog + dead start w/ move)" and "line_info (dead end + subprog
/// start w/ no linfo)": the programs whose `if r2 >= 0` (`r0 >= 1` in the
/// last) leaves a call of a function dead, read as the first block of these
/// programs names them. A load for each: the kernel loads the five programs.
const _: () = {
    #[inline(never)]
    fn func(r2: u64) -> u64 {
        let mut r0 = r2;
        r0 = r0.wrapping_add(1);
        r0
    }

    #[inline(never)]
    fn dead(r2: u64) -> u64 {
        let _r0: u64 = 0;
        func(r2)
    }

    #[inline(never)]
    #[allow(unused_comparisons)]
    fn btf_line_info_dead_subprog() -> u64 {
        let r2: u64 = 1;
        if !(r2 >= 0) {
            let _r0 = dead(r2);
        }
        let _r0 = func(r2);
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn dead_last() -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    #[allow(unused_comparisons)]
    fn btf_line_info_dead_last_subprog() -> u64 {
        let r2: u64 = 1;
        if !(r2 >= 0) {
            let _r0 = dead_last();
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn func_dead_start(r2: u64) -> u64 {
        // insn 10: `goto +0`
        let mut r0 = r2;
        r0 = r0.wrapping_add(1);
        r0
    }

    #[inline(never)]
    fn dead_dead_start(r2: u64) -> u64 {
        let _r0: u64 = 0;
        func_dead_start(r2)
    }

    #[inline(never)]
    #[allow(unused_comparisons)]
    fn btf_line_info_dead_subprog_dead_start() -> u64 {
        // insn 0: `goto +0`
        let r2: u64 = 1;
        if !(r2 >= 0) {
            let _r0 = dead_dead_start(r2);
        }
        let _r0 = func_dead_start(r2);
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn func_move(r2: u64) -> u64 {
        // insn 9: `goto +0`
        let mut r0 = r2;
        r0 = r0.wrapping_add(1);
        r0
    }

    #[inline(never)]
    fn dead_move(r2: u64) -> u64 {
        let _r0: u64 = 0;
        func_move(r2)
    }

    #[inline(never)]
    #[allow(unused_comparisons)]
    fn btf_line_info_dead_subprog_dead_start_w_move() -> u64 {
        let r2: u64 = 1;
        if !(r2 >= 0) {
            let _r0 = dead_move(r2);
        }
        let _r0 = func_move(r2);
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn func_no_linfo() {
        // insn 6: `goto +0`
    }

    #[inline(never)]
    fn btf_line_info_dead_end_subprog_start_w_no_linfo() -> u64 {
        let r0: u64 = 0;
        if r0 >= 1 {
            return r0;
        }
        func_no_linfo();
        let r0: u64 = 0;
        r0
    }

    holds!(
        btf_line_info_dead_subprog,
        btf_line_info_dead_last_subprog,
        btf_line_info_dead_subprog_dead_start,
        btf_line_info_dead_subprog_dead_start_w_move,
        btf_line_info_dead_end_subprog_start_w_no_linfo,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_btf_decl_tag.c:36` to `:50`, `sub`: an
/// `fentry/bpf_fentry_test1` program that calls the global `foo(x)`, whose
/// `struct key_t` (`a` 0, `b` 4, `c` 8) takes `x` in each field and whose
/// zeroed `value_t` (8 bytes) goes into the hash map `hashmap1` through
/// `bpf_map_update_elem`; `foo` returns 0. `prog_tests/btf_tag.c`,
/// "btf_decl_tag", states `ASSERT_OK_PTR(test_btf_decl_tag__open_and_load())`:
/// the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn foo(hashmap1: *const u8, x: i32) -> u64 {
        let mut key = [0_u8; 12];
        let val = [0_u8; 8];
        let x = u64::from(x.cast_unsigned());
        store32(key.as_mut_ptr(), 8, x);
        store32(key.as_mut_ptr(), 4, x);
        store32(key.as_mut_ptr(), 0, x);
        bpf_map_update_elem(hashmap1, key.as_ptr(), val.as_ptr(), 0);
        0
    }

    #[inline(never)]
    fn sub(hashmap1: *const u8, x: i32) -> u64 {
        foo(hashmap1, x)
    }

    holds!(sub => [LinuxSafe, XDP]);
};

/// `progs/btf_type_tag.c:21`, `sub`: an `fentry/bpf_fentry_test1` program
/// returning 0 beside the global `g` of `struct btf_type_tag_test` (`p`, an
/// `int __tag1 * __tag1 __tag2 *`). `prog_tests/btf_tag.c`, "btf_type_tag",
/// states `ASSERT_OK_PTR(btf_type_tag__open_and_load())`: the kernel loads
/// the program.
const _: () = {
    #[inline(never)]
    fn sub(_x: i32) -> u64 {
        0
    }

    holds!(sub => [LinuxSafe, XDP]);
};

/// `progs/btf_type_tag_user.c:17` to `:40` and
/// `progs/btf_type_tag_percpu.c:17` to `:72`, the loads through a pointer
/// the BTF tags `__user` or `__percpu`: `test_user1` and `test_percpu1` load
/// `arg->a` from the tagged argument of `bpf_testmod_test_btf_type_tag_user_1`
/// or `bpf_testmod_test_btf_type_tag_percpu_1`; `test_user2` and
/// `test_percpu2` load the tagged `p` (0) of their argument and `p->a`
/// through it; `test_sys_getsockname` loads `usockaddr->sa_family` from the
/// `__user` argument of `__sys_getsockname`; `test_percpu_load` loads
/// `updated_children` through `cgrp->self.rstat_cpu`, a `__percpu` field of
/// the trusted `struct cgroup` of `tp_btf/cgroup_mkdir`; and
/// `test_percpu_helper` hands that field to `bpf_per_cpu_ptr` with the CPU
/// of `bpf_get_smp_processor_id` and loads 8 bytes through the non-null
/// answer, the others writing the global `g`, each returning 0.
/// `prog_tests/btf_tag.c` loads each program alone through
/// `bpf_program__set_autoload` and states `ASSERT_ERR` on the loads of
/// "btf_type_tag_user_mod1", "btf_type_tag_user_mod2",
/// "btf_type_tag_sys_user_vmlinux", "btf_type_tag_percpu_mod1",
/// "btf_type_tag_percpu_mod2" and "btf_type_tag_percpu_vmlinux_load" (`is
/// ptr_bpf_testmod_btf_type_tag_1 access user memory: off=0`, `is
/// ptr_sockaddr access user memory`, `is ptr_bpf_testmod_btf_type_tag_1
/// access percpu memory: off=0`, `is ptr_css_rstat_cpu access percpu
/// memory`) and `ASSERT_OK` on "btf_type_tag_percpu_vmlinux_helper": the
/// kernel ends the first six loads and loads the seventh.
const _: () = {
    #[inline(never)]
    fn test_user1(_arg: *const u8) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn test_user2(arg: *const u8) -> u64 {
        let mut p = 0_u64;
        bpf_probe_read_kernel((&raw mut p).cast(), 8, arg);
        ended();
        0
    }

    #[inline(never)]
    fn test_sys_getsockname(
        _fd: i32,
        _usockaddr: *const u8,
        _usockaddr_len: *const u8,
    ) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn test_percpu1(_arg: *const u8) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn test_percpu2(arg: *const u8) -> u64 {
        let mut p = 0_u64;
        bpf_probe_read_kernel((&raw mut p).cast(), 8, arg);
        ended();
        0
    }

    #[inline(never)]
    fn test_percpu_load(_rstat_cpu: *const u8, _path: *const u8) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn test_percpu_helper(rstat_cpu: *const u8, _path: *const u8) -> u64 {
        let cpu = bpf_get_smp_processor_id();
        let rstat = bpf_per_cpu_ptr(rstat_cpu, cpu);
        if !rstat.is_null() {
            let _value = load64(rstat, 0);
        }
        0
    }

    breaks!(
        test_user1,
        test_user2,
        test_sys_getsockname,
        test_percpu1,
        test_percpu2,
        test_percpu_load,
        => [LinuxSafe, XDP]
    );
    holds!(test_percpu_helper => [LinuxSafe, XDP]);
};
