//! BTF: the types the kernel reads a pointer through, which decide whether
//! a pointer a program walks to from a trusted object stays trusted (the
//! nested-trust allowlist of its fields), which typedef a load resolves,
//! where a struct ends for a field load, and which pointer a kfunc answers
//! as trusted; and the CO-RE relocations the loader resolves against a
//! target BTF, which place every relocated field, size, existence bit and
//! enumerator value of a program before the kernel reads it.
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
//! - `progs/test_ksyms_btf_write_check.c`, with the verdicts
//!   `prog_tests/ksyms_btf.c` states on its loads: `handler1`, `handler2`.
//! - `progs/test_ksyms_btf_null_check.c`, with the verdict
//!   `prog_tests/ksyms_btf.c` states on its `__open_and_load`: `handler`.
//! - `prog_tests/core_reloc.c` with `progs/core_reloc_types.h`: all 78 rows of
//!   `test_cases[]`, each the program of its `bpf_obj_file` loaded against the
//!   target BTF of its `btf_src_file` (`btf_custom_path`, a
//!   `progs/btf__core_reloc_*.c` object the block of the row names), under the
//!   name of its subtest: `kernel` (`progs/test_core_reloc_kernel.c`);
//!   `module_probed`, `module_direct` (`progs/test_core_reloc_module.c`);
//!   `flavors`, `flavors__err_wrong_name` (`progs/test_core_reloc_flavors.c`);
//!   the thirteen `nesting` rows (`progs/test_core_reloc_nesting.c`); the
//!   eleven `arrays` rows (`progs/test_core_reloc_arrays.c`); the seven
//!   `primitives` rows (`progs/test_core_reloc_primitives.c`); the three `mods`
//!   rows (`progs/test_core_reloc_mods.c`); the two `ptr_as_arr` rows
//!   (`progs/test_core_reloc_ptr_as_arr.c`); the three `ints` rows
//!   (`progs/test_core_reloc_ints.c`); `misc` (`progs/test_core_reloc_misc.c`);
//!   the three `existence` rows (`progs/test_core_reloc_existence.c`); the ten
//!   `bitfields` rows, `probed:` and `direct:`
//!   (`progs/test_core_reloc_bitfields_probed.c`,
//!   `progs/test_core_reloc_bitfields_direct.c`); the four `size` rows
//!   (`progs/test_core_reloc_size.c`); the six `type_based` rows
//!   (`progs/test_core_reloc_type_based.c`); the two `type_id` rows
//!   (`progs/test_core_reloc_type_id.c`); the four `enumval` rows
//!   (`progs/test_core_reloc_enumval.c`); the four `enum64val` rows
//!   (`progs/test_core_reloc_enum64val.c`). `test_core_reloc_btfgen` loads the
//!   same programs against the minimal BTF `bpftool gen min_core_btf` cuts from
//!   each target, which keeps every relocated value, so each body stands for
//!   both subtests of its row.
//! - `progs/test_log_fixup.c`, with the verdicts `prog_tests/log_fixup.c`
//!   states on each load: `bad_relo`, `bad_relo_subprog` with `bad_subprog`,
//!   `use_missing_map`, `use_missing_kfunc`.
//! - `progs/core_kern.c` and `progs/core_kern_overflow.c`, with the verdicts
//!   `prog_tests/core_kern.c` and `prog_tests/core_kern_overflow.c` state on
//!   their light skeletons: `tp_xdp_devmap_xmit_multi`,
//!   `fentry_eth_type_trans`, `fexit_eth_type_trans`, `balancer_ingress`,
//!   `core_relo_proto` with `randmap`; `core_relo_proto`.
//! - `progs/test_core_autosize.c`, with the verdicts
//!   `prog_tests/core_autosize.c` states on its two loads: `handle_samesize`,
//!   `handle_downsize`, `handle_probed`, `handle_signed`.
//! - `progs/test_core_extern.c`, with the verdicts `prog_tests/core_extern.c`
//!   states on its 36 loads, one per `.kconfig` text: `handle_sys_enter` under
//!   the name of each subtest, `default_search_path` to `u64_max_1`.
//! - `progs/test_core_retro.c`, `progs/test_core_read_macros.c` and
//!   `progs/test_btf_ext.c`, with the verdicts `prog_tests/core_retro.c`,
//!   `prog_tests/core_read_macros.c` and `prog_tests/test_btf_ext.c` state on
//!   their `__open_and_load`: `handle_sys_enter`; `handler`; `global_func` with
//!   `f0`.
//! - `progs/test_ksyms.c`, `progs/test_ksyms_weak.c`,
//!   `progs/test_ksyms_module.c` and `progs/test_ksyms_btf.c`, with the
//!   verdicts `prog_tests/ksyms.c`, `prog_tests/ksyms_btf.c` and
//!   `prog_tests/ksyms_module.c` state on their `__open_and_load`: `handler`;
//!   `pass_handler`; `load`, `load_256`; `handler`.
//! - `progs/test_ctx.c`, with the verdict `prog_tests/exe_ctx.c` states on
//!   `test_ctx__open_and_load`: `trigger_all_contexts`, `on_hardirq`,
//!   `on_softirq`.
//! - `progs/profiler1.c`, `progs/profiler2.c` and `progs/profiler3.c` with
//!   `progs/profiler.inc.h` and `progs/profiler.h`, with the verdicts
//!   `prog_tests/test_profiler.c` states on their `__open_and_load`: the eight
//!   programs `kprobe__proc_sys_write`, `tracepoint__syscalls__sys_enter_kill`,
//!   `raw_tracepoint__sched_process_exit`,
//!   `raw_tracepoint__sched_process_exec`, `kprobe_ret__do_file_open`,
//!   `kprobe__vfs_link`, `kprobe__vfs_symlink` and
//!   `raw_tracepoint__sched_process_fork` of each object.
//!
//! A pointer field of a trusted kernel object that the nested-trust
//! allowlists keep trusted reads through the [`Trusted`] deref of the struct
//! of [`kernel`] the argument points to (`kernel/bpf/verifier.c:5869` to
//! `:5937`): `task->cpus_ptr` (`BTF_TYPE_SAFE_RCU`) as the [`Rcu`] pointer
//! [`rcu_pointer`] makes of the field, `skb->sk`
//! (`BTF_TYPE_SAFE_RCU_OR_NULL`) as the pointer [`kernel_pointer`] makes of
//! it, and the address of a field a trusted object embeds
//! (`&task->cpus_mask`) as the address of the field of the reference
//! [`Trusted::get`] lends. A field the allowlists leave out
//! (`task->user_cpus_ptr`, `skb->next`) loads the same way and answers an
//! untrusted pointer, which a kfunc or helper taking a trusted pointer ends
//! (`R2 must be`, `R2 type=untrusted_ptr_ expected=ptr_, trusted_ptr_,
//! rcu_ptr_`), so its call reads as [`ended`].
//!
//! A row of `prog_tests/core_reloc.c` reads `data`, the `.bss` global of its
//! program (`in` at 0, `out` at 256, then `skip` at 512 and `my_pid_tgid`
//! at 520 where the program declares them), as `&mut [u8; N]`, `N` its
//! size. Each `bpf_core_read` reads [`bpf_probe_read_kernel`] of the local
//! size into `out` from `in` at the offset the target BTF gives the relocated
//! field, and each other relocated constant (a field size or offset, the
//! existence of a field, a type or an enumerator, a type size, an enumerator
//! value, the byte offset, byte size and shifts of a bitfield) stands as the
//! value libbpf writes from that target.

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
    static SK_STORAGE_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 8, 0, BPF_F_NO_PREALLOC);

    #[inline(never)]
    fn test_invalid_nested_user_cpus(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let task = trusted_argument::<kernel::TaskStruct>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let _user_cpus_ptr =
            kernel_pointer::<kernel::Cpumask>(task.user_cpus_ptr);
        ended();
        0
    }

    #[inline(never)]
    fn test_invalid_skb_field(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let _sk_storage_map = &raw const SK_STORAGE_MAP;
        let skb = trusted_argument::<kernel::SkBuff>(
            ptr::from_ref(context).cast::<u8>(),
            1,
        );
        let _next = kernel_pointer::<kernel::SkBuff>(skb.next);
        ended();
        0
    }

    #[inline(never)]
    fn test_read_cpumask(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let task = trusted_argument::<kernel::TaskStruct>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let cpus_ptr = rcu_pointer::<kernel::Cpumask>(task.cpus_ptr);
        bpf_cpumask_test_cpu(0, cpus_ptr.get());
        0
    }

    #[inline(never)]
    fn test_skb_field(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let sk_storage_map = &raw const SK_STORAGE_MAP;
        let skb = trusted_argument::<kernel::SkBuff>(
            ptr::from_ref(context).cast::<u8>(),
            1,
        );
        let sk = kernel_pointer::<kernel::Sock>(skb.sk);
        bpf_sk_storage_get(sk_storage_map, sk.cast(), ptr::null_mut(), 0);
        0
    }

    #[inline(never)]
    fn test_nested_offset(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let task = trusted_argument::<kernel::TaskStruct>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        bpf_cpumask_first_zero(&task.get().cpus_mask);
        0
    }

    breaks!(test_invalid_nested_user_cpus, test_invalid_skb_field, => [LinuxSafe, XDP]);
    pending!(
        test_read_cpumask,
        test_skb_field,
        test_nested_offset,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_default_trusted_ptr.c:13` to `:27`: the pointer
/// `bpf_kfunc_get_default_trusted_ptr_test()` answers, trusted, handed to a
/// kfunc taking a trusted argument. `SEC("syscall") __success
/// __retval(0)`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn test_default_trusted_ptr(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let trusted_ptr = bpf_kfunc_get_default_trusted_ptr_test();
        bpf_kfunc_put_default_trusted_ptr_test(trusted_ptr);
        0
    }

    pending!(test_default_trusted_ptr => [LinuxSafe, XDP]);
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
    /// `struct test_flex_batch` (`progs/verifier_btf_flex_array.c`, 4
    /// bytes): `nr` 0 and the empty `events[]` at 4.
    #[repr(C)]
    struct TestFlexBatch {
        nr: i32,
    }

    /// `struct map_value` (`progs/verifier_btf_flex_array.c`, 8 bytes): the
    /// referenced kptr `batch` 0, the value BTF of `batches`.
    #[repr(C)]
    struct MapValue {
        batch: Kptr<TestFlexBatch>,
    }

    #[inline(never)]
    fn stash_and_peek(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        v: Option<&mut MapValue>,
        local_type_id: u64,
    ) -> u64 {
        sleepable();
        let _key: i32 = 0;
        let Some(v) = v else {
            return 0;
        };
        let Some(b) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        let b = b.cast::<TestFlexBatch>();
        store32(b.as_ptr().cast_mut().cast(), 0, 1);
        let old = bpf_kptr_xchg(&raw mut v.batch, Some(b));
        if let Some(old) = old {
            bpf_obj_drop(old.cast());
        }
        let b = load_kptr(ptr::from_ref(v).cast(), 0);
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
    fn resolve_typedef(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let r1 = kernel_pointer::<kernel::SkbSharedInfo>(load64(
            core::ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        let _r2: u64 = btf_member(r1, field!(SkbSharedInfo, frags));
        0
    }

    pending!(resolve_typedef => [LinuxSafe, XDP]);
};

/// `progs/verifier_percpu_addr.c:16` to `:58`, "per-CPU address resolution":
/// `r0` to `r9` each loaded with the address of the `.percpu` global
/// `percpu_data` (`ld_imm64` followed by the per-CPU address the JIT adds,
/// `__jited("addq %gs:{{.*}}, %rax")` and the rest), then `r0 = 0`.
/// `SEC("raw_tp") __success __arch_x86_64`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn percpu_addr(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        percpu_data: &i32,
    ) -> u64 {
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
    fn without_func_info_control_load(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 0;
        if r0 != 0 {
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn without_func_info_poisoned_load(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            let _poison = ended();
        }
        r0
    }

    #[inline(never)]
    fn poison_exit_control_load(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            return r0;
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_ja_control_load(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            return r0;
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_jmp_control_load(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        if r0 != 0 && r0 == 0 {
            return r0;
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_jmp32_control_load(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        if r0 != 0 && low32(r0) == 0 {
            return r0;
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_call_control_load(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            let _r0 = random;
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_alu_reg_control_load(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r0: u64 = 0;
        if r0 != 0 {
            let _r0 = u64::from(low32(address(context)));
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_alu64_reg_control_load(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r0: u64 = 0;
        if r0 != 0 {
            let _r0 = context;
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_ld_abs_control_load(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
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
    fn poison_alu_imm_control_load(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            let _r0 = u64::from(0_u32);
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_alu64_imm_control_load(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            let _r0: u64 = 0;
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_ldx_control_load(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            let _r0 = load32(core::ptr::from_ref(context).cast::<u8>(), 0);
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_st_control_load(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            let _slot: u32 = 0;
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_stx_control_load(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        if r0 != 0 {
            let _slot = low32(r0);
        }
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn poison_ldimm64_control_load(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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
            fn $name(_context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>) -> u64 {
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
    fn btf_func_type_main_func_one_sub(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let _r0 = func_b();
        let r0: u64 = 1;
        r0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro add($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(_context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>) -> u64 {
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
    fn btf_line_info_subprog(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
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
    fn btf_line_info_subprog_func_info(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let mut r2: u64 = 1;
        r2 = r2.wrapping_add(1);
        let r1 = r2;
        sub(r1)
    }

    #[inline(never)]
    fn btf_line_info_dead_start(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        // insn 0: `goto +0`
        let mut r0: u64 = 1;
        let r1: u64 = 2;
        r0 = r0.wrapping_add(r1);
        r0
    }

    #[inline(never)]
    fn btf_line_info_dead_end(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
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
    fn btf_line_info_dead_code_subprog_func_info(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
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
    fn btf_line_info_dead_subprog(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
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
    fn btf_line_info_dead_last_subprog(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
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
    fn btf_line_info_dead_subprog_dead_start(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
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
    fn btf_line_info_dead_subprog_dead_start_w_move(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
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
    fn btf_line_info_dead_end_subprog_start_w_no_linfo(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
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
    static HASHMAP1: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 12, 8, 3, 0);

    #[inline(never)]
    fn foo(x: i32) -> u64 {
        let mut key = [0_u8; 12];
        let val = [0_u8; 8];
        let x = u64::from(x.cast_unsigned());
        store32(key.as_mut_ptr(), 8, x);
        store32(key.as_mut_ptr(), 4, x);
        store32(key.as_mut_ptr(), 0, x);
        bpf_map_update_elem(&raw const HASHMAP1, key.as_ptr(), val.as_ptr(), 0);
        0
    }

    #[inline(never)]
    fn sub(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        x: i32,
    ) -> u64 {
        foo(x)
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
    fn sub(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        _x: i32,
    ) -> u64 {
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
/// `test_percpu_helper` hands that field (`rstat_cpu` 32 of `struct
/// cgroup_subsys_state`, a `__percpu` pointer to the 32 bytes of `struct
/// css_rstat_cpu`) to `bpf_per_cpu_ptr` with the CPU of
/// `bpf_get_smp_processor_id` and loads the 8 bytes of `updated_children`
/// (0) through the non-null answer, the others writing the global `g`, each
/// returning 0.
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
    fn test_user1(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn test_user2(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let arg = kernel_pointer::<kernel::BpfTestmodBtfTypeTag2>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        let _p: *const kernel::BpfTestmodBtfTypeTag1 =
            btf_member(arg, field!(BpfTestmodBtfTypeTag2, p));
        ended();
        0
    }

    #[inline(never)]
    fn test_sys_getsockname(
        _context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        _fd: i32,
        _usockaddr: *const u8,
        _usockaddr_len: *const u8,
    ) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn test_percpu1(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn test_percpu2(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let arg = kernel_pointer::<kernel::BpfTestmodBtfTypeTag3>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        let _p: *const kernel::BpfTestmodBtfTypeTag1 =
            btf_member(arg, field!(BpfTestmodBtfTypeTag3, p));
        ended();
        0
    }

    #[inline(never)]
    fn test_percpu_load(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        _rstat_cpu: *const u8,
        _path: *const u8,
    ) -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn test_percpu_helper(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let cgrp = trusted_argument::<kernel::Cgroup>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let cpu = low32(bpf_get_smp_processor_id());
        let rstat = bpf_per_cpu_ptr(
            kernel_pointer::<kernel::CssRstatCpu>(cgrp.self_.rstat_cpu).cast(),
            u64::from(cpu),
        );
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
    pending!(test_percpu_helper => [LinuxSafe, XDP]);
};

/// `progs/test_ksyms_btf_write_check.c:12` to `:40`, `handler1` and
/// `handler2`: `raw_tp/sys_enter` programs store -1 through the copy of the
/// `const int` ksym `bpf_prog_active` that `bpf_per_cpu_ptr` answers for
/// the current CPU past its null check, and hand the copy
/// `bpf_this_cpu_ptr` answers to the global `write_active(int *p)`, which
/// stores 42 through `p` past its null check. "write_check" of
/// `prog_tests/ksyms_btf.c` loads each program alone and states
/// `ASSERT_ERR(test_ksyms_btf_write_check__load(skel), "unexpected load of a
/// prog writing to ksym memory")`: the kernel ends both loads. The copy of a
/// `const` ksym stands as read-only memory, so the store into it and its
/// pass to a parameter of writable memory read as [`ended`].
const _: () = {
    static BPF_PROG_ACTIVE: PerCpu<i32> = PerCpu::new();

    #[inline(never)]
    fn handler1(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let cpu = low32(bpf_get_smp_processor_id());
        let active = bpf_per_cpu_ptr(
            (&raw const BPF_PROG_ACTIVE).cast(),
            u64::from(cpu),
        );
        if !active.is_null() {
            ended();
        }
        0
    }

    #[inline(never)]
    fn handler2(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let _active = bpf_this_cpu_ptr((&raw const BPF_PROG_ACTIVE).cast());
        ended();
        0
    }

    breaks!(handler1, handler2 => [LinuxSafe, XDP]);
};

/// `progs/test_ksyms_btf_null_check.c`, `handler`: a `raw_tp/sys_enter`
/// program takes the copies of the ksyms `runqueues` (`struct rq`) and
/// `bpf_prog_active` that `bpf_per_cpu_ptr` answers for the current CPU,
/// and past the null check of the second alone loads the `int` it points
/// to and the `cpu` of the first (2856 of `struct rq`).
/// "null_check" of `prog_tests/ksyms_btf.c` states `CHECK(skel, "skel_open",
/// "unexpected load of a prog missing null check")`: the kernel ends the
/// load at the field load through the copy it holds possibly null.
const _: () = {
    static RUNQUEUES: PerCpu<kernel::Rq> = PerCpu::new();
    static BPF_PROG_ACTIVE: PerCpu<i32> = PerCpu::new();

    #[inline(never)]
    fn handler(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let cpu = low32(bpf_get_smp_processor_id());
        let rq = bpf_per_cpu_ptr((&raw const RUNQUEUES).cast(), u64::from(cpu));
        let active = bpf_per_cpu_ptr(
            (&raw const BPF_PROG_ACTIVE).cast(),
            u64::from(cpu),
        );
        if !active.is_null() {
            let _active = load32(active, 0);
            let _cpu = load32(rq, field!(Rq, cpu).cast_signed());
        }
        0
    }

    breaks!(handler => [LinuxSafe, XDP]);
};

/// `bpf_core_read(out + dst, size, in + src)` for each read of a row of
/// `prog_tests/core_reloc.c`, in the order the program reads them: the
/// probe read of `size` bytes at the relocated offset `src` of `data.in`
/// into the local offset `dst` of `data.out`, and a return of 1 at the
/// first nonzero answer.
#[rustc_macro_transparency = "semiopaque"]
macro core_reads(
    $input:ident, $out:ident: $(($dst:literal, $size:literal, $src:literal))*
) {
    $(
        if bpf_probe_read_kernel(
            $out.wrapping_add($dst),
            <u64 as From<u32>>::from($size),
            $input.wrapping_add($src),
        ).cast_signed() != 0
        {
            return 1;
        }
    )*
}

/// One program per row of `prog_tests/core_reloc.c` whose reads all
/// resolve: its line, its subtest name and its reads, then the return of 0.
/// The kernel loads each program.
#[rustc_macro_transparency = "semiopaque"]
macro core_read_rows($(
    $line:literal $name:ident: $(($dst:literal, $size:literal, $src:literal))*;
)+) {
    $(
        #[inline(never)]
        #[allow(non_snake_case)]
        fn $name(
            _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
            data: &mut [u8; 512],
        ) -> u64 {
            let input = data.as_mut_ptr();
            let out = input.wrapping_add(256);
            core_reads!(input, out: $(($dst, $size, $src))*);
            0
        }

        holds!($name => [LinuxSafe, XDP]);
    )+
}

/// One program per row of `prog_tests/core_reloc.c` whose target leaves a
/// relocated accessor unmatched: its line, its subtest name, the reads that
/// resolve ahead of it, then the local offset and size of the read whose
/// source address the poisoned instruction computes ("invalid func
/// unknown#195896080"), which the kernel ends on the path that reaches it.
#[rustc_macro_transparency = "semiopaque"]
macro core_read_poisoned($(
    $line:literal $name:ident:
        $(($dst:literal, $size:literal, $src:literal))*
        => ($poisoned_dst:literal, $poisoned_size:literal);
)+) {
    $(
        #[inline(never)]
        #[allow(non_snake_case)]
        fn $name(
            _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
            data: &mut [u8; 512],
        ) -> u64 {
            let input = data.as_mut_ptr();
            let out = input.wrapping_add(256);
            core_reads!(input, out: $(($dst, $size, $src))*);
            let poisoned = ptr::with_exposed_provenance(offset(ended()));
            if bpf_probe_read_kernel(
                out.wrapping_add($poisoned_dst),
                <u64 as From<u32>>::from($poisoned_size),
                poisoned,
            ).cast_signed() != 0
            {
                return 1;
            }
            0
        }

        breaks!($name => [LinuxSafe, XDP]);
    )+
}

/// One body per row of `prog_tests/core_reloc.c` whose relocation libbpf
/// ends before the program reaches the kernel (`bpf_object__load` answers
/// the error): its line and its subtest name.
#[rustc_macro_transparency = "semiopaque"]
macro core_relocation_ended($($line:literal $name:ident;)+) {
    $(
        #[inline(never)]
        #[allow(non_snake_case)]
        fn $name(_context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>) -> u64 {
            ended()
        }

        breaks!($name => [LinuxSafe, XDP]);
    )+
}

/// `progs/test_core_reloc_flavors.c:45`, `test_core_flavors`, which
/// `prog_tests/core_reloc.c:574` and `:576` load against the target BTF of
/// `progs/btf__core_reloc_flavors.c` (`flavors`) and of
/// `progs/btf__core_reloc_flavors__err_wrong_name.c`
/// (`flavors__err_wrong_name`): the `raw_tracepoint/sys_enter` program reads
/// `a` through the local flavor `core_reloc_flavors___weird`, `b` through
/// `core_reloc_flavors___reversed` and `c` through `core_reloc_flavors`, each
/// a `bpf_core_read` of 4 bytes from `data.in` into `out->a` (0), `out->b`
/// (4) and `out->c` (8), and returns 1 at the first nonzero answer and 0 past
/// the three. The target `struct core_reloc_flavors` places `a`, `b` and `c`
/// at 0, 4 and 8; `struct core_reloc_flavors__err_wrong_name` lacks the
/// flavor separator `___`, so the relocation of `a` finds an empty candidate
/// list and libbpf poisons its instruction. `ASSERT_OK(err, "obj_load")` on
/// the first row and `.fails = true` (`FLAVORS_ERR_CASE`) on the second: the
/// kernel loads the first program and ends the second at its first read.
const _: () = {
    core_read_rows! {
        574 flavors: (0, 4, 0) (4, 4, 4) (8, 4, 8);
    }

    core_read_poisoned! {
        576 flavors__err_wrong_name: => (0, 4);
    }
};

/// `progs/test_core_reloc_nesting.c:36`, `test_core_nesting`, which
/// `prog_tests/core_reloc.c:579` to `:592` load against thirteen targets: the
/// program reads `in->a.a.a` into `out->a.a.a` (0) and `in->b.b.b` into
/// `out->b.b.b` (4) with `bpf_core_read` of 4 bytes each and returns 1 at the
/// first nonzero answer, 0 past both. The five targets of `NESTING_CASE`
/// place `a.a.a` and `b.b.b` at 0 and 4 (`progs/btf__core_reloc_nesting.c`),
/// 4 and 8 (`progs/btf__core_reloc_nesting___anon_embed.c`, the anonymous
/// unions inlined), 8 and 16
/// (`progs/btf__core_reloc_nesting___struct_union_mixup.c`), 4 and 12
/// (`progs/btf__core_reloc_nesting___extra_nesting.c`, anonymous levels in
/// between) and 4 and 16 (`progs/btf__core_reloc_nesting___dup_compat_types.c`,
/// whose three flavors agree on both). Six targets of `NESTING_ERR_CASE`
/// resolve `a.a.a` to 0 and leave `b.b.b` unmatched, so libbpf poisons the
/// second read: `progs/btf__core_reloc_nesting___err_missing_field.c`
/// (`b.b.x`), `progs/btf__core_reloc_nesting___err_array_field.c` (`int
/// b[1]`), `progs/btf__core_reloc_nesting___err_missing_container.c` (`b.x`),
/// `progs/btf__core_reloc_nesting___err_nonstruct_container.c` (`b.b` a
/// pointer), `progs/btf__core_reloc_nesting___err_array_container.c`
/// (`b.b[1]`) and `progs/btf__core_reloc_nesting___err_partial_match_dups.c`,
/// whose flavor `__a` alone matches `a.a.a` and so narrows the candidate list
/// of the type to itself ahead of `b.b.b`. Two of them end the load in
/// libbpf: `progs/btf__core_reloc_nesting___err_dup_incompat_types.c`, whose
/// two flavors place `b.b.b` at 4 and at 8 ("field offset ambiguity"), and
/// `progs/btf__core_reloc_nesting___err_too_deep.c`, whose `b.b.b` lies 65
/// levels deep, past `BPF_CORE_SPEC_MAX_LEN` (64, `-E2BIG`).
/// `ASSERT_OK(err, "obj_load")` on the five and `.fails = true` on the eight:
/// the kernel loads five programs and ends six at the second read, and
/// libbpf ends the load of the other two.
const _: () = {
    core_read_rows! {
        579 nesting: (0, 4, 0) (4, 4, 4);
        580 nesting___anon_embed: (0, 4, 4) (4, 4, 8);
        581 nesting___struct_union_mixup: (0, 4, 8) (4, 4, 16);
        582 nesting___extra_nesting: (0, 4, 4) (4, 4, 12);
        583 nesting___dup_compat_types: (0, 4, 4) (4, 4, 16);
    }

    core_read_poisoned! {
        585 nesting___err_missing_field: (0, 4, 0) => (4, 4);
        586 nesting___err_array_field: (0, 4, 0) => (4, 4);
        587 nesting___err_missing_container: (0, 4, 0) => (4, 4);
        588 nesting___err_nonstruct_container: (0, 4, 0) => (4, 4);
        589 nesting___err_array_container: (0, 4, 0) => (4, 4);
        591 nesting___err_partial_match_dups: (0, 4, 0) => (4, 4);
    }

    core_relocation_ended! {
        590 nesting___err_dup_incompat_types;
        592 nesting___err_too_deep;
    }
};

/// `progs/test_core_reloc_arrays.c:40`, `test_core_arrays`, which
/// `prog_tests/core_reloc.c:595` to `:606` load against eleven targets: the
/// program reads `in->a[2]` into `out->a2` (0, 4 bytes), `in->b[1][2][3]`
/// into `out->b123` (8, 1 byte), `in->c[1].c` into `out->c1c` (12),
/// `in->d[0][0].d` into `out->d00d` (16) and `in->f[0][1].c` into
/// `out->f01c` (20) with `bpf_core_read`, returning 1 at the first nonzero
/// answer, then takes `a = __builtin_preserve_access_index(in->a)` and
/// stores `a[0] + a[1] + a[2] + a[3]` (32-bit sums of the loads at 0, 4, 8
/// and 12 past `a`) into `out->a3` (4) and returns 0. Each row of
/// `ARRAYS_CASE` spells the five relocated offsets and the offset of `a`:
/// `progs/btf__core_reloc_arrays.c`,
/// `progs/btf__core_reloc_arrays___equiv_zero_sz_arr.c` and
/// `progs/btf__core_reloc_arrays___fixed_arr.c` (8, 43, 52, 72, 92),
/// `progs/btf__core_reloc_arrays___diff_arr_dim.c` (`a[7]`, `b[3][4][5]`,
/// `c[4]`, `d[2][3]`, `f[1][3]`: 8, 61, 96, 124, 176) and
/// `progs/btf__core_reloc_arrays___diff_arr_val_sz.c` (12-byte elements with
/// `c` and `d` at 4: 8, 43, 60, 84, 120), `a` at 0 in each. The rows of
/// `ARRAYS_ERR_CASE` leave one accessor unmatched, so libbpf poisons the read
/// that takes it: `a[2]` past the two elements of
/// `progs/btf__core_reloc_arrays___err_too_small.c` and on the plain `int a`
/// of `progs/btf__core_reloc_arrays___err_non_array.c`, the first read;
/// `b[1][2][3]` on the two dimensions of
/// `progs/btf__core_reloc_arrays___err_too_shallow.c`, the second;
/// `c[1].c` on the `int c[3]` of
/// `progs/btf__core_reloc_arrays___err_wrong_val_type.c`, the third; and
/// `f[0][1].c` on the zero-sized `f[0][2]` that
/// `progs/btf__core_reloc_arrays___err_bad_zero_sz_arr.c` places first,
/// outside the flexible array a last member forms, the fifth.
/// `progs/btf__core_reloc_arrays___err_bad_signed_arr_elem_sz.c` turns `a`
/// into `short a[5]`: the five reads resolve (4, 33, 44, 64, 84), and libbpf
/// poisons the load of `a[0]` that carries the relocation of `a`, whose
/// element shrinks from the 4 bytes of `int` to 2 signed bytes ("accesses
/// field incorrectly"). `ASSERT_OK(err, "obj_load")` on the five and
/// `.fails = true` on the six: the kernel loads five programs and ends six
/// at the poisoned instruction.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro arrays($(
        $line:literal $name:ident:
            $(($dst:literal, $size:literal, $src:literal))*, a = $a:literal;
    )+) {
        $(
            #[inline(never)]
            #[allow(non_snake_case)]
            fn $name(
                _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
                data: &mut [u8; 512],
            ) -> u64 {
                let input = data.as_mut_ptr();
                let out = input.wrapping_add(256);
                core_reads!(input, out: $(($dst, $size, $src))*);
                let a = input.wrapping_add($a);
                let a3 = low32(load32(a, 0))
                    .wrapping_add(low32(load32(a, 4)))
                    .wrapping_add(low32(load32(a, 8)))
                    .wrapping_add(low32(load32(a, 12)));
                store32(out, 4, u64::from(a3));
                0
            }

            holds!($name => [LinuxSafe, XDP]);
        )+
    }

    arrays! {
        595 arrays:
            (0, 4, 8) (8, 1, 43) (12, 4, 52) (16, 4, 72) (20, 4, 92), a = 0;
        596 arrays___diff_arr_dim:
            (0, 4, 8) (8, 1, 61) (12, 4, 96) (16, 4, 124) (20, 4, 176), a = 0;
        597 arrays___diff_arr_val_sz:
            (0, 4, 8) (8, 1, 43) (12, 4, 60) (16, 4, 84) (20, 4, 120), a = 0;
        598 arrays___equiv_zero_sz_arr:
            (0, 4, 8) (8, 1, 43) (12, 4, 52) (16, 4, 72) (20, 4, 92), a = 0;
        599 arrays___fixed_arr:
            (0, 4, 8) (8, 1, 43) (12, 4, 52) (16, 4, 72) (20, 4, 92), a = 0;
    }

    core_read_poisoned! {
        601 arrays___err_too_small: => (0, 4);
        602 arrays___err_too_shallow: (0, 4, 8) => (8, 1);
        603 arrays___err_non_array: => (0, 4);
        604 arrays___err_wrong_val_type: (0, 4, 8) (8, 1, 43) => (12, 4);
        605 arrays___err_bad_zero_sz_arr:
            (0, 4, 8) (8, 1, 43) (12, 4, 52) (16, 4, 72) => (20, 4);
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn arrays___err_bad_signed_arr_elem_sz(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        data: &mut [u8; 512],
    ) -> u64 {
        let input = data.as_mut_ptr();
        let out = input.wrapping_add(256);
        core_reads!(
            input, out: (0, 4, 4) (8, 1, 33) (12, 4, 44) (16, 4, 64) (20, 4, 84)
        );
        let a = input.wrapping_add(0);
        let a0 = ended();
        let a3 = low32(a0)
            .wrapping_add(low32(load32(a, 4)))
            .wrapping_add(low32(load32(a, 8)))
            .wrapping_add(low32(load32(a, 12)));
        store32(out, 4, u64::from(a3));
        0
    }

    breaks!(arrays___err_bad_signed_arr_elem_sz => [LinuxSafe, XDP]);
};

/// `progs/test_core_reloc_primitives.c:31`, `test_core_primitives`, which
/// `prog_tests/core_reloc.c:609` to `:616` load against seven targets: the
/// program reads `in->a` (1 byte), `in->b` and `in->c` (4 bytes each),
/// `in->d` and `in->f` (8 bytes each) into `out->a` (0), `out->b` (4),
/// `out->c` (8), `out->d` (16) and `out->f` (24) with `bpf_core_read`,
/// returning 1 at the first nonzero answer and 0 past the five. The targets
/// of `PRIMITIVES_CASE` place the five fields at 0, 4, 8, 16, 24
/// (`progs/btf__core_reloc_primitives.c`), 0, 4, 24, 8, 16
/// (`progs/btf__core_reloc_primitives___diff_enum_def.c`, an inline enum of
/// other values), 24, 20, 16, 8, 0
/// (`progs/btf__core_reloc_primitives___diff_func_proto.c`, `f` a pointer to
/// another prototype) and 8, 12, 16, 0, 24
/// (`progs/btf__core_reloc_primitives___diff_ptr_type.c`, `d` a `const char
/// * const`). The targets of `PRIMITIVES_ERR_CASE`
/// (`progs/btf__core_reloc_primitives___err_non_enum.c`,
/// `progs/btf__core_reloc_primitives___err_non_int.c`,
/// `progs/btf__core_reloc_primitives___err_non_ptr.c`) each declare `char
/// a[1]`, an array where the program reads the integer `a`, so libbpf
/// poisons the first read. `ASSERT_OK(err, "obj_load")` on four rows and
/// `.fails = true` on three: the kernel loads four programs and ends three at
/// the first read.
const _: () = {
    core_read_rows! {
        609 primitives: (0, 1, 0) (4, 4, 4) (8, 4, 8) (16, 8, 16) (24, 8, 24);
        610 primitives___diff_enum_def:
            (0, 1, 0) (4, 4, 4) (8, 4, 24) (16, 8, 8) (24, 8, 16);
        611 primitives___diff_func_proto:
            (0, 1, 24) (4, 4, 20) (8, 4, 16) (16, 8, 8) (24, 8, 0);
        612 primitives___diff_ptr_type:
            (0, 1, 8) (4, 4, 12) (8, 4, 16) (16, 8, 0) (24, 8, 24);
    }

    core_read_poisoned! {
        614 primitives___err_non_enum: => (0, 1);
        615 primitives___err_non_int: => (0, 1);
        616 primitives___err_non_ptr: => (0, 1);
    }
};

/// `progs/test_core_reloc_mods.c:56`, `test_core_mods`;
/// `progs/test_core_reloc_ptr_as_arr.c:22`, `test_core_ptr_as_arr`;
/// `progs/test_core_reloc_ints.c:29`, `test_core_ints`; and
/// `progs/test_core_reloc_misc.c:38`, `test_core_misc`, which
/// `prog_tests/core_reloc.c:619` to `:634` load against nine targets, each a
/// run of `bpf_core_read` from `in` into `out` that returns 1 at the first
/// nonzero answer and 0 past the last. `test_core_mods` reads 4 bytes of
/// `a`, `b`, `c`, `d`, `e[2]`, `f[1]`, `g.x` and `h.y` into `out->a` to
/// `out->h` (0 to 28), each field through its `const`, `volatile` and
/// typedef layers: at 0, 4, 8, 16, 32, 40, 64, 76 in
/// `progs/btf__core_reloc_mods.c`, 4, 0, 16, 8, 44, 28, 72, 64 in
/// `progs/btf__core_reloc_mods___mod_swap.c` (the pairs swapped) and 76, 72,
/// 64, 56, 44, 20, 0, 12 in `progs/btf__core_reloc_mods___typedefs.c`.
/// `test_core_ptr_as_arr` reads `in[2].a`, the pointer read as an array of
/// the target struct: 8 in `progs/btf__core_reloc_ptr_as_arr.c` (4-byte
/// elements) and 32 in `progs/btf__core_reloc_ptr_as_arr___diff_sz.c`
/// (12-byte elements, `a` at 8). `test_core_ints` reads the eight integer
/// fields, 1, 1, 2, 2, 4, 4, 8 and 8 bytes at 0, 1, 2, 4, 8, 12, 16 and 24,
/// the same in `progs/btf__core_reloc_ints.c`,
/// `progs/btf__core_reloc_ints___bool.c` (a `bool` first) and
/// `progs/btf__core_reloc_ints___reverse_sign.c` (each sign swapped).
/// `test_core_misc` reads `in_a->a1` and `in_b->b1` (both at 0 through the
/// flavors `core_reloc_misc___a` and `___b`) and `in_ext[2]`, the third
/// element of the 16-byte `struct core_reloc_misc_extensible` of
/// `progs/btf__core_reloc_misc.c` (32). `MODS_CASE`, `PTR_AS_ARR_CASE`,
/// `INTS_CASE` and the `misc` row, each with `ASSERT_OK(err, "obj_load")`:
/// the kernel loads the nine programs.
const _: () = {
    core_read_rows! {
        619 mods:
            (0, 4, 0) (4, 4, 4) (8, 4, 8) (12, 4, 16)
            (16, 4, 32) (20, 4, 40) (24, 4, 64) (28, 4, 76);
        620 mods___mod_swap:
            (0, 4, 4) (4, 4, 0) (8, 4, 16) (12, 4, 8)
            (16, 4, 44) (20, 4, 28) (24, 4, 72) (28, 4, 64);
        621 mods___typedefs:
            (0, 4, 76) (4, 4, 72) (8, 4, 64) (12, 4, 56)
            (16, 4, 44) (20, 4, 20) (24, 4, 0) (28, 4, 12);
        624 ptr_as_arr: (0, 4, 8);
        625 ptr_as_arr___diff_sz: (0, 4, 32);
        628 ints:
            (0, 1, 0) (1, 1, 1) (2, 2, 2) (4, 2, 4)
            (8, 4, 8) (12, 4, 12) (16, 8, 16) (24, 8, 24);
        629 ints___bool:
            (0, 1, 0) (1, 1, 1) (2, 2, 2) (4, 2, 4)
            (8, 4, 8) (12, 4, 12) (16, 8, 16) (24, 8, 24);
        630 ints___reverse_sign:
            (0, 1, 0) (1, 1, 1) (2, 2, 2) (4, 2, 4)
            (8, 4, 8) (12, 4, 12) (16, 8, 16) (24, 8, 24);
        634 misc: (0, 4, 0) (4, 4, 0) (8, 4, 32);
    }
};

/// `progs/test_core_reloc_existence.c:41`, `test_core_existence`, which
/// `prog_tests/core_reloc.c:655`, `:679` and `:699` load against three
/// targets: for each of `a`, `b`, `c`, `arr` and `s` the program stores
/// `bpf_core_field_exists(in->f)` into `out->f_exists` (0, 8, 16, 24, 32)
/// and, under `if (bpf_core_field_exists(struct core_reloc_existence, f))`,
/// the 4 bytes `BPF_CORE_READ(in, f)` reads (`a`, `b`, `c`, `arr[0]`,
/// `s.x`, through a frame temporary) into `out->f_value` (4, 12, 20, 28, 36),
/// or `0xff000001u` to `0xff000005u` where the field lacks; it returns 0.
/// Each row spells the offset of each field or `_` where the target lacks
/// it: `progs/btf__core_reloc_existence.c` holds the five at 0, 4, 8, 12,
/// 16; `progs/btf__core_reloc_existence___minimal.c` holds `a` alone; the
/// fields of `progs/btf__core_reloc_existence___wrong_field_defs.c` take
/// other kinds (`void *a`, `int b[1]`, a struct `c`, `int arr`, `int s`), so
/// each existence answers 0. The read of a missing field carries the
/// instruction libbpf poisons, inside the branch its existence bit turns
/// dead. `ASSERT_OK(err, "obj_load")` on each: the kernel loads the three
/// programs, each poisoned instruction on a path it walks as dead.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro field {
        (
            $input:ident, $out:ident, $exists:literal, $value:literal, _,
            $missing:literal
        ) => {
            let exists: u64 = 0;
            store32($out, $exists, exists);
            if exists != 0 {
                let poisoned = ptr::with_exposed_provenance(offset(ended()));
                let mut r: u32 = 0;
                bpf_probe_read_kernel((&raw mut r).cast(), 4, poisoned);
                store32($out, $value, u64::from(r));
            } else {
                store32($out, $value, $missing);
            }
        },
        (
            $input:ident, $out:ident, $exists:literal, $value:literal,
            $src:literal, $missing:literal
        ) => {
            let exists: u64 = 1;
            store32($out, $exists, exists);
            if exists != 0 {
                let mut r: u32 = 0;
                bpf_probe_read_kernel(
                    (&raw mut r).cast(),
                    4,
                    $input.wrapping_add($src),
                );
                store32($out, $value, u64::from(r));
            } else {
                store32($out, $value, $missing);
            }
        },
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro existence($(
        $line:literal $name:ident: $a:tt $b:tt $c:tt $arr:tt $s:tt;
    )+) {
        $(
            #[inline(never)]
            #[allow(non_snake_case)]
            fn $name(
                _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
                data: &mut [u8; 512],
            ) -> u64 {
                let input = data.as_mut_ptr();
                let out = input.wrapping_add(256);
                field!(input, out, 0, 4, $a, 0xff000001);
                field!(input, out, 8, 12, $b, 0xff000002);
                field!(input, out, 16, 20, $c, 0xff000003);
                field!(input, out, 24, 28, $arr, 0xff000004);
                field!(input, out, 32, 36, $s, 0xff000005);
                0
            }

            holds!($name => [LinuxSafe, XDP]);
        )+
    }

    existence! {
        655 existence: 0 4 8 12 16;
        679 existence___minimal: 0 _ _ _ _;
        699 existence___wrong_field_defs: _ _ _ _ _;
    }
};

/// `progs/test_core_reloc_bitfields_probed.c:40`, `test_core_bitfields`, a
/// `raw_tracepoint/sys_enter` program, and
/// `progs/test_core_reloc_bitfields_direct.c:47`,
/// `test_core_bitfields_direct`, a `tp_btf/sys_enter` program, which
/// `prog_tests/core_reloc.c:719` to `:750` load as the `probed:` and
/// `direct:` rows of five targets. Each program reads `ub1`, `ub2`, `ub7`,
/// `sb4`, `sb20`, `u32` and `s32` of `in` into the 8-byte fields of `out`
/// (0 to 48) and returns 0. `BPF_CORE_READ_BITFIELD_PROBED` reads the
/// relocated byte size at the relocated byte offset into a zeroed 8-byte
/// frame slot with `bpf_probe_read_kernel`, and `BPF_CORE_READ_BITFIELD`
/// loads it directly (`switch` on the byte size: 1, 2, 4 or 8 bytes, 0
/// otherwise); both shift the value left by `LSHIFT_U64` and right by
/// `RSHIFT_U64`, arithmetically where `SIGNED` answers 1. Each tuple spells
/// the out offset, the byte size, the byte offset, the left shift, the sign
/// and the right shift libbpf computes from the target
/// (`progs/btf__core_reloc_bitfields.c`,
/// `progs/btf__core_reloc_bitfields___bit_sz_change.c`,
/// `progs/btf__core_reloc_bitfields___bitfield_vs_int.c`,
/// `progs/btf__core_reloc_bitfields___just_big_enough.c`, where the 60-bit
/// `ub2` fills the 8 bytes past the 4-bit `ub1`). The `ub2` of
/// `progs/btf__core_reloc_bitfields___err_too_big_bitfield.c` spans bits 4
/// to 64, past one 8-byte load, so libbpf ends the relocation ("can't be
/// satisfied for bitfield", `-E2BIG`). `ASSERT_OK(err, "obj_load")` on the
/// eight rows of `BITFIELDS_CASE` and `.fails = true` on the two of
/// `BITFIELDS_ERR_CASE`: the kernel loads eight programs, and libbpf ends
/// the load of the other two.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro probed($(
        $line:literal $name:ident: $((
            $dst:literal,
            $size:literal,
            $byte_off:literal,
            $lshift:literal,
            $signed:literal,
            $rshift:literal
        ))*;
    )+) {
        $(
            #[inline(never)]
            #[allow(non_snake_case)]
            fn $name(
                _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
                data: &mut [u8; 512],
            ) -> u64 {
                let input = data.as_mut_ptr();
                let out = input.wrapping_add(256);
                $(
                    let mut val: u64 = 0;
                    bpf_probe_read_kernel(
                        (&raw mut val).cast(),
                        <u64 as From<u32>>::from($size),
                        input.wrapping_add($byte_off),
                    );
                    val <<= $lshift;
                    if $signed {
                        val = (val.cast_signed() >> $rshift).cast_unsigned();
                    } else {
                        val >>= $rshift;
                    }
                    store64(out, $dst, val);
                )*
                0
            }

            holds!($name => [LinuxSafe, XDP]);
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro direct($(
        $line:literal $name:ident: $((
            $dst:literal,
            $size:literal,
            $byte_off:literal,
            $lshift:literal,
            $signed:literal,
            $rshift:literal
        ))*;
    )+) {
        $(
            #[inline(never)]
            #[allow(non_snake_case)]
            fn $name(
                _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_RAW_TP>,
                data: &mut [u8; 512],
            ) -> u64 {
                let input = data.as_mut_ptr();
                let out = input.wrapping_add(256);
                $(
                    let p = input.wrapping_add($byte_off);
                    let mut val = match $size {
                        1 => load8(p, 0),
                        2 => load16(p, 0),
                        4 => load32(p, 0),
                        8 => load64(p, 0),
                        _ => 0,
                    };
                    val <<= $lshift;
                    if $signed {
                        val = (val.cast_signed() >> $rshift).cast_unsigned();
                    } else {
                        val >>= $rshift;
                    }
                    store64(out, $dst, val);
                )*
                0
            }

            holds!($name => [LinuxSafe, XDP]);
        )+
    }

    probed! {
        719 probed_bitfields:
            (0, 1, 0, 63, false, 63) (8, 1, 0, 61, false, 62)
            (16, 4, 0, 54, false, 57) (24, 1, 1, 58, true, 60)
            (32, 4, 4, 44, true, 44) (40, 4, 8, 32, false, 32)
            (48, 4, 12, 32, true, 32);
        728 probed_bitfields___bit_sz_change:
            (0, 2, 0, 61, false, 61) (8, 4, 0, 41, false, 44)
            (16, 1, 2, 56, false, 63) (24, 1, 3, 63, true, 63)
            (32, 4, 4, 34, true, 34) (40, 2, 8, 48, false, 48)
            (48, 8, 16, 0, true, 0);
        737 probed_bitfields___bitfield_vs_int:
            (0, 8, 0, 0, false, 0) (8, 1, 8, 56, false, 56)
            (16, 8, 16, 0, true, 0) (24, 8, 24, 0, true, 0)
            (32, 8, 32, 0, false, 0) (40, 4, 40, 44, true, 44)
            (48, 8, 48, 4, false, 4);
        746 probed_bitfields___just_big_enough:
            (0, 8, 0, 60, false, 60) (8, 8, 0, 0, false, 4)
            (16, 4, 8, 32, false, 32) (24, 4, 12, 32, false, 32)
            (32, 4, 16, 32, false, 32) (40, 4, 20, 32, false, 32)
            (48, 4, 24, 32, false, 32);
    }

    direct! {
        719 direct_bitfields:
            (0, 1, 0, 63, false, 63) (8, 1, 0, 61, false, 62)
            (16, 4, 0, 54, false, 57) (24, 1, 1, 58, true, 60)
            (32, 4, 4, 44, true, 44) (40, 4, 8, 32, false, 32)
            (48, 4, 12, 32, true, 32);
        728 direct_bitfields___bit_sz_change:
            (0, 2, 0, 61, false, 61) (8, 4, 0, 41, false, 44)
            (16, 1, 2, 56, false, 63) (24, 1, 3, 63, true, 63)
            (32, 4, 4, 34, true, 34) (40, 2, 8, 48, false, 48)
            (48, 8, 16, 0, true, 0);
        737 direct_bitfields___bitfield_vs_int:
            (0, 8, 0, 0, false, 0) (8, 1, 8, 56, false, 56)
            (16, 8, 16, 0, true, 0) (24, 8, 24, 0, true, 0)
            (32, 8, 32, 0, false, 0) (40, 4, 40, 44, true, 44)
            (48, 8, 48, 4, false, 4);
        746 direct_bitfields___just_big_enough:
            (0, 8, 0, 60, false, 60) (8, 8, 0, 0, false, 4)
            (16, 4, 8, 32, false, 32) (24, 4, 12, 32, false, 32)
            (32, 4, 16, 32, false, 32) (40, 4, 20, 32, false, 32)
            (48, 4, 24, 32, false, 32);
    }

    core_relocation_ended! {
        750 probed_bitfields___err_too_big_bitfield;
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn direct_bitfields___err_too_big_bitfield(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        ended()
    }

    breaks!(direct_bitfields___err_too_big_bitfield => [LinuxSafe, XDP]);
};

/// `progs/test_core_reloc_size.c:45`, `test_core_size`, which
/// `prog_tests/core_reloc.c:753` to `:756` load against four targets: the
/// program stores `bpf_core_field_size` and `bpf_core_field_offset` of
/// `int_field`, `struct_field`, `union_field`, `arr_field`, `arr_field[1]`,
/// `ptr_field`, `enum_field` and `float_field` into the sixteen 4-byte
/// fields of `out` (0 to 60) and returns 0. Each row spells the size and the
/// offset of each field in its target: `progs/btf__core_reloc_size.c`,
/// `progs/btf__core_reloc_size___diff_sz.c` (an 8-byte `int_field`, a
/// 12-byte struct, a 124-byte union, `char arr_field[10]`, an 8-byte enum,
/// a `double`) and `progs/btf__core_reloc_size___diff_offs.c` (the fields in
/// reverse order). `progs/btf__core_reloc_size___err_ambiguous.c` holds two
/// flavors with `int_field` at 0 of 4 bytes and of 1 byte, so the size
/// relocation answers two values and libbpf ends it ("relocation decision
/// ambiguity"). `ASSERT_OK(err, "obj_load")` on three rows and `.fails =
/// true` on `size___err_ambiguous`: the kernel loads three programs, and
/// libbpf ends the load of the fourth.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro size($(
        $line:literal $name:ident:
            $int_sz:literal $int_off:literal,
            $struct_sz:literal $struct_off:literal,
            $union_sz:literal $union_off:literal,
            $arr_sz:literal $arr_off:literal,
            $arr_elem_sz:literal $arr_elem_off:literal,
            $ptr_sz:literal $ptr_off:literal,
            $enum_sz:literal $enum_off:literal,
            $float_sz:literal $float_off:literal;
    )+) {
        $(
            #[inline(never)]
            #[allow(non_snake_case)]
            fn $name(
                _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
                data: &mut [u8; 512],
            ) -> u64 {
                let out = data.as_mut_ptr().wrapping_add(256);
                store32(out, 0, $int_sz);
                store32(out, 4, $int_off);
                store32(out, 8, $struct_sz);
                store32(out, 12, $struct_off);
                store32(out, 16, $union_sz);
                store32(out, 20, $union_off);
                store32(out, 24, $arr_sz);
                store32(out, 28, $arr_off);
                store32(out, 32, $arr_elem_sz);
                store32(out, 36, $arr_elem_off);
                store32(out, 40, $ptr_sz);
                store32(out, 44, $ptr_off);
                store32(out, 48, $enum_sz);
                store32(out, 52, $enum_off);
                store32(out, 56, $float_sz);
                store32(out, 60, $float_off);
                0
            }

            holds!($name => [LinuxSafe, XDP]);
        )+
    }

    size! {
        753 size: 4 0, 4 4, 4 8, 16 12, 4 16, 8 32, 4 40, 4 44;
        754 size___diff_sz:
            8 0, 12 8, 124 20, 10 144, 1 145, 8 160, 8 168, 8 176;
        755 size___diff_offs: 4 40, 4 36, 4 32, 16 16, 4 20, 8 8, 4 4, 4 0;
    }

    core_relocation_ended! {
        756 size___err_ambiguous;
    }
};

/// `progs/test_core_reloc_type_based.c:102`, `test_core_type_based`, which
/// `prog_tests/core_reloc.c:759` to `:884` load against six targets: the
/// program stores `bpf_core_type_exists` of thirteen local types (`struct
/// a_struct`, `struct a_complex_struct`, `union a_union`, `enum an_enum` and
/// the typedefs `named_struct_typedef`, `anon_struct_typedef`,
/// `struct_ptr_typedef`, `int_typedef`, `enum_typedef`, `void_ptr_typedef`,
/// `restrict_ptr_typedef`, `func_proto_typedef`, `arr_typedef`) into the
/// `bool`s of `out` at 0 to 12, `bpf_core_type_matches` of the same thirteen
/// at 13 to 25, and `bpf_core_type_size` of eleven of them (all but the
/// complex struct and the restrict pointer) into the `int`s at 28 to 68, and
/// returns 0 (`data` holds `skip` at 512). Each row spells the thirteen
/// existence bits, the thirteen match bits and the eleven sizes the table of
/// `prog_tests/core_reloc.c` states for its target:
/// `progs/btf__core_reloc_type_based.c`
/// (every type, the sizes of the local types),
/// `progs/btf__core_reloc_type_based___all_missing.c` (zero throughout),
/// `progs/btf__core_reloc_type_based___diff.c` (other member orders, values
/// and signedness), `progs/btf__core_reloc_type_based___diff_sz.c` (other
/// sizes), `progs/btf__core_reloc_type_based___incompat.c` (the enum alone
/// compatible) and `progs/btf__core_reloc_type_based___fn_wrong_args.c`
/// (the struct alone compatible). `ASSERT_OK(err, "obj_load")` on each: the
/// kernel loads the six programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro type_based($(
        $line:literal $name:ident:
            exists [
                $e0:literal $e1:literal $e2:literal $e3:literal $e4:literal
                $e5:literal $e6:literal $e7:literal $e8:literal $e9:literal
                $e10:literal $e11:literal $e12:literal
            ]
            matches [
                $m0:literal $m1:literal $m2:literal $m3:literal $m4:literal
                $m5:literal $m6:literal $m7:literal $m8:literal $m9:literal
                $m10:literal $m11:literal $m12:literal
            ]
            sizes [
                $s0:literal $s1:literal $s2:literal $s3:literal $s4:literal
                $s5:literal $s6:literal $s7:literal $s8:literal $s9:literal
                $s10:literal
            ];
    )+) {
        $(
            #[inline(never)]
            #[allow(non_snake_case)]
            fn $name(
                _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
                data: &mut [u8; 513],
            ) -> u64 {
                let out = data.as_mut_ptr().wrapping_add(256);
                store8(out, 0, $e0);
                store8(out, 1, $e1);
                store8(out, 2, $e2);
                store8(out, 3, $e3);
                store8(out, 4, $e4);
                store8(out, 5, $e5);
                store8(out, 6, $e6);
                store8(out, 7, $e7);
                store8(out, 8, $e8);
                store8(out, 9, $e9);
                store8(out, 10, $e10);
                store8(out, 11, $e11);
                store8(out, 12, $e12);
                store8(out, 13, $m0);
                store8(out, 14, $m1);
                store8(out, 15, $m2);
                store8(out, 16, $m3);
                store8(out, 17, $m4);
                store8(out, 18, $m5);
                store8(out, 19, $m6);
                store8(out, 20, $m7);
                store8(out, 21, $m8);
                store8(out, 22, $m9);
                store8(out, 23, $m10);
                store8(out, 24, $m11);
                store8(out, 25, $m12);
                store32(out, 28, $s0);
                store32(out, 32, $s1);
                store32(out, 36, $s2);
                store32(out, 40, $s3);
                store32(out, 44, $s4);
                store32(out, 48, $s5);
                store32(out, 52, $s6);
                store32(out, 56, $s7);
                store32(out, 60, $s8);
                store32(out, 64, $s9);
                store32(out, 68, $s10);
                0
            }

            holds!($name => [LinuxSafe, XDP]);
        )+
    }

    type_based! {
        759 type_based:
            exists [1 1 1 1 1 1 1 1 1 1 1 1 1]
            matches [1 1 1 1 1 1 1 1 1 1 1 1 1]
            sizes [4 4 4 4 12 8 4 4 8 8 20];
        800 type_based___all_missing:
            exists [0 0 0 0 0 0 0 0 0 0 0 0 0]
            matches [0 0 0 0 0 0 0 0 0 0 0 0 0]
            sizes [0 0 0 0 0 0 0 0 0 0 0];
        803 type_based___diff:
            exists [1 1 1 1 1 1 1 1 1 1 0 1 1]
            matches [1 1 1 1 1 1 1 0 1 1 0 0 0]
            sizes [8 4 4 8 12 8 4 4 8 8 3];
        842 type_based___diff_sz:
            exists [1 0 1 1 1 1 1 1 1 1 0 1 1]
            matches [0 0 0 0 0 0 1 0 0 1 0 0 0]
            sizes [16 1 8 16 24 8 8 8 8 8 8];
        879 type_based___incompat:
            exists [0 0 0 1 0 0 0 0 0 0 0 0 0]
            matches [0 0 0 1 0 0 0 0 0 0 0 0 0]
            sizes [0 0 4 0 0 0 0 0 0 0 0];
        884 type_based___fn_wrong_args:
            exists [1 0 0 0 0 0 0 0 0 0 0 0 0]
            matches [1 0 0 0 0 0 0 0 0 0 0 0 0]
            sizes [4 0 0 0 0 0 0 0 0 0 0];
    }
};

/// `progs/test_core_reloc_type_id.c:73`, `test_core_type_id`, which
/// `prog_tests/core_reloc.c:891` and `:892` load against
/// `progs/btf__core_reloc_type_id.c` and
/// `progs/btf__core_reloc_type_id___missing_targets.c`: the program stores
/// `bpf_core_type_id_local` of thirteen local types (six anonymous ones and
/// seven named ones) into the `int`s of `out` at 0 to 48 and
/// `bpf_core_type_id_kernel` of seven of them at 52 to 76, and returns 0.
/// The type ids the loader writes read as the arguments `local_type_id` and
/// `target_type_id`; the target lacking every type answers 0 for each
/// `bpf_core_type_id_kernel`. `ASSERT_OK(err, "obj_load")` on both: the
/// kernel loads the two programs.
const _: () = {
    #[inline(never)]
    fn type_id(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        data: &mut [u8; 513],
        local_type_id: [u32; 13],
        target_type_id: [u32; 7],
    ) -> u64 {
        let out = data.as_mut_ptr().wrapping_add(256);
        let [l0, l1, l2, l3, l4, l5, l6, l7, l8, l9, l10, l11, l12] =
            local_type_id;
        let [t0, t1, t2, t3, t4, t5, t6] = target_type_id;
        store32(out, 0, u64::from(l0));
        store32(out, 4, u64::from(l1));
        store32(out, 8, u64::from(l2));
        store32(out, 12, u64::from(l3));
        store32(out, 16, u64::from(l4));
        store32(out, 20, u64::from(l5));
        store32(out, 24, u64::from(l6));
        store32(out, 28, u64::from(l7));
        store32(out, 32, u64::from(l8));
        store32(out, 36, u64::from(l9));
        store32(out, 40, u64::from(l10));
        store32(out, 44, u64::from(l11));
        store32(out, 48, u64::from(l12));
        store32(out, 52, u64::from(t0));
        store32(out, 56, u64::from(t1));
        store32(out, 60, u64::from(t2));
        store32(out, 64, u64::from(t3));
        store32(out, 68, u64::from(t4));
        store32(out, 72, u64::from(t5));
        store32(out, 76, u64::from(t6));
        0
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn type_id___missing_targets(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        data: &mut [u8; 513],
        local_type_id: [u32; 13],
    ) -> u64 {
        let out = data.as_mut_ptr().wrapping_add(256);
        let [l0, l1, l2, l3, l4, l5, l6, l7, l8, l9, l10, l11, l12] =
            local_type_id;
        store32(out, 0, u64::from(l0));
        store32(out, 4, u64::from(l1));
        store32(out, 8, u64::from(l2));
        store32(out, 12, u64::from(l3));
        store32(out, 16, u64::from(l4));
        store32(out, 20, u64::from(l5));
        store32(out, 24, u64::from(l6));
        store32(out, 28, u64::from(l7));
        store32(out, 32, u64::from(l8));
        store32(out, 36, u64::from(l9));
        store32(out, 40, u64::from(l10));
        store32(out, 44, u64::from(l11));
        store32(out, 48, u64::from(l12));
        store32(out, 52, 0);
        store32(out, 56, 0);
        store32(out, 60, 0);
        store32(out, 64, 0);
        store32(out, 68, 0);
        store32(out, 72, 0);
        store32(out, 76, 0);
        0
    }

    holds!(type_id, type_id___missing_targets => [LinuxSafe, XDP]);
};

/// `progs/test_core_reloc_enumval.c:44`, `test_core_enumval`, and
/// `progs/test_core_reloc_enum64val.c:44`, `test_core_enum64val`, which
/// `prog_tests/core_reloc.c:895` to `:970` load against four targets each:
/// each program stores `bpf_core_enum_value_exists` of the three values of
/// two enums into the `bool`s of `out` at 0 to 5 and `bpf_core_enum_value`
/// of the first two values of each into `out` at 8, 12, 16 and 20 (`int`)
/// or at 8, 16, 24 and 32 (`long`), and returns 0 (`data` holds `skip` at
/// 512). Each row spells the six existence bits and the four values its
/// target gives: `progs/btf__core_reloc_enumval.c`,
/// `progs/btf__core_reloc_enumval___diff.c`,
/// `progs/btf__core_reloc_enumval___val3_missing.c`,
/// `progs/btf__core_reloc_enum64val.c`,
/// `progs/btf__core_reloc_enum64val___diff.c` and
/// `progs/btf__core_reloc_enum64val___val3_missing.c`, the two
/// `___val3_missing` targets lacking the third values.
/// `progs/btf__core_reloc_enumval___err_missing.c` and
/// `progs/btf__core_reloc_enum64val___err_missing.c` lack the second value
/// of each enum, so libbpf poisons the instruction that loads it (`r1 = imm`,
/// or the 16-byte `ld_imm64` of a 64-bit value). `ASSERT_OK(err,
/// "obj_load")` on six rows and `.fails = true` on the two of
/// `ENUMVAL_ERR_CASE` and `ENUM64VAL_ERR_CASE`: the kernel loads six
/// programs and ends two at the store of the second value.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro enumval($(
        $line:literal $name:ident:
            $e0:literal $e1:literal $e2:literal
            $e3:literal $e4:literal $e5:literal,
            $named_val1:literal, $named_val2:literal,
            $anon_val1:literal, $anon_val2:literal;
    )+) {
        $(
            #[inline(never)]
            #[allow(non_snake_case)]
            fn $name(
                _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
                data: &mut [u8; 513],
            ) -> u64 {
                let out = data.as_mut_ptr().wrapping_add(256);
                store8(out, 0, $e0);
                store8(out, 1, $e1);
                store8(out, 2, $e2);
                store8(out, 3, $e3);
                store8(out, 4, $e4);
                store8(out, 5, $e5);
                store32(out, 8, $named_val1);
                store32(out, 12, $named_val2);
                store32(out, 16, $anon_val1);
                store32(out, 20, $anon_val2);
                0
            }

            holds!($name => [LinuxSafe, XDP]);
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro enum64val($(
        $line:literal $name:ident:
            $e0:literal $e1:literal $e2:literal
            $e3:literal $e4:literal $e5:literal,
            $unsigned_val1:literal, $unsigned_val2:literal,
            $signed_val1:literal, $signed_val2:literal;
    )+) {
        $(
            #[inline(never)]
            #[allow(non_snake_case)]
            fn $name(
                _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
                data: &mut [u8; 513],
            ) -> u64 {
                let out = data.as_mut_ptr().wrapping_add(256);
                store8(out, 0, $e0);
                store8(out, 1, $e1);
                store8(out, 2, $e2);
                store8(out, 3, $e3);
                store8(out, 4, $e4);
                store8(out, 5, $e5);
                store64(out, 8, $unsigned_val1);
                store64(out, 16, $unsigned_val2);
                store64(out, 24, i64::cast_unsigned($signed_val1));
                store64(out, 32, i64::cast_unsigned($signed_val2));
                0
            }

            holds!($name => [LinuxSafe, XDP]);
        )+
    }

    enumval! {
        895 enumval: 1 1 1 1 1 1, 1, 2, 0x10, 0x20;
        907 enumval___diff: 1 1 1 1 1 1, 101, 202, 0x11, 0x22;
        919 enumval___val3_missing: 1 1 0 1 1 0, 111, 222, 0x111, 0x222;
    }

    enum64val! {
        934 enum64val: 1 1 1 1 1 1, 0x1ffffffff, 0x2, 0x1ffffffff, -2;
        946 enum64val___diff:
            1 1 1 1 1 1, 0x101ffffffff, 0x202ffffffff, -101, -202;
        958 enum64val___val3_missing:
            1 1 0 1 1 0, 0x111ffffffff, 0x222, 0x111ffffffff, -222;
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn enumval___err_missing(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        data: &mut [u8; 513],
    ) -> u64 {
        let out = data.as_mut_ptr().wrapping_add(256);
        store8(out, 0, 1);
        store8(out, 1, 0);
        store8(out, 2, 1);
        store8(out, 3, 1);
        store8(out, 4, 0);
        store8(out, 5, 1);
        store32(out, 8, 1);
        store32(out, 12, ended());
        store32(out, 16, 0x111);
        store32(out, 20, ended());
        0
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn enum64val___err_missing(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        data: &mut [u8; 513],
    ) -> u64 {
        let out = data.as_mut_ptr().wrapping_add(256);
        store8(out, 0, 1);
        store8(out, 1, 0);
        store8(out, 2, 1);
        store8(out, 3, 1);
        store8(out, 4, 0);
        store8(out, 5, 1);
        store64(out, 8, 0x1ffffffff);
        store64(out, 16, ended());
        store64(out, 24, 0x1ffffffff);
        store64(out, 32, ended());
        0
    }

    breaks!(
        enumval___err_missing,
        enum64val___err_missing,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_core_reloc_kernel.c:45`, `test_core_kernel`, and
/// `progs/test_core_reloc_module.c:38` and `:72`,
/// `test_core_module_probed` (`raw_tp/bpf_testmod_test_read`) and
/// `test_core_module_direct` (`tp_btf/bpf_testmod_test_read`), which
/// `prog_tests/core_reloc.c:551`, `:568` and `:569` load against the kernel
/// BTF and the BTF of `bpf_testmod` (`task_struct` with `pid` at 2800,
/// `tgid` at 2804, `group_leader` at 2864 and `comm` at 3344 on the x86-64
/// kernel BTF; `struct bpf_testmod_test_read_ctx` of 24 bytes with `buf` at
/// 0, `off` at 8 and `len` at 16). `data` holds `my_pid_tgid` at 520, and
/// `bpf_get_current_pid_tgid()` reads as the argument `pid_tgid`. The kernel
/// program takes `bpf_get_current_task()` as a task address, returns 0 where
/// `data.my_pid_tgid` differs from `pid_tgid`, reads `pid` and `tgid` with
/// `bpf_core_read` (1 at a nonzero answer), stores into `valid[0]` (0)
/// whether `(uint64_t)pid << 32 | tgid` equals `pid_tgid` and into
/// `valid[1]` to `valid[9]` (4 to 36) whether `BPF_CORE_READ(task, tgid)`
/// through zero to eight `group_leader` hops equals `(int32_t)pid_tgid`,
/// stores into `comm_len` (52) the answer of `BPF_CORE_READ_STR_INTO` of the
/// `comm` eight hops away into `comm` (40, 11 bytes) and stores 1 into
/// `local_task_struct_matches` (56), the answer of `bpf_core_type_matches`.
/// The module programs take the task and the read context as the two
/// arguments of the tracepoint (`context`, 16 bytes), return 0 where
/// `my_pid_tgid`, the `pid` (the low half) or the `tgid` (the high half)
/// differ, store `len` and `off` of the read context into `out->len` (0)
/// and `out->off` (8), the size 24 into `read_ctx_sz` (16), 1 into
/// `read_ctx_exists`, `buf_exists`, `off_exists` and `len_exists` (20, 21,
/// 23, 22) and the answer of `BPF_CORE_READ_STR_INTO` of `task->comm` into
/// `comm_len` (36) with the string at `comm` (24); each load through the BTF
/// pointer reads [`bpf_probe_read_kernel`], `BPF_CORE_READ` in the first and
/// a direct field load in the second. `ASSERT_OK(err, "obj_load")` on the
/// three: the kernel loads the three programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro task_field {
        (pid) => { field!(TaskStruct, pid) },
        (tgid) => { field!(TaskStruct, tgid) },
        (group_leader) => { field!(TaskStruct, group_leader) },
        (comm) => { field!(TaskStruct, comm) },
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro leaders($task:expr; $($leader:ident)*) {{
        let t: *const u8 = $task;
        $(
            let mut next: u64 = 0;
            bpf_probe_read_kernel(
                (&raw mut next).cast(),
                8,
                t.wrapping_add(task_field!($leader)),
            );
            let t: *const u8 = ptr::with_exposed_provenance(offset(next));
        )*
        t
    }}

    #[rustc_macro_transparency = "semiopaque"]
    macro core_read_tgid($task:expr; $($leader:ident)*) {{
        let t = leaders!($task; $($leader)*);
        let mut r: i32 = 0;
        bpf_probe_read_kernel(
            (&raw mut r).cast(),
            4,
            t.wrapping_add(task_field!(tgid)),
        );
        r
    }}

    #[inline(never)]
    fn kernel(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        data: &mut [u8; 528],
        pid_tgid: u64,
    ) -> u64 {
        let task: *const u8 =
            ptr::with_exposed_provenance(offset(bpf_get_current_task()));
        let base = data.as_mut_ptr();
        let out = base.wrapping_add(256);
        let real_tgid = low32(pid_tgid).cast_signed();
        if load64(base, 520) != pid_tgid {
            return 0;
        }
        let mut pid: i32 = 0;
        let mut tgid: i32 = 0;
        if bpf_probe_read_kernel(
            (&raw mut pid).cast(),
            4,
            task.wrapping_add(task_field!(pid)),
        )
        .cast_signed()
            != 0
            || bpf_probe_read_kernel(
                (&raw mut tgid).cast(),
                4,
                task.wrapping_add(task_field!(tgid)),
            )
            .cast_signed()
                != 0
        {
            return 1;
        }
        let both = i64::from(pid).cast_unsigned() << 32
            | i64::from(tgid).cast_unsigned();
        store32(out, 0, u64::from(both == pid_tgid));
        store32(out, 4, u64::from(core_read_tgid!(task;) == real_tgid));
        store32(
            out,
            8,
            u64::from(core_read_tgid!(task; group_leader) == real_tgid),
        );
        store32(
            out,
            12,
            u64::from(
                core_read_tgid!(task; group_leader group_leader) == real_tgid,
            ),
        );
        store32(
            out,
            16,
            u64::from(
                core_read_tgid!(task; group_leader group_leader group_leader)
                    == real_tgid,
            ),
        );
        store32(
            out,
            20,
            u64::from(
                core_read_tgid!(
                    task;
                    group_leader group_leader group_leader group_leader
                ) == real_tgid,
            ),
        );
        store32(
            out,
            24,
            u64::from(
                core_read_tgid!(
                    task;
                    group_leader group_leader group_leader group_leader
                    group_leader
                ) == real_tgid,
            ),
        );
        store32(
            out,
            28,
            u64::from(
                core_read_tgid!(
                    task;
                    group_leader group_leader group_leader group_leader
                    group_leader group_leader
                ) == real_tgid,
            ),
        );
        store32(
            out,
            32,
            u64::from(
                core_read_tgid!(
                    task;
                    group_leader group_leader group_leader group_leader
                    group_leader group_leader group_leader
                ) == real_tgid,
            ),
        );
        store32(
            out,
            36,
            u64::from(
                core_read_tgid!(
                    task;
                    group_leader group_leader group_leader group_leader
                    group_leader group_leader group_leader group_leader
                ) == real_tgid,
            ),
        );
        let leader = leaders!(
            task;
            group_leader group_leader group_leader group_leader
            group_leader group_leader group_leader group_leader
        );
        let comm_len = bpf_probe_read_kernel_str(
            out.wrapping_add(40),
            11,
            leader.wrapping_add(task_field!(comm)),
        )
        .cast_signed();
        store32(out, 52, comm_len.cast_unsigned());
        store8(out, 56, 1);
        0
    }

    /// `task` and `read_ctx` of `raw_tp/bpf_testmod_test_read`: the scalars
    /// `ctx->args[0]` and `ctx->args[1]`, which the program casts to the
    /// pointers.
    #[inline(always)]
    fn probed_arguments(context: *const u8) -> (*const u8, *const u8) {
        (
            ptr::with_exposed_provenance(offset(load64(context, 0))),
            ptr::with_exposed_provenance(offset(load64(context, 8))),
        )
    }

    /// `task` and `read_ctx` of `tp_btf/bpf_testmod_test_read`: the trusted
    /// pointers the kernel types both arguments as (`raw_tp_null_args` lists
    /// the tracepoint with the mask 0).
    #[inline(always)]
    fn direct_arguments(context: *const u8) -> (*const u8, *const u8) {
        (
            trusted_argument::<kernel::TaskStruct>(context, 0)
                .as_ptr()
                .cast(),
            trusted_argument::<kernel::BpfTestmodTestReadCtx>(context, 1)
                .as_ptr()
                .cast(),
        )
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro module($($line:literal $name:ident($arguments:ident): $context:ty;)+) {
        $(
            #[inline(never)]
            fn $name(
                context: &$context,
                data: &mut [u8; 528],
                pid_tgid: u64,
            ) -> u64 {
                let context = ptr::from_ref(context).cast::<u8>();
                let (task, read_ctx) = $arguments(context);
                let base = data.as_mut_ptr();
                let out = base.wrapping_add(256);
                let real_tgid = low32(pid_tgid >> 32).cast_signed();
                let real_pid = low32(pid_tgid).cast_signed();
                if load64(base, 520) != pid_tgid {
                    return 0;
                }
                let mut pid: i32 = 0;
                bpf_probe_read_kernel(
                    (&raw mut pid).cast(),
                    4,
                    task.wrapping_add(task_field!(pid)),
                );
                if pid != real_pid {
                    return 0;
                }
                let mut tgid: i32 = 0;
                bpf_probe_read_kernel(
                    (&raw mut tgid).cast(),
                    4,
                    task.wrapping_add(task_field!(tgid)),
                );
                if tgid != real_tgid {
                    return 0;
                }
                let mut len: u64 = 0;
                bpf_probe_read_kernel(
                    (&raw mut len).cast(),
                    8,
                    read_ctx.wrapping_add(16),
                );
                store64(out, 0, len);
                let mut off: u64 = 0;
                bpf_probe_read_kernel(
                    (&raw mut off).cast(),
                    8,
                    read_ctx.wrapping_add(8),
                );
                store64(out, 8, off);
                store32(out, 16, 24);
                store8(out, 20, 1);
                store8(out, 21, 1);
                store8(out, 23, 1);
                store8(out, 22, 1);
                let comm_len = bpf_probe_read_kernel_str(
                    out.wrapping_add(24),
                    11,
                    task.wrapping_add(task_field!(comm)),
                ).cast_signed();
                store32(out, 36, comm_len.cast_unsigned());
                0
            }
        )+
    }

    module! {
        568 module_probed(probed_arguments):
            BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>;
        569 module_direct(direct_arguments):
            BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_RAW_TP>;
    }

    holds!(kernel => [LinuxSafe, XDP]);
    pending!(module_probed, module_direct => [LinuxSafe, XDP]);
};

/// `progs/test_log_fixup.c:14` to `:72`, `bad_relo`, `bad_relo_subprog`,
/// `use_missing_map` and `use_missing_kfunc`, `raw_tp/sys_enter` programs
/// that `prog_tests/log_fixup.c` loads one at a time
/// (`bpf_program__set_autoload`). `bad_relo` returns
/// `bpf_core_field_size(t->fake_field)` of `struct task_struct___bad`, a
/// field the kernel `task_struct` lacks, so libbpf poisons insn 0;
/// `bad_relo_subprog` calls the `__noinline` `bad_subprog`, whose field
/// offset of `fake_field_subprog` libbpf poisons, and adds
/// `bpf_core_field_size(t->pid)` (4); `use_missing_map` looks up the key 0
/// of `existing_map` and then of `missing_map`, which the file leaves
/// uncreated (`bpf_map__set_autocreate(..., false)`, so libbpf poisons its
/// `ld_imm64`), and returns whether the second answer holds a value;
/// `use_missing_kfunc` calls the weak kfunc `bpf_nonexistent_kfunc`, which
/// the kernel lacks, so libbpf poisons the call. `ASSERT_ERR(err,
/// "load_fail")` on each, with the log lines libbpf writes over the kernel
/// message: "0: <invalid CO-RE relocation>", "failed to resolve CO-RE
/// relocation <byte_sz> " and "struct task_struct___bad.fake_field (0:1 @
/// offset 4)" (`bad_core_relo_trunc_none`, `bad_core_relo_trunc_partial`,
/// `bad_core_relo_trunc_full`); "<byte_off> " and "struct
/// task_struct___bad.fake_field_subprog (0:2 @ offset 8)"
/// (`bad_core_relo_subprog`); "<invalid BPF map reference>", "BPF map
/// 'missing_map' is referenced but wasn't created" (`missing_map`); "0:
/// <invalid kfunc call>", "kfunc 'bpf_nonexistent_kfunc' is referenced but
/// wasn't resolved" (`missing_kfunc`): the kernel ends each program at the
/// poisoned instruction.
const _: () = {
    static EXISTING_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn bad_relo(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn bad_subprog() -> u64 {
        ended()
    }

    #[inline(never)]
    fn bad_relo_subprog(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        u64::from(low32(bad_subprog()).wrapping_add(4))
    }

    #[inline(never)]
    fn use_missing_map(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let existing_map = &raw const EXISTING_MAP;
        let zero: i32 = 0;
        let _value =
            bpf_map_lookup_elem(existing_map, ptr::from_ref(&zero).cast());
        let missing_map: *const u8 =
            ptr::with_exposed_provenance(offset(ended()));
        let value = bpf_map_lookup_elem(
            missing_map.cast(),
            ptr::from_ref(&zero).cast(),
        );
        u64::from(!value.is_null())
    }

    #[inline(never)]
    fn use_missing_kfunc(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let _r0 = ended();
        0
    }

    breaks!(
        bad_relo,
        bad_relo_subprog,
        use_missing_map,
        use_missing_kfunc,
        => [LinuxSafe, XDP]
    );
};

/// `progs/core_kern_overflow.c:14`, `core_relo_proto`: the
/// `raw_tracepoint/sys_enter` program stores
/// `bpf_core_type_exists(func_proto_typedef_nested2)` into the global
/// `proto_out` and returns 0; the typedef nests a function prototype taking
/// a pointer to a prototype taking a pointer to a third prototype. The light
/// skeleton hands the relocation to the kernel (`core_relos`), whose type
/// comparison stops at the depth `MAX_TYPES_ARE_COMPAT_DEPTH` (2) and ends
/// the relocation before it walks the program.
/// `prog_tests/core_kern_overflow.c` states `ASSERT_NULL(skel,
/// "open_and_load")` on `core_kern_overflow_lskel__open_and_load`: the
/// kernel ends the load.
const _: () = {
    #[inline(never)]
    fn core_relo_proto(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    breaks!(core_relo_proto => [LinuxSafe, XDP]);
};

/// `progs/core_kern.c:42` to `:118`, `tp_xdp_devmap_xmit_multi`
/// (`tp_btf/xdp_devmap_xmit`), `fentry_eth_type_trans`,
/// `fexit_eth_type_trans`, `balancer_ingress` (`tc`) and `core_relo_proto`
/// (`raw_tracepoint/sys_enter`), which the light skeleton relocates in the
/// kernel. The tracing programs return `randmap`, a `__noinline` local
/// function that picks `array1` or `array2` (256 `u32` each) by the low bit
/// of `bpf_get_prandom_u32()`, looks up the key `bpf_get_prandom_u32() &
/// 0xff` and stores `bpf_get_prandom_u32() + v + dev->mtu` into a value it
/// finds, then returns 0; `v` is `from_dev->ifindex` or `dev->ifindex +
/// skb->len` (`mtu` and `ifindex` of `struct net_device`, `len` of `struct
/// sk_buff`, each load through the BTF pointer by name). `balancer_ingress`
/// runs the step `C` 90 times (`C30` three times): `ptr = data + i`, past `ptr
/// + 14 > data_end` the step ends, otherwise `ctx->tc_index` (44) takes
/// `jhash(ptr, 14, ctx->cb[0] + i++)` (`cb[0]` at 48, `jhash` of
/// `progs/test_jhash.h` inlined with `ATTR __always_inline`), and under the
/// frozen `.rodata` `never` (0) two field loads of `struct __sk_bUfF` (which
/// the kernel BTF lacks, so the relocation is poisoned) and of `struct
/// bpf_testmod_test_read_ctx` sit on the dead branch (`len` at 16 of the module
/// struct). The `fentry` context holds the two arguments of `eth_type_trans`
/// and the `fexit` context adds its return value. `core_relo_proto` stores
/// `bpf_core_type_exists` of `func_proto_typedef___match` (1),
/// `func_proto_typedef___doesnt_match` (0) and `func_proto_typedef_nested1` (1)
/// into the global `proto_out[3]`. `prog_tests/core_kern.c` states
/// `ASSERT_OK_PTR(skel, "open_and_load")` on `core_kern_lskel__open_and_load`:
/// the kernel loads the five programs.
const _: () = {
    static ARRAY1: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 256, 0);
    static ARRAY2: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 256, 0);

    const NEVER: i32 = 0;

    #[inline(never)]
    fn randmap(v: i32, dev: *const kernel::NetDevice, random: [u32; 3]) -> u64 {
        let mut map = &raw const ARRAY1;
        let key = (random[0] & 0xff).cast_signed();
        if random[1] & 1 != 0 {
            map = &raw const ARRAY2;
        }
        let val = bpf_map_lookup_elem(map, ptr::from_ref(&key).cast());
        if !val.is_null() {
            let mtu: u32 = btf_member(dev, field!(NetDevice, mtu));
            let value =
                random[2].wrapping_add(v.cast_unsigned()).wrapping_add(mtu);
            store32(val, 0, u64::from(value));
        }
        0
    }

    #[inline(always)]
    fn btf_load32<T>(pointer: *const T, off: usize) -> u32 {
        let mut value: u32 = 0;
        bpf_probe_read_kernel(
            (&raw mut value).cast(),
            4,
            field_of(pointer, off),
        );
        value
    }

    #[inline(never)]
    fn tp_xdp_devmap_xmit_multi(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        random: [u32; 3],
    ) -> u64 {
        let from_dev = trusted_argument::<kernel::NetDevice>(
            core::ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr();
        let ifindex =
            btf_load32(from_dev, field!(NetDevice, ifindex)).cast_signed();
        randmap(ifindex, from_dev, random)
    }

    #[inline(never)]
    fn fentry_eth_type_trans(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        random: [u32; 3],
    ) -> u64 {
        let skb = kernel_pointer::<kernel::SkBuff>(load64(
            core::ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        let dev = kernel_pointer::<kernel::NetDevice>(load64(
            core::ptr::from_ref(context).cast::<u8>(),
            8,
        ));
        let v = btf_member::<_, i32>(dev, field!(NetDevice, ifindex))
            .cast_unsigned()
            .wrapping_add(btf_member::<_, u32>(skb, field!(SkBuff, len)));
        randmap(v.cast_signed(), dev, random)
    }

    #[inline(never)]
    fn fexit_eth_type_trans(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        random: [u32; 3],
    ) -> u64 {
        let skb = kernel_pointer::<kernel::SkBuff>(load64(
            core::ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        let dev = kernel_pointer::<kernel::NetDevice>(load64(
            core::ptr::from_ref(context).cast::<u8>(),
            8,
        ));
        let v = btf_member::<_, i32>(dev, field!(NetDevice, ifindex))
            .cast_unsigned()
            .wrapping_add(btf_member::<_, u32>(skb, field!(SkBuff, len)));
        randmap(v.cast_signed(), dev, random)
    }

    #[inline(always)]
    fn mix(a: &mut u32, b: &mut u32, c: &mut u32) {
        *a = a.wrapping_sub(*c);
        *a ^= c.rotate_left(4);
        *c = c.wrapping_add(*b);
        *b = b.wrapping_sub(*a);
        *b ^= a.rotate_left(6);
        *a = a.wrapping_add(*c);
        *c = c.wrapping_sub(*b);
        *c ^= b.rotate_left(8);
        *b = b.wrapping_add(*a);
        *a = a.wrapping_sub(*c);
        *a ^= c.rotate_left(16);
        *c = c.wrapping_add(*b);
        *b = b.wrapping_sub(*a);
        *b ^= a.rotate_left(19);
        *a = a.wrapping_add(*c);
        *c = c.wrapping_sub(*b);
        *c ^= b.rotate_left(4);
        *b = b.wrapping_add(*a);
    }

    #[inline(always)]
    fn last(a: &mut u32, b: &mut u32, c: &mut u32) {
        *c ^= *b;
        *c = c.wrapping_sub(b.rotate_left(14));
        *a ^= *c;
        *a = a.wrapping_sub(c.rotate_left(11));
        *b ^= *a;
        *b = b.wrapping_sub(a.rotate_left(25));
        *c ^= *b;
        *c = c.wrapping_sub(b.rotate_left(16));
        *a ^= *c;
        *a = a.wrapping_sub(c.rotate_left(4));
        *b ^= *a;
        *b = b.wrapping_sub(a.rotate_left(14));
        *c ^= *b;
        *c = c.wrapping_sub(b.rotate_left(24));
    }

    #[inline(always)]
    fn jhash(key: *const u8, length: u32, initval: u32) -> u32 {
        let mut length = length;
        let mut a = 0xdeadbeef_u32.wrapping_add(length).wrapping_add(initval);
        let mut b = a;
        let mut c = a;
        let mut k = key;
        while length > 12 {
            a = a.wrapping_add(low32(load32(k, 0)));
            b = b.wrapping_add(low32(load32(k, 4)));
            c = c.wrapping_add(low32(load32(k, 8)));
            mix(&mut a, &mut b, &mut c);
            length -= 12;
            k = k.wrapping_add(12);
        }
        if length == 0 {
            return c;
        }
        if length >= 12 {
            c = c.wrapping_add(low32(load8(k, 11)) << 24);
        }
        if length >= 11 {
            c = c.wrapping_add(low32(load8(k, 10)) << 16);
        }
        if length >= 10 {
            c = c.wrapping_add(low32(load8(k, 9)) << 8);
        }
        if length >= 9 {
            c = c.wrapping_add(low32(load8(k, 8)));
        }
        if length >= 8 {
            b = b.wrapping_add(low32(load8(k, 7)) << 24);
        }
        if length >= 7 {
            b = b.wrapping_add(low32(load8(k, 6)) << 16);
        }
        if length >= 6 {
            b = b.wrapping_add(low32(load8(k, 5)) << 8);
        }
        if length >= 5 {
            b = b.wrapping_add(low32(load8(k, 4)));
        }
        if length >= 4 {
            a = a.wrapping_add(low32(load8(k, 3)) << 24);
        }
        if length >= 3 {
            a = a.wrapping_add(low32(load8(k, 2)) << 16);
        }
        if length >= 2 {
            a = a.wrapping_add(low32(load8(k, 1)) << 8);
        }
        a = a.wrapping_add(low32(load8(k, 0)));
        c ^= a;
        last(&mut a, &mut b, &mut c);
        c
    }

    #[inline(never)]
    #[allow(unused_assignments)]
    fn balancer_ingress(
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let ctx = core::ptr::from_mut(context).cast::<u8>();
        let packet = packet.as_ptr_range();
        let data_end = packet.end;
        let data = packet.start;
        let nh_off: u32 = 14;
        let mut i: i32 = 0;
        rept!([0 1 0 1 1 0 1] 'c: {
            let ptr = data.wrapping_add(offset(u64::from(i.cast_unsigned())));
            if ptr.wrapping_add(offset(u64::from(nh_off))) > data_end {
                break 'c;
            }
            let initval =
                low32(load32(ctx, 48)).wrapping_add(i.cast_unsigned());
            i += 1;
            store32(ctx, 44, u64::from(jhash(ptr, nh_off, initval)));
            if NEVER != 0 {
                let _poison = ended();
                i = i.wrapping_add(low32(load64(ctx, 16)).cast_signed());
            }
        });
        0
    }

    #[inline(never)]
    fn core_relo_proto(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        proto_out: &mut [i32; 3],
    ) -> u64 {
        proto_out[0] = 1;
        proto_out[1] = 0;
        proto_out[2] = 1;
        0
    }

    holds!(core_relo_proto => [LinuxSafe, XDP]);
    holds!(fentry_eth_type_trans, fexit_eth_type_trans, balancer_ingress => [LinuxSafe, XDP]);
    pending!(tp_xdp_devmap_xmit_multi => [LinuxSafe, XDP]);
};

/// `progs/test_core_autosize.c:86` to `:167`, `handle_samesize`,
/// `handle_downsize`, `handle_probed` and `handle_signed`, which
/// `prog_tests/core_autosize.c` loads against a BTF it writes with 4-byte
/// pointers, `struct test_struct` of 20 bytes: `ptr` (a 4-byte pointer) at
/// 0, `val2` (`long unsigned int`, 4 bytes) at 4, `val1` (8 bytes) at 8,
/// `val3` (2 bytes) at 16 and `val4` (1 byte) at 18. `handle_samesize` and
/// `handle_downsize` load the five fields of the global `input` through
/// their local flavors, whose pointer and unsigned fields libbpf narrows to
/// the target sizes, into the five `u64` globals and store them into the
/// same fields of the global output struct; `handle_probed` reads each field
/// with `bpf_core_read` of its relocated size (4, 8, 4, 2, 1) into a zeroed
/// `u64`; `handle_signed` loads `val2` to `val4` through `long` fields, whose
/// signed 8 bytes shrink to unsigned 4, 2 and 1, so libbpf poisons each such
/// load. `ASSERT_OK(err, "prog_load")` on the load with `handle_signed` off
/// (`bpf_program__set_autoload`) and `ASSERT_ERR(err, "skel_load")` on the
/// load with it on: the kernel loads three programs and ends
/// `handle_signed` at its first load.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro narrowed($($line:literal $name:ident;)+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
                input: &[u8; 20],
                ptr_out: &mut u64,
                val1_out: &mut u64,
                val2_out: &mut u64,
                val3_out: &mut u64,
                val4_out: &mut u64,
                output: &mut [u8; 20],
            ) -> u64 {
                let input = input.as_ptr();
                let out = output.as_mut_ptr();
                *ptr_out = load32(input, 0);
                *val1_out = load64(input, 8);
                *val2_out = load32(input, 4);
                *val3_out = load16(input, 16);
                *val4_out = load8(input, 18);
                store32(out, 0, load32(input, 0));
                store64(out, 8, load64(input, 8));
                store32(out, 4, load32(input, 4));
                store16(out, 16, load16(input, 16));
                store8(out, 18, load8(input, 18));
                0
            }

            holds!($name => [LinuxSafe, XDP]);
        )+
    }

    narrowed! {
        86 handle_samesize;
        107 handle_downsize;
    }

    #[inline(always)]
    fn read_int(input: *const u8, size: u32, off: usize) -> u64 {
        let mut tmp: u64 = 0;
        bpf_probe_read_kernel(
            (&raw mut tmp).cast(),
            u64::from(size),
            input.wrapping_add(off),
        );
        tmp
    }

    #[inline(never)]
    fn handle_probed(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        input: &[u8; 20],
        ptr_probed: &mut u64,
        val1_probed: &mut u64,
        val2_probed: &mut u64,
        val3_probed: &mut u64,
        val4_probed: &mut u64,
    ) -> u64 {
        let input = input.as_ptr();
        *ptr_probed = read_int(input, 4, 0);
        *val1_probed = read_int(input, 8, 8);
        *val2_probed = read_int(input, 4, 4);
        *val3_probed = read_int(input, 2, 16);
        *val4_probed = read_int(input, 1, 18);
        0
    }

    #[inline(never)]
    fn handle_signed(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val2_signed: &mut u64,
        val3_signed: &mut u64,
        val4_signed: &mut u64,
        output_signed: &mut [u8; 20],
    ) -> u64 {
        let out = output_signed.as_mut_ptr();
        *val2_signed = ended();
        *val3_signed = ended();
        *val4_signed = ended();
        store32(out, 4, ended());
        store16(out, 16, ended());
        store8(out, 18, ended());
        0
    }

    holds!(handle_probed => [LinuxSafe, XDP]);
    breaks!(handle_signed => [LinuxSafe, XDP]);
};

/// `progs/test_core_extern.c:37`, `handle_sys_enter`, which
/// `prog_tests/core_extern.c:29` to `:119` loads once per row of
/// `test_cases[]`, each row handing libbpf its `.kconfig` text: the
/// `raw_tp/sys_enter` program stores the `__kconfig` externs
/// `LINUX_KERNEL_VERSION`, `LINUX_UNKNOWN_VIRTUAL_EXTERN` (weak, 0),
/// `CONFIG_BPF_SYSCALL`, `CONFIG_TRISTATE`, `CONFIG_BOOL`, `CONFIG_CHAR`,
/// `CONFIG_USHORT`, `CONFIG_INT` and `CONFIG_ULONG` into the `u64` globals
/// of `.data` (0 to 64), the 8 bytes of `CONFIG_STR` into `str_val` (72),
/// and into `missing_val` (80) `0xDEADC0DE` under the weak `CONFIG_MISSING`
/// (0), the call of the helper 999 (`bpf_missing_helper`) sitting on the
/// dead branch; it returns 0. Each `__kconfig` extern reads as a `const` of
/// the value libbpf writes into the frozen `.kconfig` map (0 for a weak
/// extern the text lacks, `TRI_YES` 1 and `TRI_MODULE` 2), and
/// `LINUX_KERNEL_VERSION` as the argument `linux_kernel_version`. Each row
/// spells `CONFIG_BPF_SYSCALL`, `CONFIG_TRISTATE`, `CONFIG_BOOL`,
/// `CONFIG_CHAR`, `CONFIG_USHORT`, `CONFIG_INT`, `CONFIG_ULONG` and
/// `CONFIG_STR` of its subtest; `default search path` reads the kernel
/// configuration, which holds `CONFIG_BPF_SYSCALL=y`. The rows with `.fails
/// = 1` hand a value libbpf ends while it parses the text (`tristate (int)`,
/// `bool (tristate)`, `char (bad)`, `str (no value)`, `int (max+1)`, `u64
/// (max+1)` and the others below). `ASSERT_OK(err, "skel_load")` on eighteen
/// rows and `ASSERT_ERR(err, "skel_load_should_fail")` on eighteen: the
/// kernel loads eighteen programs, and libbpf ends the load of eighteen.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro kconfig($(
        $line:literal $name:ident:
            $bpf_syscall:literal, $tristate:literal, $bool:literal,
            $char:literal, $ushort:literal, $int:literal, $ulong:literal,
            $str:literal;
    )+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
                data: &mut [u8; 88],
                linux_kernel_version: i32,
            ) -> u64 {
                const LINUX_UNKNOWN_VIRTUAL_EXTERN: i32 = 0;
                const CONFIG_BPF_SYSCALL: bool = $bpf_syscall;
                const CONFIG_TRISTATE: u32 = $tristate;
                const CONFIG_BOOL: bool = $bool;
                const CONFIG_CHAR: u8 = $char;
                const CONFIG_USHORT: u16 = $ushort;
                const CONFIG_INT: i32 = $int;
                const CONFIG_ULONG: u64 = $ulong;
                const CONFIG_STR: [u8; 8] = *$str;
                const CONFIG_MISSING: u64 = 0;
                let data = data.as_mut_ptr();
                store64(
                    data,
                    0,
                    i64::from(linux_kernel_version).cast_unsigned(),
                );
                store64(
                    data,
                    8,
                    i64::from(LINUX_UNKNOWN_VIRTUAL_EXTERN).cast_unsigned(),
                );
                store64(data, 16, u64::from(CONFIG_BPF_SYSCALL));
                store64(data, 24, u64::from(CONFIG_TRISTATE));
                store64(data, 32, u64::from(CONFIG_BOOL));
                store64(data, 40, u64::from(CONFIG_CHAR));
                store64(data, 48, u64::from(CONFIG_USHORT));
                store64(data, 56, i64::from(CONFIG_INT).cast_unsigned());
                store64(data, 64, CONFIG_ULONG);
                store8(data, 72, u64::from(CONFIG_STR[0]));
                store8(data, 73, u64::from(CONFIG_STR[1]));
                store8(data, 74, u64::from(CONFIG_STR[2]));
                store8(data, 75, u64::from(CONFIG_STR[3]));
                store8(data, 76, u64::from(CONFIG_STR[4]));
                store8(data, 77, u64::from(CONFIG_STR[5]));
                store8(data, 78, u64::from(CONFIG_STR[6]));
                store8(data, 79, u64::from(CONFIG_STR[7]));
                if CONFIG_MISSING != 0 {
                    store64(data, 80, ended());
                } else {
                    store64(data, 80, 0xDEADC0DE);
                }
                0
            }

            holds!($name => [LinuxSafe, XDP]);
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro kconfig_ended($($line:literal $name:ident;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>) -> u64 {
                ended()
            }

            breaks!($name => [LinuxSafe, XDP]);
        )+
    }

    kconfig! {
        29 default_search_path: true, 0, false, 0, 0, 0, 0, b"\0\0\0\0\0\0\0\0";
        31 custom_values:
            false, 2, true, 100, 30000, 123456, 0xDEADBEEFC0DE, b"abracad\0";
        54 tristate_y: false, 1, false, 0, 0, 0, 0, b"\0\0\0\0\0\0\0\0";
        56 tristate_n: false, 0, false, 0, 0, 0, 0, b"\0\0\0\0\0\0\0\0";
        58 tristate_m: false, 2, false, 0, 0, 0, 0, b"\0\0\0\0\0\0\0\0";
        63 bool_y: false, 0, true, 0, 0, 0, 0, b"\0\0\0\0\0\0\0\0";
        65 bool_n: false, 0, false, 0, 0, 0, 0, b"\0\0\0\0\0\0\0\0";
        70 char_tristate: false, 0, false, b'm', 0, 0, 0, b"\0\0\0\0\0\0\0\0";
        76 str_empty: false, 0, false, 0, 0, 0, 0, b"\0\0\0\0\0\0\0\0";
        78 str_padded: false, 0, false, 0, 0, 0, 0, b"abra\0\0\0\0";
        80 str_too_long: false, 0, false, 0, 0, 0, 0, b"abracad\0";
        86 integer_forms:
            false, 0, false, 0xA, 0o462, -100, 1000000000000,
            b"\0\0\0\0\0\0\0\0";
        103 int_max: false, 0, false, 0, 0, 2147483647, 0, b"\0\0\0\0\0\0\0\0";
        105 int_min:
            false, 0, false, 0, 0, -2147483648, 0, b"\0\0\0\0\0\0\0\0";
        109 ushort_max: false, 0, false, 0, 65535, 0, 0, b"\0\0\0\0\0\0\0\0";
        111 ushort_min: false, 0, false, 0, 0, 0, 0, b"\0\0\0\0\0\0\0\0";
        115 u64_max:
            false, 0, false, 0, 0, 0, 0xffffffffffffffff,
            b"\0\0\0\0\0\0\0\0";
        117 u64_min: false, 0, false, 0, 0, 0, 0, b"\0\0\0\0\0\0\0\0";
    }

    kconfig_ended! {
        60 tristate_int;
        61 tristate_bad;
        67 bool_tristate;
        68 bool_int;
        72 char_bad;
        73 char_empty;
        74 char_str;
        82 str_no_value;
        83 str_bad_value;
        99 int_bad;
        100 int_str;
        101 int_empty;
        102 int_mixed;
        107 int_max_1;
        108 int_min_1;
        113 ushort_max_1;
        114 ushort_min_1;
        119 u64_max_1;
    }
};

/// `progs/test_core_retro.c:25`, `handle_sys_enter`: the
/// `tp/raw_syscalls/sys_enter` program reads `tgid` of the task
/// `bpf_get_current_task()` answers with `BPF_CORE_READ` (2804 on the x86-64
/// kernel BTF), looks up the key 0 of the array `exp_tgid_map`, returns 0 at
/// a null answer or where its `int` differs from the upper half of
/// `bpf_get_current_pid_tgid()`, and otherwise writes `tgid` at the key 0 of
/// `results` and returns 0. `prog_tests/core_retro.c` states
/// `ASSERT_OK_PTR(skel, "skel_load")` on `test_core_retro__open_and_load`:
/// the kernel loads the program.
const _: () = {
    static EXP_TGID_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static RESULTS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn handle_sys_enter(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid_tgid: u64,
    ) -> u64 {
        let exp_tgid_map = &raw const EXP_TGID_MAP;
        let results = &raw const RESULTS;
        let task: *const u8 =
            ptr::with_exposed_provenance(offset(bpf_get_current_task()));
        let mut tgid: i32 = 0;
        bpf_probe_read_kernel(
            (&raw mut tgid).cast(),
            4,
            field_of(
                task.cast::<kernel::TaskStruct>(),
                field!(TaskStruct, tgid),
            ),
        );
        let zero: i32 = 0;
        let real_tgid = low32(pid_tgid >> 32).cast_signed();
        let exp_tgid =
            bpf_map_lookup_elem(exp_tgid_map, ptr::from_ref(&zero).cast());
        if exp_tgid.is_null()
            || low32(load32(exp_tgid, 0)).cast_signed() != real_tgid
        {
            return 0;
        }
        bpf_map_update_elem(
            results,
            ptr::from_ref(&zero).cast(),
            ptr::from_ref(&tgid).cast(),
            0,
        );
        0
    }

    holds!(handle_sys_enter => [LinuxSafe, XDP]);
};

/// `progs/test_core_read_macros.c:30`, `handler`: the
/// `raw_tracepoint/sys_enter` program returns 0 where the global `my_pid`
/// differs from the upper half of `bpf_get_current_pid_tgid()`; it stores
/// the address of the global `struct callback_head k_probe_in` into its
/// `next` (0, `func` at 8) and, through the relocated flavor
/// `callback_head___shuffled`, the address of `k_core_in` into its `next`
/// (0 in the kernel `struct callback_head`), then follows `next`, `next`,
/// `func` from each: `BPF_PROBE_READ` and `BPF_CORE_READ` with
/// `bpf_probe_read_kernel` from `&k_probe_in` and `&k_core_in`,
/// `BPF_PROBE_READ_USER` and `BPF_CORE_READ_USER` with `bpf_probe_read_user`
/// from the user addresses the globals `u_probe_in` and `u_core_in` hold,
/// each 8 bytes into a frame temporary, storing the four answers into
/// `k_probe_out`, `k_core_out`, `u_probe_out` and `u_core_out`.
/// `prog_tests/core_read_macros.c` states `ASSERT_OK_PTR(skel,
/// "skel_open")` on `test_core_read_macros__open_and_load`: the kernel loads
/// the program.
const _: () = {
    #[inline(always)]
    fn kernel_chain(start: *const u8) -> u64 {
        let mut next: u64 = 0;
        bpf_probe_read_kernel((&raw mut next).cast(), 8, start);
        let p: *const u8 = ptr::with_exposed_provenance(offset(next));
        bpf_probe_read_kernel((&raw mut next).cast(), 8, p);
        let p: *const u8 = ptr::with_exposed_provenance(offset(next));
        let mut func: u64 = 0;
        bpf_probe_read_kernel((&raw mut func).cast(), 8, p.wrapping_add(8));
        func
    }

    #[inline(always)]
    fn user_chain(start: u64) -> u64 {
        let mut next: u64 = 0;
        bpf_probe_read_user(
            (&raw mut next).cast(),
            8,
            ptr::with_exposed_provenance(offset(start)),
        );
        bpf_probe_read_user(
            (&raw mut next).cast(),
            8,
            ptr::with_exposed_provenance(offset(next)),
        );
        let p: *const u8 = ptr::with_exposed_provenance(offset(next));
        let mut func: u64 = 0;
        bpf_probe_read_user((&raw mut func).cast(), 8, p.wrapping_add(8));
        func
    }

    #[inline(never)]
    fn handler(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        k_probe_in: &mut [u8; 16],
        k_core_in: &mut [u8; 16],
        u_probe_in: &u64,
        u_core_in: &u64,
        outs: &mut [u64; 4],
        my_pid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        let pid = low32(pid_tgid >> 32).cast_signed();
        if *my_pid != pid {
            return 0;
        }
        let k_probe = k_probe_in.as_mut_ptr();
        let k_core = k_core_in.as_mut_ptr();
        store64(k_probe, 0, address(k_probe));
        store64(k_core, 0, address(k_core));
        outs[0] = kernel_chain(k_probe);
        outs[2] = kernel_chain(k_core);
        outs[1] = user_chain(*u_probe_in);
        outs[3] = user_chain(*u_core_in);
        0
    }

    holds!(handler => [LinuxSafe, XDP]);
};

/// `progs/test_btf_ext.c:17`, `global_func`: the `xdp` program calls the
/// `__noinline` `static` `f0`, which keeps the local `__u64 a = 1`
/// (`__sink`), and returns `XDP_DROP` (1). `prog_tests/test_btf_ext.c`
/// states `ASSERT_OK_PTR(skel, "skel_open_and_load")`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn f0() {
        let _a: u64 = 1;
    }

    #[inline(never)]
    fn global_func(context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let _ = context;
        f0();
        1
    }

    holds!(global_func => [LinuxSafe, XDP]);
};

/// `progs/test_ksyms.c:20`, `handler`: the `raw_tp/sys_enter` program
/// stores the addresses of the typeless ksyms `bpf_link_fops` and
/// `__per_cpu_start`, the distance from `__start_BTF` to `__stop_BTF`, and
/// the address of the weak typeless ksym `bpf_link_fops1`, which the kernel
/// lacks (0), into the four `__u64` globals of `.data` and returns 0. Each
/// ksym reads as a shared reference argument under its own name, and the
/// missing one as the 0 libbpf writes. `prog_tests/ksyms.c` states
/// `ASSERT_OK_PTR(skel, "test_ksyms__open_and_load")`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    #[allow(non_snake_case)]
    fn handler(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        bpf_link_fops: &u8,
        __start_BTF: &u8,
        __stop_BTF: &u8,
        __per_cpu_start: &u8,
        out: &mut [u64; 4],
    ) -> u64 {
        let bpf_link_fops1: u64 = 0;
        out[0] = address(ptr::from_ref(bpf_link_fops));
        out[2] = address(ptr::from_ref(__stop_BTF))
            .wrapping_sub(address(ptr::from_ref(__start_BTF)));
        out[3] = address(ptr::from_ref(__per_cpu_start));
        out[1] = bpf_link_fops1;
        0
    }

    holds!(handler => [LinuxSafe, XDP]);
};

/// `progs/test_ksyms_weak.c:36`, `pass_handler`: the `raw_tp/sys_enter`
/// program stores `rq->cpu` (2856 of `struct rq`) of
/// `bpf_per_cpu_ptr(&runqueues, 0)` into the `int` global
/// `out__existing_typed` past the null check and `bpf_ksym_exists`, the
/// address of the typeless weak ksym `bpf_prog_active` and of the missing
/// weak ksyms `bpf_link_fops1` and `bpf_link_fops2` (0 each) into the
/// `__u64` globals, and returns 0; `bpf_per_cpu_ptr(&bpf_link_fops2, 0)`,
/// `bpf_task_acquire(0)`, `bpf_testmod_test_mod_kfunc(0)` and the missing
/// weak kfunc `invalid_kfunc` sit on branches the existence of each symbol
/// turns dead (`bpf_task_acquire` and the module kfunc exist, the other two
/// lack). `prog_tests/ksyms_btf.c` states `ASSERT_OK_PTR(skel,
/// "test_ksyms_weak__open_and_load")` and the same on the light skeleton:
/// the kernel loads the program.
const _: () = {
    static RUNQUEUES: PerCpu<kernel::Rq> = PerCpu::new();

    #[inline(never)]
    fn pass_handler(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        bpf_prog_active: &u8,
        out_existing_typed: &mut i32,
        out_existing_typeless: &mut u64,
        out_non_existent_typeless: &mut u64,
        out_non_existent_typed: &mut u64,
    ) -> u64 {
        let bpf_link_fops1: u64 = 0;
        let bpf_link_fops2: u64 = 0;
        let bpf_task_acquire_exists = true;
        let bpf_testmod_test_mod_kfunc_exists = true;
        let invalid_kfunc_exists = false;
        let rq = bpf_per_cpu_ptr((&raw const RUNQUEUES).cast(), 0);
        if !rq.is_null() && address(&raw const RUNQUEUES) != 0 {
            *out_existing_typed =
                low32(load32(rq, field!(Rq, cpu).cast_signed())).cast_signed();
        }
        *out_existing_typeless = address(ptr::from_ref(bpf_prog_active));
        *out_non_existent_typeless = bpf_link_fops1;
        *out_non_existent_typed = bpf_link_fops2;
        if bpf_link_fops2 != 0 {
            *out_non_existent_typed = ended();
        }
        if !bpf_task_acquire_exists {
            let _task = ended();
        }
        if !bpf_testmod_test_mod_kfunc_exists {
            bpf_testmod_test_mod_kfunc(0);
        }
        if invalid_kfunc_exists {
            let _r0 = ended();
        }
        0
    }

    pending!(pass_handler => [LinuxSafe, XDP]);
};

/// `progs/test_ksyms_module.c:27` and `:41`, `load` and `load_256`, two `tc`
/// programs: `load` calls the weak kfunc `bpf_testmod_invalid_mod_kfunc`,
/// which `bpf_testmod` lacks, under the frozen `.rodata` `x` (0), then
/// `bpf_testmod_test_mod_kfunc(42)`, and stores the `int`
/// `bpf_this_cpu_ptr(&bpf_testmod_ksym_percpu)` answers into the global
/// `out_bpf_testmod_ksym`; `load_256` calls `bpf_testmod_test_mod_kfunc(42)`
/// 256 times (`REPEAT_256`) and once more. Each returns 0.
/// `prog_tests/ksyms_module.c` states `ASSERT_OK_PTR(skel,
/// "test_ksyms_module_lskel__open_and_load")` (`lskel`) and `ASSERT_OK_PTR(
/// skel, "test_ksyms_module__open")` on `test_ksyms_module__open_and_load`
/// (`libbpf`): the kernel loads both programs.
const _: () = {
    const X: i32 = 0;

    static BPF_TESTMOD_KSYM_PERCPU: PerCpu<i32> = PerCpu::new();

    #[inline(never)]
    fn load(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        out_bpf_testmod_ksym: &mut i32,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let _ = context;
        if X != 0 {
            let _r0 = ended();
        }
        bpf_testmod_test_mod_kfunc(42);
        let value =
            bpf_this_cpu_ptr((&raw const BPF_TESTMOD_KSYM_PERCPU).cast());
        *out_bpf_testmod_ksym = low32(load32(value, 0)).cast_signed();
        0
    }

    #[inline(never)]
    fn load_256(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let _ = context;
        rept!([1 0 0 0 0 0 0 0 1] bpf_testmod_test_mod_kfunc(42););
        0
    }

    holds!(load_256 => [LinuxSafe, XDP]);
    holds!(load => [LinuxSafe, XDP]);
};

/// `progs/test_ksyms_btf.c:22`, `handler`: the `raw_tp/sys_enter` program
/// stores the addresses of the typed ksyms `runqueues` (`struct rq`) and
/// `bpf_prog_active` (`int`) into `out__runqueues_addr` and
/// `out__bpf_prog_active_addr`; past the null check of each answer of
/// `bpf_per_cpu_ptr` on the CPU `bpf_get_smp_processor_id()` answers, the
/// `cpu` of the run queue (2856 of `struct rq`) into `out__rq_cpu`
/// and the `int` into `out__bpf_prog_active`; the `cpu` of
/// `bpf_per_cpu_ptr(&runqueues, 0)` past its null check into
/// `out__cpu_0_rq_cpu`; and the same two fields of the answers of
/// `bpf_this_cpu_ptr`, which the kernel holds non-null, into
/// `out__this_rq_cpu` and `out__this_bpf_prog_active`. It returns 0.
/// `prog_tests/ksyms_btf.c` ("basic") states `CHECK(!skel, "skel_open",
/// "failed to open and load skeleton\n")`: the kernel loads the program.
const _: () = {
    static RUNQUEUES: PerCpu<kernel::Rq> = PerCpu::new();
    static BPF_PROG_ACTIVE: PerCpu<i32> = PerCpu::new();

    #[inline(never)]
    fn handler(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        out_addr: &mut [u64; 2],
        out: &mut [u32; 5],
    ) -> u64 {
        let cpu_off = field!(Rq, cpu).cast_signed();
        out_addr[0] = address(&raw const RUNQUEUES);
        out_addr[1] = address(&raw const BPF_PROG_ACTIVE);
        let cpu = low32(bpf_get_smp_processor_id());
        let rq = bpf_per_cpu_ptr((&raw const RUNQUEUES).cast(), u64::from(cpu));
        if !rq.is_null() {
            out[0] = low32(load32(rq, cpu_off));
        }
        let active = bpf_per_cpu_ptr(
            (&raw const BPF_PROG_ACTIVE).cast(),
            u64::from(cpu),
        );
        if !active.is_null() {
            out[1] = low32(load32(active, 0));
        }
        let rq = bpf_per_cpu_ptr((&raw const RUNQUEUES).cast(), 0);
        if !rq.is_null() {
            out[4] = low32(load32(rq, cpu_off));
        }
        let rq = bpf_this_cpu_ptr((&raw const RUNQUEUES).cast());
        out[2] = low32(load32(rq, cpu_off));
        let active = bpf_this_cpu_ptr((&raw const BPF_PROG_ACTIVE).cast());
        out[3] = low32(load32(active, 0));
        0
    }

    holds!(handler => [LinuxSafe, XDP]);
};

/// `progs/test_ctx.c:9` to `:48` with `bpf_in_task`, `bpf_in_hardirq` and
/// `bpf_in_serving_softirq` of `bpf_experimental.h`: on x86-64 each reads
/// the per-CPU `__preempt_count` (`bpf_this_cpu_ptr(&__preempt_count)`, the
/// weak ksym the kernel holds) and, with the `__kconfig` `CONFIG_PREEMPT_RT`
/// reading false, answers `!(pcnt & (NMI_MASK | HARDIRQ_MASK |
/// SOFTIRQ_OFFSET))`, `pcnt & HARDIRQ_MASK` and `(pcnt & SOFTIRQ_MASK) &
/// SOFTIRQ_OFFSET` (`1 << 28`, `0xf << 24`, `0xff << 8`, `1 << 8`); the
/// other path reads `softirq_disable_cnt` of `task_struct___preempt_rt`, a
/// CO-RE field the x86-64 kernel BTF lacks. `trigger_all_contexts`
/// (`syscall`) adds 1 to `count_task` in a task and calls
/// `bpf_kfunc_trigger_ctx_check`; `on_hardirq` and `on_softirq`
/// (`fentry/bpf_testmod_test_hardirq_fn`, `fentry/bpf_testmod_test_softirq_fn`)
/// add 1 to `count_hardirq` and `count_softirq` in their context.
/// `prog_tests/exe_ctx.c` states `ASSERT_OK_PTR(skel, "skel_load")`: the
/// kernel loads the three programs.
const _: () = {
    use core::sync::atomic::{AtomicI32, Ordering::Relaxed};

    const CONFIG_PREEMPT_RT: bool = false;
    const NMI_MASK: i32 = ((1 << 1) - 1) << 28;
    const HARDIRQ_MASK: i32 = ((1 << 4) - 1) << 24;
    const SOFTIRQ_MASK: i32 = ((1 << 8) - 1) << 8;
    const SOFTIRQ_OFFSET: i32 = 1 << 8;

    static __PREEMPT_COUNT: PerCpu<i32> = PerCpu::new();

    #[inline(always)]
    fn get_preempt_count() -> i32 {
        let pcnt = bpf_this_cpu_ptr((&raw const __PREEMPT_COUNT).cast());
        low32(load32(pcnt, 0)).cast_signed()
    }

    #[inline(always)]
    fn add_one(count: &mut i32) {
        // SAFETY: the atomic adds to the 4 bytes of the global.
        unsafe { AtomicI32::from_ptr(ptr::from_mut(count)) }
            .fetch_add(1, Relaxed);
    }

    #[inline(never)]
    fn trigger_all_contexts(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        count_task: &mut i32,
    ) -> u64 {
        sleepable();
        let pcnt = get_preempt_count();
        let in_task = if CONFIG_PREEMPT_RT {
            let _tsk = bpf_get_current_task_btf();
            (pcnt & (NMI_MASK | HARDIRQ_MASK))
                | (low32(ended()).cast_signed() & SOFTIRQ_MASK & SOFTIRQ_OFFSET)
                == 0
        } else {
            pcnt & (NMI_MASK | HARDIRQ_MASK | SOFTIRQ_OFFSET) == 0
        };
        if in_task {
            add_one(count_task);
        }
        bpf_kfunc_trigger_ctx_check();
        0
    }

    #[inline(never)]
    fn on_hardirq(
        _context: &BpfRawTracepointArgs<
            0,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        count_hardirq: &mut i32,
    ) -> u64 {
        if get_preempt_count() & HARDIRQ_MASK != 0 {
            add_one(count_hardirq);
        }
        0
    }

    #[inline(never)]
    fn on_softirq(
        _context: &BpfRawTracepointArgs<
            0,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        count_softirq: &mut i32,
    ) -> u64 {
        let pcnt = get_preempt_count();
        let in_serving_softirq = if CONFIG_PREEMPT_RT {
            let _tsk = bpf_get_current_task_btf();
            low32(ended()).cast_signed() & SOFTIRQ_MASK & SOFTIRQ_OFFSET
        } else {
            (pcnt & SOFTIRQ_MASK) & SOFTIRQ_OFFSET
        };
        if in_serving_softirq != 0 {
            add_one(count_softirq);
        }
        0
    }

    pending!(trigger_all_contexts, on_hardirq, on_softirq => [LinuxSafe, XDP]);
};

/// `progs/profiler.inc.h:546` to `:931` as `progs/profiler1.c`,
/// `progs/profiler2.c` and `progs/profiler3.c` compile it (`INLINE`
/// `__always_inline`, empty and `__noinline`; `UNROLL` and `barrier_var`
/// leave the program the same), the programs `kprobe__proc_sys_write`
/// (`kprobe/proc_sys_write`), `tracepoint__syscalls__sys_enter_kill`,
/// `raw_tracepoint__sched_process_exit`, `raw_tracepoint__sched_process_exec`,
/// `kprobe_ret__do_file_open` (`kretprobe/do_file_open`), `kprobe__vfs_link`,
/// `kprobe__vfs_symlink` and `raw_tracepoint__sched_process_fork`, with the
/// `static INLINE` functions of the header, over the per-CPU array
/// `data_heap` (the 23040-byte `union any_profiler_data_t`), the perf event
/// array `events`, the hash map `var_tpid_to_data` (`struct
/// var_kill_data_arr_t`, eight 2880-byte `struct var_kill_data_t`), the
/// per-CPU array `bpf_func_stats` (`struct bpf_func_stats_data`:
/// `time_elapsed_ns` 0, `num_executions` 8, `num_perf_events` 16), the hash
/// maps `allowed_devices`, `allowed_file_inodes`,
/// `allowed_directory_inodes` and `disallowed_exec_inodes`, the `volatile`
/// `.bss` global `bpf_config` (`struct profiler_config_struct`:
/// `fetch_cgroups_from_bpf` 0, `kill_signals_mask` 24, `inode_filter` 32,
/// `stale_info_secs` 40, `read_environ_from_exec` 45,
/// `enable_cgroup_v1_resolver` 46, 48 bytes) and the weak `.kconfig`
/// `CONFIG_CGROUP_PIDS`, an argument of the body. The layouts of
/// `profiler.h` stand as the BPF target lays them out: `struct
/// var_metadata_t` (`type` 0, `pid` 4, `exec_id` 8, `uid` 12, `gid` 16,
/// `start_time` 24, `cpu_id` 32, `bpf_stats_num_perf_events` 40,
/// `bpf_stats_start_ktime_ns` 48, `comm_length` 56, 64 bytes), `struct
/// cgroup_data_t` (`cgroup_root_inode` 0, `cgroup_proc_inode` 8,
/// `cgroup_root_mtime` 16, `cgroup_proc_mtime` 24, `cgroup_root_length` 32,
/// `cgroup_proc_length` 34, `cgroup_full_length` 36,
/// `cgroup_full_path_root_pos` 40, 48 bytes), `struct ancestors_data_t`
/// (`ancestor_pids` 0, `ancestor_exec_ids` 16, `ancestor_start_times` 32,
/// `num_ancestors` 64, 72 bytes); `struct var_sysctl_data_t` (`meta` 0,
/// `cgroup_data` 64, `ancestors_info` 112, `sysctl_val_length` 184,
/// `sysctl_path_length` 186, `payload` 188, 3032 bytes), `struct
/// var_kill_data_t` (`kill_target_pid` 184, `kill_sig` 188, `kill_count`
/// 192, `last_kill_time` 200, `kill_target_name_length` 208,
/// `kill_target_cgroup_proc_length` 209, `payload` 210, `payload_length`
/// 2872, 2880 bytes), `struct var_exec_data_t` (`parent_pid` 112,
/// `parent_exec_id` 116, `parent_uid` 120, `parent_start_time` 128,
/// `bin_path_length` 136, `cmdline_length` 138, `environment_length` 140,
/// `payload` 142, 15520 bytes), `struct var_fork_data_t` (`parent_pid` 64,
/// `parent_exec_id` 68, `parent_start_time` 72, `payload` 80, 96 bytes) and
/// `struct var_filemod_data_t` (`fmod_type` 112, `dst_flags` 116,
/// `src_device_id` 120, `dst_device_id` 124, `src_inode` 128, `dst_inode`
/// 136, `src_filepath_length` 144, `dst_filepath_length` 146, `payload`
/// 148, 19112 bytes). Each `BPF_CORE_READ` reads
/// [`bpf_probe_read_kernel`] at the offsets of the x86-64 kernel BTF
/// (`struct task_struct`: `mm` 1656, `pid` 1784, `tgid` 1788, `real_parent`
/// 1800, `start_time` 2072, `real_cred` 2240, `comm` 2264, `nsproxy` 2352,
/// `self_exec_id` 2528 (a `u64`), `cgroups` 2768; `struct nsproxy`
/// `cgroup_ns` 64; `struct cgroup_namespace` `root_cset` 336; `struct
/// css_set` `subsys` 0, `dfl_cgrp` 128; `struct cgroup` `kn` 296; `struct
/// cgroup_subsys_state` `cgroup` 0, `ss` 8; `struct cgroup_subsys` `id` 156,
/// `root` 176; `struct cgroup_root` `kf_root` 0; `struct kernfs_root` `kn`
/// 0; `struct kernfs_node` `__parent` 8, `name` 16, `id` 96, `iattr` 112;
/// `struct kernfs_iattrs` `ia_mtime.tv_nsec` 32; `struct cred` `uid` 8;
/// `struct mm_struct` `arg_start` 728, `arg_end` 736, `env_start` 744,
/// `env_end` 752; `struct linux_binprm` `file` 88, `filename` 120; `struct
/// file` `f_inode` 32, `f_flags` 40, `f_path.dentry` 72; `struct inode`
/// `i_mode` 0, `i_ino` 64; `struct dentry` `d_parent` 24, `d_name.name` 40,
/// `d_inode` 48, `d_sb` 104; `struct super_block` `s_dev` 16; `struct
/// pt_regs` `ax` 80), on which `bpf_core_field_exists(node52->id.ino)`
/// answers 0, `bpf_core_field_exists(root_kernfs->iattr->ia_mtime)` answers
/// 1, `CGROUP_SUBSYS_COUNT` stands at 15 and `pids_cgrp_id` at 11. The
/// `kprobe` programs read their arguments from `struct pt_regs` (`di` 112,
/// `si` 104, `dx` 96, `cx` 88), the `tracepoint` program its `args` from
/// `struct syscall_trace_enter` (16), and the `raw_tracepoint` programs
/// theirs from `args` (0); `bpf_get_current_pid_tgid` reads as the argument
/// `pid_tgid`, and `bpf_ktime_get_ns`, `bpf_get_current_uid_gid` and
/// `bpf_get_smp_processor_id` as calls of their foreign declarations, each
/// program calling them more than once. `prog_tests/test_profiler.c`
/// states `CHECK(!profiler1_skel, "profiler1_skel_load", ...)` on
/// `profiler1__open_and_load()` and the same on `profiler2` and
/// `profiler3`: the kernel loads the eight programs of each object, one
/// block per object.
const _: () = {
    const TASK_MM: usize = field!(TaskStruct, mm);
    const TASK_PID: usize = field!(TaskStruct, pid);
    const TASK_TGID: usize = field!(TaskStruct, tgid);
    const TASK_REAL_PARENT: usize = field!(TaskStruct, real_parent);
    const TASK_START_TIME: usize = field!(TaskStruct, start_time);
    const TASK_REAL_CRED: usize = field!(TaskStruct, real_cred);
    const TASK_COMM: usize = field!(TaskStruct, comm);
    const TASK_NSPROXY: usize = field!(TaskStruct, nsproxy);
    const TASK_SELF_EXEC_ID: usize = field!(TaskStruct, self_exec_id);
    const TASK_CGROUPS: usize = field!(TaskStruct, cgroups);
    const KN_PARENT: usize = field!(KernfsNode, __parent);
    const KN_NAME: usize = field!(KernfsNode, name);
    const KN_ID: usize = field!(KernfsNode, id);
    const KN_IATTR: usize = field!(KernfsNode, iattr);
    const DENTRY_PARENT: usize = field!(Dentry, d_parent);
    const DENTRY_NAME: usize = field!(Dentry, d_name.name);
    const DENTRY_INODE: usize = field!(Dentry, d_inode);
    const DENTRY_SB: usize = field!(Dentry, d_sb);
    const INODE_INO: usize = field!(Inode, i_ino);
    const MAX_PATH: u32 = 256;
    const TASK_COMM_LEN: u32 = 16;
    const CTL_MAXNAME: u32 = 10;
    const KILL_TARGET_LEN: u32 = 64;
    const MAX_ARGS_LEN: u64 = 4096;
    const MAX_FILENAME_LEN: u32 = 512;
    const MAX_ENVIRON_LEN: u64 = 8192;
    const MAX_FILEPATH_LENGTH: u64 = 32 * 256;
    const MAX_CGROUP_PAYLOAD_LEN: u64 = 256 * 2 + 256 * 8;
    const KILL_SIZE: usize = 2880;
    const BPF_F_CURRENT_CPU: u64 = 0xffffffff;
    const O_WRONLY: u32 = 0o1;
    const O_RDWR: u32 = 0o2;
    const O_TMPFILE: u32 = 0o20000000 | 0o200000;
    const S_IFMT: u16 = 0o170000;

    struct Env<'a> {
        bpf_config: &'a [u8; 48],
        config_cgroup_pids: bool,
        pid_tgid: u64,
    }

    struct StatsCtx {
        start_time_ns: u64,
        bpf_func_stats_data_val: *mut u8,
    }

    #[inline(always)]
    fn core_read(base: *const u8, off: usize, size: u32) -> u64 {
        let mut value: u64 = 0;
        bpf_probe_read_kernel(
            (&raw mut value).cast(),
            u64::from(size),
            base.wrapping_add(off),
        );
        value
    }

    #[inline(always)]
    fn core_ptr(base: *const u8, off: usize) -> *const u8 {
        ptr::with_exposed_provenance(offset(core_read(base, off, 8)))
    }

    #[inline(always)]
    fn read_str(dst: *mut u8, size: u32, src: *const u8) -> u64 {
        bpf_probe_read_kernel_str(dst, u64::from(size), src)
    }

    #[inline(always)]
    fn s_is(mode: u16, kind: u16) -> bool {
        mode & S_IFMT == kind
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro profiler($($inline:tt)*) {
        #[allow(
            non_snake_case,
            reason = "the programs keep the names the kernel source gives them"
        )]
        const _: () = {
            static DATA_HEAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 23040, 1, 0);
            static EVENTS: BpfMap = BpfMap::new(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 0, 0);
            static VAR_TPID_TO_DATA: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 23040, 8, 0);
            static BPF_FUNC_STATS: BpfMap = BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 24, 8, 0);
            static ALLOWED_DEVICES: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 1, 16, 0);
            static ALLOWED_FILE_INODES: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 1, 1024, 0);
            static ALLOWED_DIRECTORY_INODES: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 1, 1024, 0);
            static DISALLOWED_EXEC_INODES: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 1, 16, 0);

            $($inline)*
            fn is_err(ptr: *const u8) -> bool {
                address(ptr) >= (-4095_i64).cast_unsigned()
            }

            $($inline)*
            fn get_userspace_pid(env: &Env) -> u32 {
                low32(env.pid_tgid >> 32)
            }

            $($inline)*
            fn is_init_process(tgid: u32) -> bool {
                tgid == 1 || tgid == 0
            }

            $($inline)*
            fn probe_read_lim(dst: *mut u8, src: *const u8, len: u64, max: u64) -> u64 {
                let len = if len < max { len } else { max };
                if len > 1 {
                    if bpf_probe_read_kernel(dst, u64::from(low32(len)), src).cast_signed() != 0 {
                        return 0;
                    }
                } else if len == 1 && bpf_probe_read_kernel(dst, 1, src).cast_signed() != 0 {
                    return 0;
                }
                len
            }

            $($inline)*
            fn get_var_spid_index(arr_struct: *const u8, spid: i32) -> i32 {
                for i in 0..8_i32 {
                    let at =
                        offset(u64::from(i.cast_unsigned())).wrapping_mul(KILL_SIZE);
                    if low32(load32(arr_struct.wrapping_add(at), 4)).cast_signed()
                        == spid
                    {
                        return i;
                    }
                }
                -1
            }

            $($inline)*
            fn populate_ancestors(task: *const u8, ancestors_data: *mut u8) {
                let mut parent = task;
                store32(ancestors_data, 64, 0);
                let mut num_ancestors: u32 = 0;
                while num_ancestors < 4 {
                    parent = core_ptr(parent, TASK_REAL_PARENT);
                    if parent.is_null() {
                        break;
                    }
                    let ppid = low32(core_read(parent, TASK_TGID, 4));
                    if is_init_process(ppid) {
                        break;
                    }
                    let n = offset(u64::from(num_ancestors));
                    store32(ancestors_data.wrapping_add(4 * n), 0, u64::from(ppid));
                    store32(
                        ancestors_data.wrapping_add(16 + 4 * n),
                        0,
                        core_read(parent, TASK_SELF_EXEC_ID, 8),
                    );
                    store64(
                        ancestors_data.wrapping_add(32 + 8 * n),
                        0,
                        core_read(parent, TASK_START_TIME, 8),
                    );
                    store32(ancestors_data, 64, u64::from(num_ancestors));
                    num_ancestors = num_ancestors.wrapping_add(1);
                }
            }

            $($inline)*
            fn read_full_cgroup_path(
                cgroup_node: *const u8,
                cgroup_root_node: *const u8,
                payload: *mut u8,
                root_pos: *mut u8,
            ) -> *mut u8 {
                let payload_start = payload;
                let mut payload = payload;
                let mut cgroup_node = cgroup_node;
                for _i in 0..8 {
                    let filepart_length =
                        read_str(payload, MAX_PATH, core_ptr(cgroup_node, KN_NAME));
                    if cgroup_node.is_null() {
                        return payload;
                    }
                    if cgroup_node == cgroup_root_node {
                        store32(
                            root_pos,
                            0,
                            address(payload).wrapping_sub(address(payload_start)),
                        );
                    }
                    if filepart_length <= u64::from(MAX_PATH) {
                        payload = payload.wrapping_add(offset(filepart_length));
                    }
                    cgroup_node = core_ptr(cgroup_node, KN_PARENT);
                }
                payload
            }

            fn get_inode_from_kernfs(node: *const u8) -> u64 {
                core_read(node, KN_ID, 8)
            }

            $($inline)*
            fn populate_cgroup_info(
                env: &Env,
                cgroup_data: *mut u8,
                task: *const u8,
                payload: *mut u8,
            ) -> *mut u8 {
                let mut payload = payload;
                let mut root_kernfs = core_ptr(
                    core_ptr(
                        core_ptr(
                            core_ptr(core_ptr(task, TASK_NSPROXY), field!(Nsproxy, cgroup_ns)),
                            field!(CgroupNamespace, root_cset),
                        ),
                        field!(CssSet, dfl_cgrp),
                    ),
                    field!(Cgroup, kn),
                );
                let mut proc_kernfs =
                    core_ptr(core_ptr(core_ptr(task, TASK_CGROUPS), field!(CssSet, dfl_cgrp)), field!(Cgroup, kn));
                if load8(env.bpf_config.as_ptr(), 46) != 0 && env.config_cgroup_pids {
                    let cgrp_id: i32 = 11;
                    for i in 0..15_usize {
                        let subsys = core_ptr(core_ptr(task, TASK_CGROUPS), field!(CssSet, subsys) + 8 * i);
                        if !subsys.is_null() {
                            let subsys_id =
                                low32(core_read(core_ptr(subsys, field!(CgroupSubsysState, ss)), field!(CgroupSubsys, id), 4)).cast_signed();
                            if subsys_id == cgrp_id {
                                proc_kernfs = core_ptr(core_ptr(subsys, field!(CgroupSubsysState, cgroup)), field!(Cgroup, kn));
                                root_kernfs = core_ptr(
                                    core_ptr(
                                        core_ptr(core_ptr(subsys, field!(CgroupSubsysState, ss)), field!(CgroupSubsys, root)),
                                        field!(CgroupRoot, kf_root),
                                    ),
                                    field!(KernfsRoot, kn),
                                );
                                break;
                            }
                        }
                    }
                }
                store64(cgroup_data, 0, get_inode_from_kernfs(root_kernfs));
                store64(cgroup_data, 8, get_inode_from_kernfs(proc_kernfs));
                store64(cgroup_data, 16, core_read(core_ptr(root_kernfs, KN_IATTR), field!(KernfsIattrs, ia_mtime.tv_nsec), 8));
                store64(cgroup_data, 24, core_read(core_ptr(proc_kernfs, KN_IATTR), field!(KernfsIattrs, ia_mtime.tv_nsec), 8));
                store16(cgroup_data, 32, 0);
                store16(cgroup_data, 34, 0);
                store16(cgroup_data, 36, 0);
                let cgroup_root_length =
                    read_str(payload, MAX_PATH, core_ptr(root_kernfs, KN_NAME));
                if cgroup_root_length <= u64::from(MAX_PATH) {
                    store16(cgroup_data, 32, cgroup_root_length);
                    payload = payload.wrapping_add(offset(cgroup_root_length));
                }
                let cgroup_proc_length =
                    read_str(payload, MAX_PATH, core_ptr(proc_kernfs, KN_NAME));
                if cgroup_proc_length <= u64::from(MAX_PATH) {
                    store16(cgroup_data, 34, cgroup_proc_length);
                    payload = payload.wrapping_add(offset(cgroup_proc_length));
                }
                if load8(env.bpf_config.as_ptr(), 0) != 0 {
                    store32(cgroup_data, 40, (-1_i64).cast_unsigned());
                    let payload_end_pos = read_full_cgroup_path(
                        proc_kernfs,
                        root_kernfs,
                        payload,
                        cgroup_data.wrapping_add(40),
                    );
                    store16(
                        cgroup_data,
                        36,
                        address(payload_end_pos).wrapping_sub(address(payload)),
                    );
                    payload = payload_end_pos;
                }
                payload
            }

            $($inline)*
            fn populate_var_metadata(
                metadata: *mut u8,
                task: *const u8,
                pid: u32,
                payload: *mut u8,
            ) -> *mut u8 {
                let mut payload = payload;
                let uid_gid = bpf_get_current_uid_gid();
                store32(metadata, 12, uid_gid);
                store32(metadata, 16, uid_gid >> 32);
                store32(metadata, 4, u64::from(pid));
                store32(metadata, 8, core_read(task, TASK_SELF_EXEC_ID, 8));
                store64(metadata, 24, core_read(task, TASK_START_TIME, 8));
                store8(metadata, 56, 0);
                let comm_length =
                    read_str(payload, TASK_COMM_LEN, task.wrapping_add(TASK_COMM));
                if comm_length <= u64::from(TASK_COMM_LEN) {
                    store8(metadata, 56, comm_length);
                    payload = payload.wrapping_add(offset(comm_length));
                }
                payload
            }

            $($inline)*
            fn get_var_kill_data(env: &Env, spid: i32, tpid: i32, sig: i32) -> *mut u8 {
                let zero: i32 = 0;
                let kill_data =
                    bpf_map_lookup_elem(&raw const DATA_HEAP, (&raw const zero).cast());
                if kill_data.is_null() {
                    return ptr::null_mut();
                }
                let task: *const u8 =
                    ptr::with_exposed_provenance(offset(bpf_get_current_task()));
                let payload = populate_var_metadata(
                    kill_data,
                    task,
                    spid.cast_unsigned(),
                    kill_data.wrapping_add(210),
                );
                let payload =
                    populate_cgroup_info(env, kill_data.wrapping_add(64), task, payload);
                let payload_length = address(payload)
                    .wrapping_sub(address(kill_data.wrapping_add(210)));
                store64(kill_data, 2872, payload_length);
                populate_ancestors(task, kill_data.wrapping_add(112));
                store32(kill_data, 0, 3);
                store32(kill_data, 184, u64::from(tpid.cast_unsigned()));
                store32(kill_data, 188, u64::from(sig.cast_unsigned()));
                store32(kill_data, 192, 1);
                store64(kill_data, 200, bpf_ktime_get_ns());
                kill_data
            }

            $($inline)*
            fn trace_var_sys_kill(env: &Env, tpid: i32, sig: i32) -> i32 {
                if load64(env.bpf_config.as_ptr(), 24)
                    & 1_u64.wrapping_shl(sig.cast_unsigned())
                    == 0
                {
                    return 0;
                }
                let spid = get_userspace_pid(env);
                let mut arr_struct =
                    bpf_map_lookup_elem(&raw const VAR_TPID_TO_DATA, (&raw const tpid).cast());
                if arr_struct.is_null() {
                    let kill_data =
                        get_var_kill_data(env, spid.cast_signed(), tpid, sig);
                    let zero: i32 = 0;
                    if kill_data.is_null() {
                        return 0;
                    }
                    arr_struct =
                        bpf_map_lookup_elem(&raw const DATA_HEAP, (&raw const zero).cast());
                    if arr_struct.is_null() {
                        return 0;
                    }
                    bpf_probe_read_kernel(arr_struct, 2880, kill_data);
                } else {
                    let index = get_var_spid_index(arr_struct, spid.cast_signed());
                    if index == -1 {
                        let kill_data =
                            get_var_kill_data(env, spid.cast_signed(), tpid, sig);
                        if kill_data.is_null() {
                            return 0;
                        }
                        for i in 0..8_usize {
                            let entry = arr_struct.wrapping_add(i * KILL_SIZE);
                            if load32(entry, 4) == 0 {
                                bpf_probe_read_kernel(entry, 2880, kill_data);
                                bpf_map_update_elem(
                                    &raw const VAR_TPID_TO_DATA,
                                    (&raw const tpid).cast(),
                                    arr_struct,
                                    0,
                                );
                                return 0;
                            }
                        }
                        return 0;
                    }
                    let entry = arr_struct.wrapping_add(
                        offset(i64::from(index).cast_unsigned()).wrapping_mul(KILL_SIZE),
                    );
                    let kill_data = entry;
                    let delta_sec =
                        bpf_ktime_get_ns().wrapping_sub(load64(kill_data, 200)) / 1000000000;
                    if delta_sec < load32(env.bpf_config.as_ptr(), 40) {
                        store32(
                            kill_data,
                            192,
                            u64::from(low32(load32(kill_data, 192)).wrapping_add(1)),
                        );
                        store64(kill_data, 200, bpf_ktime_get_ns());
                        bpf_probe_read_kernel(entry, 2880, kill_data);
                    } else {
                        let kill_data =
                            get_var_kill_data(env, spid.cast_signed(), tpid, sig);
                        if kill_data.is_null() {
                            return 0;
                        }
                        bpf_probe_read_kernel(entry, 2880, kill_data);
                    }
                }
                bpf_map_update_elem(
                    &raw const VAR_TPID_TO_DATA,
                    (&raw const tpid).cast(),
                    arr_struct,
                    0,
                );
                0
            }

            $($inline)*
            fn bpf_stats_enter(ctx: &mut StatsCtx, func_id: i32) {
                let func_id_key = func_id;
                ctx.start_time_ns = bpf_ktime_get_ns();
                ctx.bpf_func_stats_data_val = bpf_map_lookup_elem(
                    &raw const BPF_FUNC_STATS,
                    (&raw const func_id_key).cast(),
                );
                if !ctx.bpf_func_stats_data_val.is_null() {
                    let val = ctx.bpf_func_stats_data_val;
                    store64(val, 8, load64(val, 8).wrapping_add(1));
                }
            }

            $($inline)*
            fn bpf_stats_exit(ctx: &StatsCtx) {
                if !ctx.bpf_func_stats_data_val.is_null() {
                    let val = ctx.bpf_func_stats_data_val;
                    store64(
                        val,
                        0,
                        load64(val, 0).wrapping_add(
                            bpf_ktime_get_ns().wrapping_sub(ctx.start_time_ns),
                        ),
                    );
                }
            }

            $($inline)*
            fn bpf_stats_pre_submit_var_perf_event(ctx: &StatsCtx, meta: *mut u8) {
                if !ctx.bpf_func_stats_data_val.is_null() {
                    let val = ctx.bpf_func_stats_data_val;
                    store64(val, 16, load64(val, 16).wrapping_add(1));
                    store64(meta, 40, load64(val, 16));
                }
                store64(meta, 48, ctx.start_time_ns);
                store32(meta, 32, bpf_get_smp_processor_id());
            }

            $($inline)*
            fn read_absolute_file_path_from_dentry(
                filp_dentry: *const u8,
                payload: *mut u8,
            ) -> u64 {
                let mut length: u64 = 0;
                let mut payload = payload;
                let mut filp_dentry = filp_dentry;
                for _i in 0..32 {
                    let filepart_length =
                        read_str(payload, MAX_PATH, core_ptr(filp_dentry, DENTRY_NAME));
                    if filepart_length > u64::from(MAX_PATH) {
                        break;
                    }
                    payload = payload.wrapping_add(offset(filepart_length));
                    length = length.wrapping_add(filepart_length);
                    let parent_dentry = core_ptr(filp_dentry, DENTRY_PARENT);
                    if filp_dentry == parent_dentry {
                        break;
                    }
                    filp_dentry = parent_dentry;
                }
                length
            }

            $($inline)*
            fn is_ancestor_in_allowed_inodes(filp_dentry: *const u8) -> bool {
                let mut filp_dentry = filp_dentry;
                for _i in 0..32 {
                    let dir_ino =
                        core_read(core_ptr(filp_dentry, DENTRY_INODE), INODE_INO, 8);
                    let allowed_dir = bpf_map_lookup_elem(
                        &raw const ALLOWED_DIRECTORY_INODES,
                        (&raw const dir_ino).cast(),
                    );
                    if !allowed_dir.is_null() {
                        return true;
                    }
                    let parent_dentry = core_ptr(filp_dentry, DENTRY_PARENT);
                    if filp_dentry == parent_dentry {
                        break;
                    }
                    filp_dentry = parent_dentry;
                }
                false
            }

            $($inline)*
            fn is_dentry_allowed_for_filemod(
                file_dentry: *const u8,
                device_id: &mut u32,
                file_ino: &mut u64,
            ) -> bool {
                let dev_id = low32(core_read(core_ptr(file_dentry, DENTRY_SB), field!(SuperBlock, s_dev), 4));
                *device_id = dev_id;
                let allowed_device =
                    bpf_map_lookup_elem(&raw const ALLOWED_DEVICES, (&raw const dev_id).cast());
                if allowed_device.is_null() {
                    return false;
                }
                let ino = core_read(core_ptr(file_dentry, DENTRY_INODE), INODE_INO, 8);
                *file_ino = ino;
                let allowed_file =
                    bpf_map_lookup_elem(&raw const ALLOWED_FILE_INODES, (&raw const ino).cast());
                if allowed_file.is_null()
                    && !is_ancestor_in_allowed_inodes(
                        core_ptr(file_dentry, DENTRY_PARENT),
                    )
                {
                    return false;
                }
                true
            }

            #[inline(always)]
            fn data_len(payload: *const u8, data: *const u8, size: u64) -> u64 {
                let data_len = address(payload).wrapping_sub(address(data));
                if data_len > size { size } else { data_len }
            }

            #[inline(never)]
            fn kprobe__proc_sys_write(context: &PtRegs<BPF_PROG_TYPE_KPROBE>, env: &Env) -> u64 {
                let ctx = core::ptr::from_ref(context).cast::<u8>();
                let filp: *const u8 = ptr::with_exposed_provenance(offset(load64(ctx, 112)));
                let buf: *const u8 = ptr::with_exposed_provenance(offset(load64(ctx, 104)));
                let mut stats_ctx = StatsCtx {
                    start_time_ns: 0,
                    bpf_func_stats_data_val: ptr::null_mut(),
                };
                bpf_stats_enter(&mut stats_ctx, 0);
                'out: {
                    let pid = get_userspace_pid(env);
                    let zero: i32 = 0;
                    let sysctl_data =
                        bpf_map_lookup_elem(&raw const DATA_HEAP, (&raw const zero).cast());
                    if sysctl_data.is_null() {
                        break 'out;
                    }
                    let task: *const u8 =
                        ptr::with_exposed_provenance(offset(bpf_get_current_task()));
                    store32(sysctl_data, 0, 4);
                    let payload = populate_var_metadata(
                        sysctl_data,
                        task,
                        pid,
                        sysctl_data.wrapping_add(188),
                    );
                    let mut payload = populate_cgroup_info(
                        env,
                        sysctl_data.wrapping_add(64),
                        task,
                        payload,
                    );
                    populate_ancestors(task, sysctl_data.wrapping_add(112));
                    store8(sysctl_data, 184, 0);
                    store16(sysctl_data, 186, 0);
                    let sysctl_val_length = read_str(payload, CTL_MAXNAME, buf);
                    if sysctl_val_length <= u64::from(CTL_MAXNAME) {
                        store8(sysctl_data, 184, sysctl_val_length);
                        payload = payload.wrapping_add(offset(sysctl_val_length));
                    }
                    let sysctl_path_length = read_str(
                        payload,
                        MAX_PATH,
                        core_ptr(core_ptr(filp, field!(File, f_path.dentry)), DENTRY_NAME),
                    );
                    if sysctl_path_length <= u64::from(MAX_PATH) {
                        store16(sysctl_data, 186, sysctl_path_length);
                        payload = payload.wrapping_add(offset(sysctl_path_length));
                    }
                    bpf_stats_pre_submit_var_perf_event(&stats_ctx, sysctl_data);
                    let data_len = data_len(payload, sysctl_data, 3032);
                    bpf_perf_event_output(
                        ctx,
                        &raw const EVENTS,
                        BPF_F_CURRENT_CPU,
                        sysctl_data,
                        data_len,
                    );
                }
                bpf_stats_exit(&stats_ctx);
                0
            }

            #[inline(never)]
            fn tracepoint__syscalls__sys_enter_kill(context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>, env: &Env) -> u64 {
                let ctx = ptr::from_ref(context).cast::<u8>();
                let mut stats_ctx = StatsCtx {
                    start_time_ns: 0,
                    bpf_func_stats_data_val: ptr::null_mut(),
                };
                bpf_stats_enter(&mut stats_ctx, 3);
                let pid = low32(load64(ctx, 16)).cast_signed();
                let sig = low32(load64(ctx, 24)).cast_signed();
                let ret = trace_var_sys_kill(env, pid, sig);
                bpf_stats_exit(&stats_ctx);
                u64::from(ret.cast_unsigned())
            }

            #[inline(never)]
            fn raw_tracepoint__sched_process_exit(context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_RAW_TRACEPOINT>, env: &Env) -> u64 {
                let context = core::ptr::from_ref(context).cast::<u8>();
                let zero: i32 = 0;
                let mut stats_ctx = StatsCtx {
                    start_time_ns: 0,
                    bpf_func_stats_data_val: ptr::null_mut(),
                };
                bpf_stats_enter(&mut stats_ctx, 2);
                'out: {
                    let tpid = get_userspace_pid(env);
                    let arr_struct =
                        bpf_map_lookup_elem(&raw const VAR_TPID_TO_DATA, (&raw const tpid).cast());
                    let kill_data =
                        bpf_map_lookup_elem(&raw const DATA_HEAP, (&raw const zero).cast());
                    if arr_struct.is_null() || kill_data.is_null() {
                        break 'out;
                    }
                    let task: *const u8 =
                        ptr::with_exposed_provenance(offset(bpf_get_current_task()));
                    let proc_kernfs =
                        core_ptr(core_ptr(core_ptr(task, TASK_CGROUPS), field!(CssSet, dfl_cgrp)), field!(Cgroup, kn));
                    for i in 0..8_usize {
                        let past_kill_data = arr_struct.wrapping_add(i * KILL_SIZE);
                        if !past_kill_data.is_null()
                            && low32(load32(past_kill_data, 184)).cast_signed()
                                == tpid.cast_signed()
                        {
                            bpf_probe_read_kernel(kill_data, 2880, past_kill_data);
                            let mut payload = kill_data.wrapping_add(210);
                            let off = load64(kill_data, 2872);
                            if off >= 16 + MAX_CGROUP_PAYLOAD_LEN {
                                return 0;
                            }
                            payload = payload.wrapping_add(offset(off));
                            store8(kill_data, 208, 0);
                            store8(kill_data, 209, 0);
                            let comm_length = read_str(
                                payload,
                                TASK_COMM_LEN,
                                task.wrapping_add(TASK_COMM),
                            );
                            if comm_length <= u64::from(TASK_COMM_LEN) {
                                store8(kill_data, 208, comm_length);
                                payload = payload.wrapping_add(offset(comm_length));
                            }
                            let cgroup_proc_length = read_str(
                                payload,
                                KILL_TARGET_LEN,
                                core_ptr(proc_kernfs, KN_NAME),
                            );
                            if cgroup_proc_length <= u64::from(KILL_TARGET_LEN) {
                                store8(kill_data, 209, cgroup_proc_length);
                                payload = payload.wrapping_add(offset(cgroup_proc_length));
                            }
                            bpf_stats_pre_submit_var_perf_event(&stats_ctx, kill_data);
                            let data_len = data_len(payload, kill_data, 2880);
                            bpf_perf_event_output(
                                context,
                                &raw const EVENTS,
                                BPF_F_CURRENT_CPU,
                                kill_data,
                                data_len,
                            );
                        }
                    }
                    bpf_map_delete_elem(&raw const VAR_TPID_TO_DATA, (&raw const tpid).cast());
                }
                bpf_stats_exit(&stats_ctx);
                0
            }

            #[inline(never)]
            fn raw_tracepoint__sched_process_exec(context: &BpfRawTracepointArgs<3, BPF_PROG_TYPE_RAW_TRACEPOINT>, env: &Env) -> u64 {
                let ctx = core::ptr::from_ref(context).cast::<u8>();
                let mut stats_ctx = StatsCtx {
                    start_time_ns: 0,
                    bpf_func_stats_data_val: ptr::null_mut(),
                };
                bpf_stats_enter(&mut stats_ctx, 1);
                'out: {
                    let bprm: *const u8 =
                        ptr::with_exposed_provenance(offset(load64(ctx, 16)));
                    let inode =
                        core_read(
                            core_ptr(core_ptr(bprm, field!(LinuxBinprm, file)), field!(File, f_inode)),
                            INODE_INO,
                            8,
                        );
                    let should_filter_binprm = bpf_map_lookup_elem(
                        &raw const DISALLOWED_EXEC_INODES,
                        (&raw const inode).cast(),
                    );
                    if !should_filter_binprm.is_null() {
                        break 'out;
                    }
                    let zero: i32 = 0;
                    let proc_exec_data =
                        bpf_map_lookup_elem(&raw const DATA_HEAP, (&raw const zero).cast());
                    if proc_exec_data.is_null() {
                        break 'out;
                    }
                    let inode_filter = load64(env.bpf_config.as_ptr(), 32);
                    if inode_filter != 0 && inode != load64(env.bpf_config.as_ptr(), 32) {
                        return 0;
                    }
                    let pid = get_userspace_pid(env);
                    let task: *const u8 =
                        ptr::with_exposed_provenance(offset(bpf_get_current_task()));
                    store32(proc_exec_data, 0, 1);
                    store16(proc_exec_data, 136, 0);
                    store16(proc_exec_data, 138, 0);
                    store16(proc_exec_data, 140, 0);
                    let payload = populate_var_metadata(
                        proc_exec_data,
                        task,
                        pid,
                        proc_exec_data.wrapping_add(142),
                    );
                    let mut payload = populate_cgroup_info(
                        env,
                        proc_exec_data.wrapping_add(64),
                        task,
                        payload,
                    );
                    let parent_task = core_ptr(task, TASK_REAL_PARENT);
                    store32(proc_exec_data, 112, core_read(parent_task, TASK_TGID, 4));
                    store32(
                        proc_exec_data,
                        120,
                        core_read(core_ptr(parent_task, TASK_REAL_CRED), field!(Cred, uid), 4),
                    );
                    store32(
                        proc_exec_data,
                        116,
                        core_read(parent_task, TASK_SELF_EXEC_ID, 8),
                    );
                    store64(
                        proc_exec_data,
                        128,
                        core_read(parent_task, TASK_START_TIME, 8),
                    );
                    let filename = core_ptr(bprm, field!(LinuxBinprm, filename));
                    let bin_path_length = read_str(payload, MAX_FILENAME_LEN, filename);
                    if bin_path_length <= u64::from(MAX_FILENAME_LEN) {
                        store16(proc_exec_data, 136, bin_path_length);
                        payload = payload.wrapping_add(offset(bin_path_length));
                    }
                    let mm = core_ptr(task, TASK_MM);
                    let arg_start = core_read(mm, field!(MmStruct, arg_start), 8);
                    let arg_end = core_read(mm, field!(MmStruct, arg_end), 8);
                    let cmdline_length = low32(probe_read_lim(
                        payload,
                        ptr::with_exposed_provenance(offset(arg_start)),
                        arg_end.wrapping_sub(arg_start),
                        MAX_ARGS_LEN,
                    ));
                    if u64::from(cmdline_length) <= MAX_ARGS_LEN {
                        store16(proc_exec_data, 138, u64::from(cmdline_length));
                        payload = payload.wrapping_add(offset(u64::from(cmdline_length)));
                    }
                    if load8(env.bpf_config.as_ptr(), 45) != 0 {
                        let mm = core_ptr(task, TASK_MM);
                        let env_start = core_read(mm, field!(MmStruct, env_start), 8);
                        let env_end = core_read(mm, field!(MmStruct, env_end), 8);
                        let env_len = probe_read_lim(
                            payload,
                            ptr::with_exposed_provenance(offset(env_start)),
                            env_end.wrapping_sub(env_start),
                            MAX_ENVIRON_LEN,
                        );
                        if u64::from(cmdline_length) <= MAX_ENVIRON_LEN {
                            store16(proc_exec_data, 140, env_len);
                            payload = payload.wrapping_add(offset(env_len));
                        }
                    }
                    bpf_stats_pre_submit_var_perf_event(&stats_ctx, proc_exec_data);
                    let data_len = data_len(payload, proc_exec_data, 15520);
                    bpf_perf_event_output(
                        ctx,
                        &raw const EVENTS,
                        BPF_F_CURRENT_CPU,
                        proc_exec_data,
                        data_len,
                    );
                }
                bpf_stats_exit(&stats_ctx);
                0
            }

            #[inline(always)]
            fn filemod_head(
                filemod_data: *mut u8,
                fmod_type: u32,
                dst_flags: u32,
                src_inode: u64,
                dst_inode: u64,
                src_device_id: u32,
                dst_device_id: u32,
            ) {
                store32(filemod_data, 0, 5);
                store32(filemod_data, 112, u64::from(fmod_type));
                store32(filemod_data, 116, u64::from(dst_flags));
                store64(filemod_data, 128, src_inode);
                store64(filemod_data, 136, dst_inode);
                store32(filemod_data, 120, u64::from(src_device_id));
                store32(filemod_data, 124, u64::from(dst_device_id));
                store16(filemod_data, 144, 0);
                store16(filemod_data, 146, 0);
            }

            #[inline(never)]
            fn kprobe_ret__do_file_open(context: &PtRegs<BPF_PROG_TYPE_KPROBE>, env: &Env) -> u64 {
                let ctx = core::ptr::from_ref(context).cast::<u8>();
                let mut stats_ctx = StatsCtx {
                    start_time_ns: 0,
                    bpf_func_stats_data_val: ptr::null_mut(),
                };
                bpf_stats_enter(&mut stats_ctx, 4);
                'out: {
                    let filp = core_ptr(ctx, field!(PtRegs, ax));
                    if filp.is_null() || is_err(filp) {
                        break 'out;
                    }
                    let flags = low32(core_read(filp, field!(File, f_flags), 4));
                    if flags & (O_RDWR | O_WRONLY) == 0 {
                        break 'out;
                    }
                    if flags & O_TMPFILE > 0 {
                        break 'out;
                    }
                    let file_inode = core_ptr(filp, field!(File, f_inode));
                    let mode = low16(core_read(file_inode, field!(Inode, i_mode), 2));
                    if s_is(mode, 0o040000)
                        || s_is(mode, 0o020000)
                        || s_is(mode, 0o060000)
                        || s_is(mode, 0o010000)
                        || s_is(mode, 0o140000)
                    {
                        break 'out;
                    }
                    let filp_dentry = core_ptr(filp, field!(File, f_path.dentry));
                    let mut device_id: u32 = 0;
                    let mut file_ino: u64 = 0;
                    if !is_dentry_allowed_for_filemod(
                        filp_dentry,
                        &mut device_id,
                        &mut file_ino,
                    ) {
                        break 'out;
                    }
                    let zero: i32 = 0;
                    let filemod_data =
                        bpf_map_lookup_elem(&raw const DATA_HEAP, (&raw const zero).cast());
                    if filemod_data.is_null() {
                        break 'out;
                    }
                    let pid = get_userspace_pid(env);
                    let task: *const u8 =
                        ptr::with_exposed_provenance(offset(bpf_get_current_task()));
                    filemod_head(filemod_data, 0, flags, 0, file_ino, 0, device_id);
                    let payload = populate_var_metadata(
                        filemod_data,
                        task,
                        pid,
                        filemod_data.wrapping_add(148),
                    );
                    let mut payload = populate_cgroup_info(
                        env,
                        filemod_data.wrapping_add(64),
                        task,
                        payload,
                    );
                    let len = read_absolute_file_path_from_dentry(filp_dentry, payload);
                    if len <= MAX_FILEPATH_LENGTH {
                        payload = payload.wrapping_add(offset(len));
                        store16(filemod_data, 146, len);
                    }
                    bpf_stats_pre_submit_var_perf_event(&stats_ctx, filemod_data);
                    let data_len = data_len(payload, filemod_data, 19112);
                    bpf_perf_event_output(
                        ctx,
                        &raw const EVENTS,
                        BPF_F_CURRENT_CPU,
                        filemod_data,
                        data_len,
                    );
                }
                bpf_stats_exit(&stats_ctx);
                0
            }

            #[inline(never)]
            fn kprobe__vfs_link(context: &PtRegs<BPF_PROG_TYPE_KPROBE>, env: &Env) -> u64 {
                let ctx = core::ptr::from_ref(context).cast::<u8>();
                let old_dentry: *const u8 =
                    ptr::with_exposed_provenance(offset(load64(ctx, 112)));
                let new_dentry: *const u8 =
                    ptr::with_exposed_provenance(offset(load64(ctx, 88)));
                let mut stats_ctx = StatsCtx {
                    start_time_ns: 0,
                    bpf_func_stats_data_val: ptr::null_mut(),
                };
                bpf_stats_enter(&mut stats_ctx, 6);
                'out: {
                    let mut src_device_id: u32 = 0;
                    let mut src_file_ino: u64 = 0;
                    let mut dst_device_id: u32 = 0;
                    let mut dst_file_ino: u64 = 0;
                    if !is_dentry_allowed_for_filemod(
                        old_dentry,
                        &mut src_device_id,
                        &mut src_file_ino,
                    ) && !is_dentry_allowed_for_filemod(
                        new_dentry,
                        &mut dst_device_id,
                        &mut dst_file_ino,
                    ) {
                        break 'out;
                    }
                    let zero: i32 = 0;
                    let filemod_data =
                        bpf_map_lookup_elem(&raw const DATA_HEAP, (&raw const zero).cast());
                    if filemod_data.is_null() {
                        break 'out;
                    }
                    let pid = get_userspace_pid(env);
                    let task: *const u8 =
                        ptr::with_exposed_provenance(offset(bpf_get_current_task()));
                    filemod_head(
                        filemod_data,
                        1,
                        0,
                        src_file_ino,
                        dst_file_ino,
                        src_device_id,
                        dst_device_id,
                    );
                    let payload = populate_var_metadata(
                        filemod_data,
                        task,
                        pid,
                        filemod_data.wrapping_add(148),
                    );
                    let mut payload = populate_cgroup_info(
                        env,
                        filemod_data.wrapping_add(64),
                        task,
                        payload,
                    );
                    let len = read_absolute_file_path_from_dentry(old_dentry, payload);
                    if len <= MAX_FILEPATH_LENGTH {
                        payload = payload.wrapping_add(offset(len));
                        store16(filemod_data, 144, len);
                    }
                    let len = read_absolute_file_path_from_dentry(new_dentry, payload);
                    if len <= MAX_FILEPATH_LENGTH {
                        payload = payload.wrapping_add(offset(len));
                        store16(filemod_data, 146, len);
                    }
                    bpf_stats_pre_submit_var_perf_event(&stats_ctx, filemod_data);
                    let data_len = data_len(payload, filemod_data, 19112);
                    bpf_perf_event_output(
                        ctx,
                        &raw const EVENTS,
                        BPF_F_CURRENT_CPU,
                        filemod_data,
                        data_len,
                    );
                }
                bpf_stats_exit(&stats_ctx);
                0
            }

            #[inline(never)]
            fn kprobe__vfs_symlink(context: &PtRegs<BPF_PROG_TYPE_KPROBE>, env: &Env) -> u64 {
                let ctx = core::ptr::from_ref(context).cast::<u8>();
                let dentry: *const u8 =
                    ptr::with_exposed_provenance(offset(load64(ctx, 104)));
                let oldname: *const u8 =
                    ptr::with_exposed_provenance(offset(load64(ctx, 96)));
                let mut stats_ctx = StatsCtx {
                    start_time_ns: 0,
                    bpf_func_stats_data_val: ptr::null_mut(),
                };
                bpf_stats_enter(&mut stats_ctx, 7);
                'out: {
                    let mut dst_device_id: u32 = 0;
                    let mut dst_file_ino: u64 = 0;
                    if !is_dentry_allowed_for_filemod(
                        dentry,
                        &mut dst_device_id,
                        &mut dst_file_ino,
                    ) {
                        break 'out;
                    }
                    let zero: i32 = 0;
                    let filemod_data =
                        bpf_map_lookup_elem(&raw const DATA_HEAP, (&raw const zero).cast());
                    if filemod_data.is_null() {
                        break 'out;
                    }
                    let pid = get_userspace_pid(env);
                    let task: *const u8 =
                        ptr::with_exposed_provenance(offset(bpf_get_current_task()));
                    filemod_head(filemod_data, 2, 0, 0, dst_file_ino, 0, dst_device_id);
                    let payload = populate_var_metadata(
                        filemod_data,
                        task,
                        pid,
                        filemod_data.wrapping_add(148),
                    );
                    let mut payload = populate_cgroup_info(
                        env,
                        filemod_data.wrapping_add(64),
                        task,
                        payload,
                    );
                    let len = read_str(payload, 32 * 256, oldname);
                    if len <= MAX_FILEPATH_LENGTH {
                        payload = payload.wrapping_add(offset(len));
                        store16(filemod_data, 144, len);
                    }
                    let len = read_absolute_file_path_from_dentry(dentry, payload);
                    if len <= MAX_FILEPATH_LENGTH {
                        payload = payload.wrapping_add(offset(len));
                        store16(filemod_data, 146, len);
                    }
                    bpf_stats_pre_submit_var_perf_event(&stats_ctx, filemod_data);
                    let data_len = data_len(payload, filemod_data, 19112);
                    bpf_perf_event_output(
                        ctx,
                        &raw const EVENTS,
                        BPF_F_CURRENT_CPU,
                        filemod_data,
                        data_len,
                    );
                }
                bpf_stats_exit(&stats_ctx);
                0
            }

            #[inline(never)]
            fn raw_tracepoint__sched_process_fork(context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>) -> u64 {
                let ctx = core::ptr::from_ref(context).cast::<u8>();
                let mut stats_ctx = StatsCtx {
                    start_time_ns: 0,
                    bpf_func_stats_data_val: ptr::null_mut(),
                };
                bpf_stats_enter(&mut stats_ctx, 5);
                'out: {
                    let zero: i32 = 0;
                    let fork_data =
                        bpf_map_lookup_elem(&raw const DATA_HEAP, (&raw const zero).cast());
                    if fork_data.is_null() {
                        break 'out;
                    }
                    let parent: *const u8 =
                        ptr::with_exposed_provenance(offset(load64(ctx, 0)));
                    let child: *const u8 =
                        ptr::with_exposed_provenance(offset(load64(ctx, 8)));
                    store32(fork_data, 0, 2);
                    let payload = populate_var_metadata(
                        fork_data,
                        child,
                        low32(core_read(child, TASK_PID, 4)),
                        fork_data.wrapping_add(80),
                    );
                    store32(fork_data, 64, core_read(parent, TASK_PID, 4));
                    store32(fork_data, 68, core_read(parent, TASK_SELF_EXEC_ID, 8));
                    store64(fork_data, 72, core_read(parent, TASK_START_TIME, 8));
                    bpf_stats_pre_submit_var_perf_event(&stats_ctx, fork_data);
                    let data_len = data_len(payload, fork_data, 96);
                    bpf_perf_event_output(
                        ctx,
                        &raw const EVENTS,
                        BPF_F_CURRENT_CPU,
                        fork_data,
                        data_len,
                    );
                }
                bpf_stats_exit(&stats_ctx);
                0
            }

            holds!(kprobe__proc_sys_write, tracepoint__syscalls__sys_enter_kill, raw_tracepoint__sched_process_exit, raw_tracepoint__sched_process_exec, kprobe_ret__do_file_open, kprobe__vfs_link, kprobe__vfs_symlink, raw_tracepoint__sched_process_fork => [LinuxSafe, XDP]);
        };
    }

    // `progs/profiler1.c`: `INLINE` is `__always_inline`.
    profiler!(#[inline(always)]);
    // `progs/profiler2.c`: `INLINE` is empty.
    profiler!();
    // `progs/profiler3.c`: `INLINE` is `__noinline`.
    profiler!(#[inline(never)]);
};
