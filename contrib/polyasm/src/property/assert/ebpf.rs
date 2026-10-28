//! The static checks of the eBPF checkers, each read as one Always
//! condition.
//!
//! Two checkers decide whether an eBPF program loads. The uBPF validator
//! (`vm/ubpf_vm.c`, `validate`) admits a program into the user-space
//! machine, and the Linux kernel verifier (`kernel/bpf/verifier.c`) admits a
//! program into the kernel. The eBPF lane reads the uBPF validator, and the
//! Kernel Safe and Express Data Path lanes read the kernel verifier.
//!
//! [`checkers`] holds the limits and the instruction set the two checkers
//! share. Every other submodule carries one family of checks, gathered from
//! every file of the kernel selftests that checks it
//! (`tools/testing/selftests/bpf`: the `progs/verifier_*.c` programs, the
//! `verifier/*.c` arrays of `test_verifier.c`, the range edges of
//! `prog_tests/reg_bounds.c` and every other `progs/*.c` program that states
//! its verdict), each program rewritten as the Rust body that spells the
//! same program, under the name the kernel gives it. Each body takes the
//! verdict the kernel gives the program: the holding sense for a program the
//! kernel loads and the contrary sense for a program the kernel ends with an
//! error. The crate compiles exactly where every verdict of the analysis
//! agrees with the kernel, so a compiled crate states that the Always
//! conditions of the Kernel Safe and Express Data Path lanes decide each of
//! these programs the way the kernel verifier decides it.
//!
//! The Kernel Safe and Express Data Path lanes hold a program the kernel
//! loads for every loader. A test that states a separate verdict for an
//! unprivileged loader (`__failure_unpriv`, `__success_unpriv`) holds where
//! both verdicts load the program and breaks where either ends it.
//!
//! A test program reads as Rust in one fixed way:
//!
//! - A scalar register is an integer of its width. A 64-bit operation reads
//!   `u64` or `i64`, and a 32-bit operation (the `w` registers) reads `u32` or
//!   `i32`, which `u64::from` zero-extends into the full register the way the
//!   `w` operations do. Every operation wraps the way the instruction wraps
//!   (`wrapping_add`, `wrapping_sub`, `wrapping_mul`).
//! - An unknown scalar (`bpf_get_prandom_u32`, a field of the context the
//!   program reads) is an argument of the body.
//! - A map value of `N` bytes is an array the caller lends (`&[u8; N]`), and
//!   the null check after `bpf_map_lookup_elem` is the `Some` check of an
//!   `Option` of that reference. A load from the value is a read of an element.
//! - A stack slot (`r10 - off`) is a local of the frame.
//! - The packet of an XDP or TC program is the slice the caller passes
//!   (`&[u8]`), and a comparison with `data_end` is a comparison with its
//!   length.
//! - Pointer arithmetic (`r0 += r1`) is `wrapping_add` or `wrapping_sub` on a
//!   raw pointer into the region, and an access through the pointer reads or
//!   writes its pointee. An access through an index of an array is the same
//!   access: Rust checks the index before the access, and the analysis holds
//!   the check exactly where the verifier proves the access in range.
//! - An instruction every checker ends wherever it stands (a write of the frame
//!   pointer, `r10 = 0`) is a call of [`ended`], a foreign function every eBPF
//!   lane ends: such a test asks whether the analysis reaches that instruction.
//! - `exit` returns `r0`.
//! - A `w` read of a full register keeps its low 32 bits ([`low32`]), and a
//!   narrow read keeps its low 16 or 8 bits ([`low16`], [`low8`]). A signed
//!   comparison or a signed operation reads the register through `cast_signed`,
//!   and its result returns through `cast_unsigned`.
//! - A sign extension (`(s8)`, `(s16)`, `(s32)`, the `movsx` and `ldsx`
//!   instructions) widens the signed narrow value through `From`, and a load of
//!   `N` bytes from a frame slot reads the low `N` bytes of the slot, the way
//!   the little-endian kernel reads them.
//! - A shift by an immediate reads `<<` or `>>` with that immediate, a shift by
//!   a register reads `wrapping_shl` or `wrapping_shr`, and an arithmetic shift
//!   (`s>>=`) shifts the signed value.
//! - A byte swap reads `swap_bytes` on the low 16, 32 or 64 bits, zero-extended
//!   into the register. On the little-endian kernel `be16`, `be32` and `be64`
//!   swap, and `le16`, `le32` and `le64` keep the low bits.
//! - A division reads the way the eBPF division answers: [`div64`] and
//!   [`div32`] answer zero for a zero divisor, [`mod64`] and [`mod32`] keep the
//!   dividend, [`sdiv64`] and [`sdiv32`] answer zero for a zero divisor and the
//!   negated dividend for `-1` (so `MIN s/ -1` answers `MIN`), and [`smod64`]
//!   and [`smod32`] keep the dividend for a zero divisor and answer zero for
//!   `-1`. An immediate divisor passes the immediate as the source spells it.
//! - The instructions the kernel ends wherever they stand read as [`ended`]
//!   too: a division by the immediate zero (`div by zero`), a load or store
//!   through a scalar register (`R1 invalid mem access 'scalar'`) and an
//!   encoding outside the instruction set (`unknown opcode`), a read of a
//!   register the program leaves unwritten (`R1 !read_ok`, the caller-saved
//!   `r1` to `r5` past a helper call), and an exit whose `r0` lies outside the
//!   range the program type returns (an `fentry` program returns 0). A program
//!   the kernel loads holds such an instruction on a path the kernel walks as
//!   dead.
//! - A 64-bit move of an immediate (`r0 = imm`) sign-extends the 32-bit
//!   immediate (`i64::from(imm).cast_unsigned()`), a `w` move zero-extends it,
//!   and a 64-bit immediate load (`r0 = imm ll`) takes all 64 bits.
//! - A write the program overwrites before any read binds a local whose name
//!   opens with `_`, and a move of a register onto itself reads `identity`.
//! - The context pointer `r1` holds at entry reads as a raw pointer argument
//!   (`context: *const u8`) where the program reads none of its fields.
//! - A program that writes a map value takes `Option<&mut [u8; N]>`, and a load
//!   or store through a pointer the program moves reads `read_unaligned` or
//!   `write_unaligned` on the raw pointer: [`load8`], [`load32`] and [`load64`]
//!   load 1, 4 or 8 bytes at `pointer + off` and zero-extend them into the
//!   register, and [`store8`] and [`store64`] store 1 or 8 bytes there, `off`
//!   the offset the instruction carries. A program whose loads stay at fixed
//!   offsets of a value it leaves in place reads the same accesses on
//!   `value.as_ptr()`.
//! - A frame slot the privileged loader reads unwritten reads as `MaybeUninit`,
//!   and an atomic on a frame slot reads the matching `core::sync::atomic`
//!   operation on a local atomic of the slot's width, ordered `SeqCst` the way
//!   the kernel orders a fetching atomic.
//! - A block of rows spells one program per row of a local macro: the line, the
//!   name, the operands as the source spells them and the return value.
//! - The frame bytes a program addresses through a register form one local byte
//!   array, as long as the deepest offset the program reaches; `r10` reads as
//!   the length of that array, so `r10 + off` addresses the index `len + off`,
//!   and a register offset converts to an index through [`offset`], which
//!   carries an offset past the address space to `usize::MAX`.
//! - A local function the program calls (`call subprog`) reads as a Rust
//!   function of the same block, under the name the source gives it.
//! - A kernel helper or kfunc the program calls reads as a foreign function
//!   declared once in this module under the kernel's own name, its doc stating
//!   the kernel's terms for the call; the helpers that answer an unknown number
//!   (`bpf_get_prandom_u32`, `bpf_ktime_get_ns`, `bpf_get_cgroup_classid`,
//!   `bpf_get_netns_cookie`, `bpf_get_current_pid_tgid`) read as arguments of
//!   the body.
//! - A legacy packet load (`r0 = *(u8 *)skb[off]`, `LD_ABS`) reads the byte at
//!   `off` of the packet slice and returns 0 where the packet ends before it,
//!   the exit the instruction carries.
//! - A program of the `verifier/*.c` arrays takes its description string,
//!   spelled in snake case, as its name.
//! - A forward jump reads as an `if` around the instructions it skips, or as a
//!   `break` out of a labeled block that ends at its target (`'insn22` names
//!   the target instruction 22); a backward jump onto instructions that end in
//!   `exit` reads as those instructions placed after the jump. A run of jumps
//!   whose targets cross reads as a program counter `pc` the body steps one
//!   instruction at a time.
//! - A 64-bit comparison with an immediate sign-extends the 32-bit immediate
//!   the way a 64-bit move does, and a `w` comparison compares the low 32 bits
//!   with the 32 bits of the immediate.
//! - A map the program hands to a helper (`r1 = map ll`, `BPF_LD_MAP_FD`) reads
//!   as a raw pointer argument (`map: *const u8`); a program that compares the
//!   map pointer with zero takes it as `&u8`, the non-null reference the
//!   kernel holds it as.
//! - A program the `.fill_helper` of `test_verifier.c` fills spells its
//!   instructions through a local macro that expands the loop of the helper,
//!   one statement per generated instruction; a run of `.rept` copies of one
//!   instruction expands the same way.
//! - The kernel ends a jump out of the function that holds it (`jump out of
//!   range`) and a function whose last instruction falls into the next function
//!   (`last insn is not an exit or jmp`) wherever they stand, so both read as
//!   [`ended`]; so does a call of a helper number the kernel lacks (`call
//!   0xDEAD`, `invalid func unknown#57005`), the poison
//!   `prog_tests/reg_bounds.c` places on the side its range analysis rules out.
//! - A comparison whose target is the next instruction (`goto +0`) reads as a
//!   `break` out of a labeled block that closes right after it, and a
//!   comparison of a register with itself keeps both operands as the same
//!   local.
//! - The log lines (`__msg`, `__not_msg`), the translated and compiled forms
//!   (`__xlated`, `__jited`), the flags (`__flag`, `__log_level`) and the
//!   return value (`__retval`) of a program stand in the doc of its body.
//! - A global variable of the program (`.bss`, `.data`, `.rodata`, the map
//!   value the loader creates for them) reads as a reference argument of its
//!   type, `&mut` where the program writes it; a local function that reaches
//!   the global through a callback, whose parameters the helper fixes, reads
//!   it as a `static mut` of the block written through `&raw mut`.
//! - An encoding the kernel ends before it walks a path (`check_cfg`, the
//!   reserved fields of an instruction, the two halves of `ld_imm64`, the
//!   offset of a `BPF_PSEUDO_MAP_VALUE` load at or past `value_size`) reads
//!   as a body of [`ended`] alone, after the instructions that precede it.
//! - A direct load of a map value address (`BPF_LD_MAP_VALUE`, `r1 =
//!   map_value ll` with an offset) reads as the value of the array map the
//!   loader resolves, lent as `&mut [u8; N]`, moved by the offset.
//! - A semi-random immediate (`bpf_semi_rand_get`) reads as the first
//!   pattern of the generator with its random bits at zero
//!   (`0x000000ff00000000`, or its low 32 bits for a 32-bit immediate), the
//!   verdict resting on the instruction count alone.
//! - A map the program may only read (`BPF_F_RDONLY_PROG`, `.rodata`) lends
//!   its value as `&[u8; N]`, and a map the program may only write
//!   (`BPF_F_WRONLY_PROG`) lends it as `&mut MaybeUninit<[u8; N]>`, so a
//!   read of the value reads bytes the program holds unwritten.
//! - A lookup whose answer the program dereferences before any null check
//!   (the array map lookup the kernel holds non-null for a constant key
//!   below `max_entries`) reads as the foreign [`bpf_map_lookup_elem`] on
//!   the map and the key the program writes, and the access through the
//!   answer as a raw access.
//! - The frame access the kernel ends wherever it stands reads as [`ended`]
//!   too: a frame access at a constant offset that breaks the alignment of
//!   its size (`misaligned stack access`, the frame taking strict alignment
//!   for every loader) and a subtraction from the frame pointer (`R1
//!   subtraction from stack pointer`); under `BPF_F_STRICT_ALIGNMENT` a
//!   misaligned access to a map value reads the same way (`misaligned value
//!   access`).
//! - An atomic that answers no value (`lock *(u64 *)(r10 - 8) += r1`, the
//!   operations without `BPF_FETCH`) reads `Relaxed`, a load-acquire reads
//!   `Acquire` and a store-release reads `Release`; a plain load or store of
//!   the slot an atomic addresses reads `load` or `store` with `Relaxed`. An
//!   atomic through a pointer the program receives (the context, the packet,
//!   `flow_keys`, a socket, kernel memory) reads `from_ptr` on that pointer,
//!   and an atomic at an offset that breaks the alignment of its size reads
//!   as [`ended`], the kernel taking strict alignment for every atomic.
//! - A frame that a program addresses past 512 bytes takes the 512 bytes of
//!   `MAX_BPF_STACK`, so `r10` still reads as its length and an access
//!   below it lands outside the array.
//! - `may_goto` reads as a jump on an argument `exhausted: bool`, the state
//!   of the counter the kernel keeps in 8 hidden bytes of the frame.
//! - A local function the program hands to a helper (`bpf_loop`,
//!   `bpf_timer_set_callback`, the `ld_imm64` of `BPF_PSEUDO_FUNC`) reads
//!   as an `extern "C" fn` of the same block, passed by name.
//!
//! The families, each with the files and program groups it gathers (the
//! paths below `tools/testing/selftests/bpf`); a family whose name links to
//! a submodule carries its programs here:
//!
//! - [`byte_swap`]: `progs/verifier_bswap.c`; the `BPF_END` program of
//!   `verifier/basic_instr.c`.
//! - [`sign_extension`]: `progs/verifier_movsx.c`; the frame programs of
//!   `progs/verifier_ldsx.c` (`ldsx_s8` to `ldsx_s32_range`).
//! - [`division`]: `progs/verifier_div0.c`, `progs/verifier_div_overflow.c`,
//!   `progs/verifier_sdiv.c`, `progs/verifier_div_mod_bounds.c`; "jit: various
//!   div tests" of `verifier/jit.c`.
//! - [`subregister`]: `progs/verifier_subreg.c`, `progs/verifier_reg_equal.c`;
//!   `progs/verifier_zext.c` apart from its arena programs.
//! - [`arithmetic`]: the remaining programs of `verifier/basic_instr.c`; "jit:
//!   lsh, rsh, arsh by 1", "jit: lsh, rsh, arsh by reg" and "jit: various mul
//!   tests" of `verifier/jit.c`; `progs/verifier_and.c`,
//!   `progs/verifier_mul.c`, `progs/verifier_masking.c`.
//! - [`jump`]: `verifier/jump.c`, `verifier/jmp32.c`, `verifier/jset.c`, "jit:
//!   jsgt, jslt" and the three "jit: torturous jumps" programs of
//!   `verifier/jit.c`; `progs/verifier_gotol.c`, `progs/verifier_or_jmp32_k.c`,
//!   `progs/verifier_jit_convergence.c`.
//! - [`bounds`]: `progs/verifier_bounds.c`,
//!   `progs/verifier_bounds_deduction.c`,
//!   `progs/verifier_bounds_deduction_non_const.c`,
//!   `progs/verifier_bounds_mix_sign_unsign.c`; the range edges of
//!   `prog_tests/reg_bounds.c`.
//! - [`scalar`]: `progs/verifier_scalar_ids.c`,
//!   `progs/verifier_linked_scalars.c`, `progs/verifier_const_or.c`,
//!   `progs/verifier_regalloc.c`.
//! - [`immediate`]: `verifier/ld_imm64.c`, `verifier/ld_dw.c`, "jit: mov32 for
//!   ldimm64, 1" and "jit: mov32 for ldimm64, 2" of `verifier/jit.c`;
//!   `progs/verifier_call_large_imm.c`.
//! - [`spill_fill`]: `progs/verifier_spill_fill.c`,
//!   `progs/verifier_value_adj_spill.c`, `progs/verifier_unpriv_perf.c`;
//!   `verifier/bpf_st_mem.c`, `verifier/basic_stx_ldx.c`.
//! - [`stack`]: `progs/verifier_basic_stack.c`, `progs/verifier_raw_stack.c`,
//!   `progs/verifier_stack_ptr.c`, `progs/verifier_var_off.c`,
//!   `progs/verifier_direct_stack_access_wraparound.c`,
//!   `progs/verifier_private_stack.c`.
//! - [`initialization`]: `progs/verifier_uninit.c`, `progs/uninit_stack.c`.
//! - [`map_value`]: `progs/verifier_array_access.c`, `progs/verifier_value.c`,
//!   `progs/verifier_value_or_null.c`, `progs/verifier_value_ptr_arith.c`,
//!   `progs/verifier_value_illegal_alu.c`, `progs/verifier_map_ret_val.c`,
//!   `progs/verifier_map_lookup_refine.c`, `progs/verifier_const.c`,
//!   `progs/test_global_percpu_data.c`; `verifier/direct_value_access.c`,
//!   `verifier/scale.c`.
//! - [`map_pointer`]: `progs/verifier_map_ptr.c`,
//!   `progs/verifier_map_ptr_mixing.c`, `progs/verifier_map_in_map.c`,
//!   `progs/verifier_prevent_map_lookup.c`.
//! - [`alignment`]: `progs/verifier_align.c`.
//! - `atomic`: `verifier/atomic_*.c`; `progs/verifier_xadd.c`,
//!   `progs/verifier_load_acquire.c`, `progs/verifier_store_release.c`.
//! - `context`: `progs/verifier_ctx.c`, `progs/verifier_ctx_sk_msg.c`,
//!   `progs/verifier_ctx_ptr_param.c`, `progs/verifier_btf_ctx_access.c`,
//!   `progs/verifier_flow_keys.c`, `progs/verifier_netfilter_ctx.c`,
//!   `progs/verifier_sock_addr.c`, `progs/verifier_cgroup_skb.c`,
//!   `progs/verifier_lwt.c`, `progs/verifier_raw_tp_writable.c`,
//!   `progs/verifier_bitfield_write.c`, `progs/verifier_leak_ptr.c`,
//!   `progs/lwt_misc.c`, the context programs of `progs/verifier_ldsx.c`
//!   (`ldsx_ctx_1` to `ldsx_ctx_8`); `verifier/ctx_skb.c`,
//!   `verifier/ctx_sk_lookup.c`, `verifier/perf_event_sample_period.c`,
//!   `verifier/wide_access.c`.
//! - `socket`: `progs/verifier_sock.c`, `progs/verifier_sockmap_mutate.c`.
//! - `packet`: `progs/verifier_direct_packet_access.c`,
//!   `progs/verifier_xdp_direct_packet_access.c`,
//!   `progs/verifier_meta_access.c`, `progs/verifier_xdp.c`,
//!   `progs/verifier_mtu.c`, `progs/verifier_ld_ind.c`,
//!   `progs/verifier_helper_packet_access.c`; `verifier/ld_abs.c`.
//! - `return_value`: `progs/verifier_cgroup_inv_retcode.c`,
//!   `progs/verifier_netfilter_retcode.c`, `progs/verifier_set_retval.c`.
//! - `helper`: `progs/verifier_helper_access_var_len.c`,
//!   `progs/verifier_helper_value_access.c`, `progs/verifier_bpf_get_stack.c`,
//!   `progs/verifier_ringbuf.c`, `progs/verifier_cgroup_storage.c`,
//!   `progs/verifier_mem_size_reg.c`, `progs/verifier_int_ptr.c`,
//!   `progs/verifier_jit_inline.c`; `verifier/event_output.c`.
//! - `unprivileged`: `progs/verifier_unpriv.c`.
//! - `call`: `progs/verifier_subprog_topo.c`,
//!   `progs/verifier_subprog_insn_stats.c`, `progs/verifier_bpf_fastcall.c`,
//!   `progs/verifier_stack_arg.c`, `progs/verifier_stack_arg_order.c`,
//!   `progs/stack_arg_fail.c`; `verifier/calls.c`, `verifier/basic_call.c`,
//!   `verifier/pseudo_func.c`.
//! - `global_function`: `progs/verifier_global_subprogs.c`,
//!   `progs/verifier_global_ptr_args.c`,
//!   `progs/verifier_btf_unreliable_prog.c`, `progs/test_global_func*.c`.
//! - `loop`: `progs/verifier_loops1.c`, `progs/verifier_iterating_callbacks.c`,
//!   `progs/verifier_may_goto_1.c`, `progs/verifier_may_goto_2.c`;
//!   `verifier/bpf_loop_inline.c`.
//! - `precision`: `progs/verifier_precision.c`,
//!   `progs/verifier_subprog_precision.c`, `progs/stack_arg_precision.c`;
//!   `verifier/precise.c`.
//! - `liveness`: `progs/verifier_live_stack.c`,
//!   `progs/verifier_liveness_exp.c`, `progs/verifier_search_pruning.c`,
//!   `progs/compute_live_registers.c`.
//! - `control_flow`: `progs/verifier_cfg.c`, `progs/verifier_gotox.c`,
//!   `progs/verifier_bpf_trap.c`; `verifier/dead_code.c`,
//!   `verifier/junk_insn.c`, `verifier/basic.c`.
//! - `reference`: `progs/verifier_ref_tracking.c`, `progs/nested_acquire.c`.
//! - `null_pointer`: `progs/verifier_jeq_infer_not_null.c`,
//!   `progs/jeq_infer_not_null_fail.c`, `progs/raw_tp_null_fail.c`,
//!   `progs/test_tp_btf_nullable.c`, `progs/test_kfunc_param_nullable.c`.
//! - `lock`: `progs/verifier_spin_lock.c`, `progs/res_spin_lock_fail.c`,
//!   `progs/irq.c`, `progs/preempt_lock.c`.
//! - `kptr`: `progs/map_kptr_fail.c`, `progs/local_kptr_stash_fail.c`,
//!   `progs/refcounted_kptr.c`, `progs/refcounted_kptr_fail.c`,
//!   `progs/percpu_alloc_fail.c`, `progs/uptr_failure.c`;
//!   `verifier/map_kptr.c`.
//! - `graph`: `progs/linked_list_peek.c`, `progs/rbtree_fail.c`,
//!   `progs/rbtree_search.c`, `progs/rbtree_search_kptr.c`.
//! - `dynptr`: `progs/dynptr_fail.c`, `progs/test_kfunc_dynptr_param.c`,
//!   `progs/user_ringbuf_fail.c`, `progs/file_reader_fail.c`,
//!   `progs/bpf_qdisc_dynptr_use_after_invalidate_clone.c`,
//!   `progs/bpf_qdisc_fail__invalid_dynptr.c`,
//!   `progs/bpf_qdisc_fail__invalid_dynptr_cross_frame.c`,
//!   `progs/bpf_qdisc_fail__invalid_dynptr_slice.c`.
//! - `iterator`: `progs/verifier_bits_iter.c`, `progs/verifier_ptr_to_buf.c`,
//!   `progs/iters.c`, `progs/iters_looping.c`, `progs/iters_state_safety.c`,
//!   `progs/iters_task_failure.c`, `progs/iters_testmod.c`,
//!   `progs/iters_testmod_seq.c`, `progs/iter_buf_null_fail.c`.
//! - `arena`: `progs/verifier_arena.c`, `progs/verifier_arena_globals1.c`,
//!   `progs/verifier_arena_globals2.c`, `progs/verifier_arena_large.c`,
//!   `progs/arena_kfunc.c`, `progs/arena_kfunc_jit.c`, the arena programs of
//!   `progs/verifier_ldsx.c` (`arena_ldsx_disasm` to `arena_ldsx_s32`) and of
//!   `progs/verifier_zext.c` (`arena_ptr`, `zext_arena_cmpxchg32`).
//! - `kfunc`: `progs/verifier_kfunc_prog_types.c`,
//!   `progs/verifier_kfunc_perfmon.c`, `progs/cgrp_kfunc_failure.c`,
//!   `progs/task_kfunc_failure.c`, `progs/cpumask_failure.c`,
//!   `progs/crypto_basic.c`, `progs/kfunc_implicit_args.c`,
//!   `progs/test_bpf_nf_fail.c`, `progs/cgroup_read_xattr.c`,
//!   `progs/sock_read_xattr.c`, `progs/string_kfuncs_success.c`,
//!   `progs/sock_destroy_prog_fail.c`, `progs/stream.c`, `progs/stream_fail.c`,
//!   `progs/mem_rdonly_untrusted.c`, `progs/test_wakeup_source.c`,
//!   `progs/wakeup_source_fail.c`, `progs/unsupported_ops.c`.
//! - `btf`: `progs/nested_trust_failure.c`, `progs/nested_trust_success.c`,
//!   `progs/verifier_default_trusted_ptr.c`, `progs/verifier_btf_flex_array.c`,
//!   `progs/verifier_typedef.c`, `progs/verifier_percpu_addr.c`.
//! - `attachment`: `progs/verifier_vfs_accept.c`,
//!   `progs/verifier_vfs_reject.c`, `progs/verifier_lsm.c`,
//!   `progs/verifier_d_path.c`, `progs/verifier_helper_restricted.c`,
//!   `progs/kprobe_multi_verifier.c`, `progs/uprobe_multi_verifier.c`,
//!   `progs/tracing_multi_verifier.c`, `progs/ksock_lsm_verifier.c`.
//! - `sleepable`: `progs/test_sleepable_tracepoints_fail.c`;
//!   `verifier/sleepable.c`.
//! - `tail_call`: `progs/verifier_tailcall.c`, `progs/verifier_tailcall_jit.c`,
//!   `progs/verifier_runtime_jit.c`, `progs/tailcall_bpf2bpf_hierarchy2.c`,
//!   `progs/tailcall_bpf2bpf_hierarchy3.c`, `progs/tailcall_callback.c`,
//!   `progs/tailcall_fail.c`.
//! - `async_callback`: `progs/verifier_async_cb_context.c`,
//!   `progs/async_stack_depth.c`, `progs/timer_failure.c`,
//!   `progs/wq_failures.c`, `progs/task_work_fail.c`.
//! - `exception`: `progs/exceptions_assert.c`, `progs/exceptions_fail.c`.
//! - `struct_ops`: `progs/dummy_st_ops_fail.c`,
//!   `progs/struct_ops_kptr_return_fail__*.c`, `progs/struct_ops_multi_args.c`,
//!   `progs/struct_ops_refcounted_fail__*.c`,
//!   `progs/bpf_qdisc_fail__untrusted_write.c`, `progs/epilogue_exit.c`,
//!   `progs/pro_epilogue.c`, `progs/pro_epilogue_goto_start.c`,
//!   `progs/pro_epilogue_with_kfunc.c`.

mod alignment;
mod arithmetic;
mod bounds;
mod byte_swap;
mod checkers;
mod division;
mod immediate;
mod initialization;
mod jump;
mod map_pointer;
mod map_value;
mod scalar;
mod sign_extension;
mod spill_fill;
mod stack;
mod subregister;

use super::*;

unsafe extern "C" {
    /// An instruction every eBPF checker ends wherever it stands.
    safe fn polyasm_assert_ebpf_ended() -> u64;

    /// `long bpf_trace_printk(const char *fmt, u32 fmt_size, ...)`: the
    /// kernel takes `fmt` as readable memory of `fmt_size` bytes (a frame,
    /// packet, map key, map value or other memory pointer, `ARG_PTR_TO_MEM |
    /// MEM_RDONLY`) and `fmt_size` as its size (`ARG_CONST_SIZE`), and prints
    /// the format to the trace pipe.
    safe fn bpf_trace_printk(fmt: *const u8, fmt_size: u32) -> i64;

    /// `void *bpf_rdonly_cast(const void *obj__ign, u32 btf_id__k)`: the
    /// kfunc answers `obj` as an untrusted pointer to the type `btf_id`
    /// names, read-only memory for `btf_id` 0, and the kernel translates
    /// every load through it to a probe load that answers zero where the
    /// address faults.
    safe fn bpf_rdonly_cast(obj: *const u8, btf_id: u32) -> *const u8;

    /// `long bpf_kfunc_call_test4(signed char a, short b, int c, long d)`:
    /// the `bpf_testmod` kfunc of the `tc` programs, reading each argument
    /// per its BTF type, so the kernel zero-extends every 32-bit write of an
    /// argument register.
    safe fn bpf_kfunc_call_test4(a: i8, b: i16, c: i32, d: i64) -> i64;

    /// `long bpf_map_delete_elem(struct bpf_map *map, const void *key)`: the
    /// kernel takes `map` as a map pointer (`ARG_CONST_MAP_PTR`) and `key` as
    /// readable memory of the key size of the map (`ARG_PTR_TO_MAP_KEY`), and
    /// answers 0, or `-ENOENT` for a key the map lacks.
    safe fn bpf_map_delete_elem(map: *const u8, key: *const u8) -> i64;

    /// `int bpf_iter_num_new(struct bpf_iter_num *it, int start, int end)`:
    /// the kfunc takes `it` as an uninitialized iterator slot of the frame
    /// and starts it over `start` to `end`; the kernel requires
    /// [`bpf_iter_num_destroy`] on every path that leaves the slot.
    safe fn bpf_iter_num_new(it: *mut u8, start: i32, end: i32) -> i32;

    /// `int *bpf_iter_num_next(struct bpf_iter_num *it)`: the kfunc answers a
    /// pointer to the next 4-byte number, or null past `end`, and the kernel
    /// walks each answer as one more loop iteration.
    safe fn bpf_iter_num_next(it: *mut u8) -> *const u8;

    /// `void bpf_iter_num_destroy(struct bpf_iter_num *it)`: the kfunc ends
    /// the iterator `it` holds.
    safe fn bpf_iter_num_destroy(it: *mut u8);

    /// `long bpf_probe_read_kernel(void *dst, u32 size, const void
    /// *unsafe_ptr)`: the kernel takes `dst` as writable memory of `size`
    /// bytes (`ARG_PTR_TO_UNINIT_MEM`), `size` as its size, 0 and above
    /// (`ARG_CONST_SIZE_OR_ZERO`), and `unsafe_ptr` as any value
    /// (`ARG_ANYTHING`), and copies kernel memory at `unsafe_ptr` into `dst`.
    safe fn bpf_probe_read_kernel(
        dst: *mut u8,
        size: u32,
        unsafe_ptr: *const u8,
    ) -> i64;

    /// `long bpf_probe_read_user(void *dst, u32 size, const void
    /// *unsafe_ptr)`: the kernel takes `dst`, `size` and `unsafe_ptr` the way
    /// [`bpf_probe_read_kernel`] takes them and copies user memory at
    /// `unsafe_ptr` into `dst`, which the frame then holds as data.
    safe fn bpf_probe_read_user(
        dst: *mut u8,
        size: u32,
        unsafe_ptr: *const u8,
    ) -> i64;

    /// `long bpf_skb_load_bytes(const void *skb, u32 offset, void *to, u32
    /// len)`: the kernel takes `skb` as the context, `to` as writable memory
    /// of `len` bytes (`ARG_PTR_TO_UNINIT_MEM`) and `len` as its size, 1 and
    /// above (`ARG_CONST_SIZE`), and copies the packet bytes at `offset`
    /// into it.
    safe fn bpf_skb_load_bytes(
        skb: *const u8,
        offset: u32,
        to: *mut u8,
        len: u32,
    ) -> i64;

    /// `long bpf_skb_store_bytes(struct sk_buff *skb, u32 offset, const void
    /// *from, u32 len, u64 flags)`: the kernel takes `skb` as the context,
    /// `from` as readable memory of `len` bytes (`ARG_PTR_TO_MEM |
    /// MEM_RDONLY`) and `len` as its size, 1 and above (`ARG_CONST_SIZE`),
    /// and writes the bytes into the packet at `offset`.
    safe fn bpf_skb_store_bytes(
        skb: *const u8,
        offset: u32,
        from: *const u8,
        len: u32,
        flags: u64,
    ) -> i64;

    /// `void *bpf_ringbuf_reserve(void *ringbuf, u64 size, u64 flags)`: the
    /// kernel takes `ringbuf` as a ring buffer map (`ARG_CONST_MAP_PTR`),
    /// `size` as a constant size (`ARG_CONST_ALLOC_SIZE_OR_ZERO`) and
    /// `flags` as any value, and answers null or a pointer to `size`
    /// writable bytes (`RET_PTR_TO_RINGBUF_MEM_OR_NULL`), a reference the
    /// program releases through [`bpf_ringbuf_submit`] or
    /// [`bpf_ringbuf_discard`] on every path; the kernel ends arithmetic on
    /// the answer before its null check.
    safe fn bpf_ringbuf_reserve(ringbuf: *const u8, size: u64, flags: u64)
    -> *mut u8;

    /// `void bpf_ringbuf_submit(void *data, u64 flags)`: the kernel takes
    /// `data` as the unmoved pointer [`bpf_ringbuf_reserve`] answers
    /// (`ARG_PTR_TO_RINGBUF_MEM | OBJ_RELEASE`) and releases the reference.
    safe fn bpf_ringbuf_submit(data: *mut u8, flags: u64);

    /// `void bpf_ringbuf_discard(void *data, u64 flags)`: the kernel takes
    /// `data` the way [`bpf_ringbuf_submit`] takes it and releases the
    /// reference.
    safe fn bpf_ringbuf_discard(data: *mut u8, flags: u64);

    /// `long bpf_dynptr_from_mem(void *data, u64 size, u64 flags, struct
    /// bpf_dynptr *ptr)`: the kernel takes `data` as a map value or global
    /// region of `size` bytes (`ARG_PTR_TO_UNINIT_MEM`, `ARG_CONST_SIZE_OR_ZERO`),
    /// `flags` as 0 and `ptr` as an uninitialized 16-byte dynptr slot of the
    /// frame (`ARG_PTR_TO_DYNPTR | DYNPTR_TYPE_LOCAL | MEM_UNINIT`), which
    /// the call initializes over `data`.
    safe fn bpf_dynptr_from_mem(
        data: *mut u8,
        size: u64,
        flags: u64,
        ptr: *mut u8,
    ) -> i64;

    /// `void *bpf_dynptr_data(const struct bpf_dynptr *ptr, u64 offset, u64
    /// len)`: the kernel takes `ptr` as an initialized dynptr (a frame slot
    /// or a `CONST_PTR_TO_DYNPTR` argument) and `len` as a constant
    /// (`ARG_CONST_ALLOC_SIZE_OR_ZERO`), and answers null or a pointer to
    /// `len` bytes of the dynptr at `offset` (`RET_PTR_TO_DYNPTR_MEM_OR_NULL`).
    safe fn bpf_dynptr_data(ptr: *const u8, offset: u64, len: u64) -> *mut u8;

    /// `void *bpf_map_lookup_elem(struct bpf_map *map, const void *key)`:
    /// the kernel takes `map` as a map pointer (`ARG_CONST_MAP_PTR`) and
    /// `key` as initialized readable memory of the key size of the map
    /// (`ARG_PTR_TO_MAP_KEY`, a frame region the privileged loader may
    /// leave unwritten), and answers null or a pointer to the value of the
    /// map (`RET_PTR_TO_MAP_VALUE_OR_NULL`). A program whose key stands
    /// written and in range reads the answer as the `Option` argument of
    /// the reading scheme above.
    safe fn bpf_map_lookup_elem(map: *const u8, key: *const u8) -> *mut u8;

    /// `s64 bpf_csum_diff(__be32 *from, u32 from_size, __be32 *to, u32
    /// to_size, __wsum seed)`: the kernel takes `from` and `to` as null or
    /// readable memory of `from_size` and `to_size` bytes (`ARG_PTR_TO_MEM |
    /// PTR_MAYBE_NULL | MEM_RDONLY`, `ARG_CONST_SIZE_OR_ZERO`), and answers
    /// the checksum difference.
    safe fn bpf_csum_diff(
        from: *const u8,
        from_size: u32,
        to: *const u8,
        to_size: u32,
        seed: u32,
    ) -> i64;

    /// `long bpf_strtol(const char *buf, size_t buf_len, u64 flags, long
    /// *res)`: the kernel takes `buf` as readable memory of `buf_len` bytes
    /// and `res` as 8 writable aligned bytes (`ARG_PTR_TO_FIXED_SIZE_MEM |
    /// MEM_UNINIT | MEM_WRITE | MEM_ALIGNED`), which a read-only map value
    /// fails (`write into map forbidden`).
    safe fn bpf_strtol(buf: *const u8, buf_len: u64, flags: u64, res: *mut i64)
    -> i64;

    /// `long bpf_check_mtu(void *ctx, u32 ifindex, u32 *mtu_len, s32
    /// len_diff, u64 flags)`: the kernel takes `mtu_len` as 4 writable
    /// aligned bytes (`ARG_PTR_TO_FIXED_SIZE_MEM | MEM_WRITE | MEM_ALIGNED`).
    safe fn bpf_check_mtu(
        ctx: *const u8,
        ifindex: u32,
        mtu_len: *mut u32,
        len_diff: i32,
        flags: u64,
    ) -> i64;

    /// `long bpf_copy_from_user(void *dst, u32 size, const void
    /// *user_ptr)`: the kernel takes `dst` as writable memory of `size`
    /// bytes (`ARG_PTR_TO_UNINIT_MEM`, `ARG_CONST_SIZE_OR_ZERO`) and admits
    /// the call in a sleepable program alone.
    safe fn bpf_copy_from_user(dst: *mut u8, size: u32, user_ptr: *const u8)
    -> i64;

    /// `s64 bpf_tcp_raw_check_syncookie_ipv4(struct iphdr *iph, struct
    /// tcphdr *th)`: the kernel takes `iph` and `th` as readable memory of
    /// 20 bytes each (`ARG_PTR_TO_FIXED_SIZE_MEM`).
    safe fn bpf_tcp_raw_check_syncookie_ipv4(iph: *const u8, th: *const u8)
    -> i64;

    /// `int bpf_dynptr_from_skb(struct __sk_buff *skb, u64 flags, struct
    /// bpf_dynptr *ptr__uninit)`: the kfunc initializes the 16-byte frame
    /// slot `ptr__uninit` as a dynptr over the packet of `skb`.
    safe fn bpf_dynptr_from_skb(skb: *const u8, flags: u64, ptr: *mut u8) -> i32;

    /// `void *bpf_dynptr_slice(const struct bpf_dynptr *p, u64 offset, void
    /// *buffer__opt, u64 buffer__szk)`: the kfunc takes `buffer__opt` as
    /// null or writable memory of the constant `buffer__szk` bytes, and
    /// answers null or a pointer to `buffer__szk` readable bytes.
    safe fn bpf_dynptr_slice(
        p: *const u8,
        offset: u64,
        buffer: *mut u8,
        buffer_size: u64,
    ) -> *const u8;

    /// `long bpf_strncmp(const char *s1, u32 s1_sz, const char *s2)`: the
    /// kernel takes `s1` as readable memory of `s1_sz` bytes and `s2` as a
    /// constant string (`ARG_PTR_TO_CONST_STR`), the value of a read-only
    /// array map at a constant offset that a zero byte ends, which a per-CPU
    /// array value fails (`points to percpu_array map which cannot be used
    /// as const string`).
    safe fn bpf_strncmp(s1: *const u8, s1_sz: u32, s2: *const u8) -> i64;

    /// `long bpf_snprintf(char *str, u32 str_size, const char *fmt, u64
    /// *data, u32 data_len)`: the kernel takes `str` as writable memory of
    /// `str_size` bytes, `fmt` as a constant string (`ARG_PTR_TO_CONST_STR`)
    /// and `data` as readable memory of `data_len` bytes.
    safe fn bpf_snprintf(
        str: *mut u8,
        str_size: u32,
        fmt: *const u8,
        data: *const u64,
        data_len: u32,
    ) -> i64;

    /// `long bpf_tail_call(void *ctx, struct bpf_map *prog_array_map, u32
    /// index)`: the kernel takes `prog_array_map` as a program array map
    /// pointer, the same map on every path that reaches the call for an
    /// unprivileged loader (`tail_call abusing map_ptr`), and jumps into the
    /// program at `index`, returning to the caller where none stands there.
    safe fn bpf_tail_call(ctx: *const u8, prog_array_map: *const u8, index: u32)
    -> i64;

    /// `long bpf_ringbuf_reserve_dynptr(void *ringbuf, u32 size, u64 flags,
    /// struct bpf_dynptr *ptr)`: the kernel takes `ringbuf` as a ring buffer
    /// map and `ptr` as an uninitialized 16-byte dynptr slot of the frame,
    /// and initializes the slot as a reference the program releases through
    /// [`bpf_ringbuf_submit_dynptr`] on every path, the reservation answered
    /// or not.
    safe fn bpf_ringbuf_reserve_dynptr(
        ringbuf: *const u8,
        size: u32,
        flags: u64,
        ptr: *mut u8,
    ) -> i64;

    /// `void bpf_ringbuf_submit_dynptr(struct bpf_dynptr *ptr, u64 flags)`:
    /// the kernel releases the ring buffer dynptr `ptr` holds.
    safe fn bpf_ringbuf_submit_dynptr(ptr: *mut u8, flags: u64);

    /// `u32 bpf_get_smp_processor_id(void)`: the kernel answers the number
    /// of the running processor.
    safe fn bpf_get_smp_processor_id() -> u32;

    /// `u32 bpf_get_prandom_u32(void)`: the kernel answers a random number;
    /// a body whose parameters the program fixes (a callback) calls it
    /// where the other bodies take the number as an argument.
    safe fn bpf_get_prandom_u32() -> u32;

    /// `long bpf_loop(u32 nr_loops, void *callback_fn, void *callback_ctx,
    /// u64 flags)`: the kernel takes `callback_fn` as a local function of
    /// the program (`ARG_PTR_TO_FUNC`, the `ld_imm64` of
    /// `BPF_PSEUDO_FUNC`), `callback_ctx` as any pointer and `flags` as 0,
    /// and calls `callback_fn(index, callback_ctx)` for each `index` below
    /// `nr_loops` (at most `1 << 23`) until it returns 1; the callback
    /// returns 0 or 1.
    safe fn bpf_loop(
        nr_loops: u32,
        callback_fn: extern "C" fn(u64, *mut u8) -> i64,
        callback_ctx: *mut u8,
        flags: u64,
    ) -> i64;

    /// `void bpf_throw(u64 cookie)`: the kfunc unwinds every frame of the
    /// program and returns `cookie` from the main program, which the
    /// kernel checks against the return range of the program type.
    safe fn bpf_throw(cookie: u64) -> !;

    /// `long bpf_timer_init(struct bpf_timer *timer, struct bpf_map *map,
    /// u64 flags)`: the kernel takes `timer` as the `struct bpf_timer` field
    /// of a map value of `map` (`ARG_PTR_TO_TIMER`) and initializes it.
    safe fn bpf_timer_init(timer: *mut u8, map: *const u8, flags: u64) -> i64;

    /// `long bpf_timer_set_callback(struct bpf_timer *timer, void
    /// *callback_fn)`: the kernel takes `callback_fn` as a local function of
    /// the program (`ARG_PTR_TO_FUNC`) that runs later in its own frame
    /// chain, as `callback_fn(map, key, value)` returning 0.
    safe fn bpf_timer_set_callback(
        timer: *mut u8,
        callback_fn: extern "C" fn(*const u8, *mut i32, *mut u8) -> i32,
    ) -> i64;

    /// `long bpf_timer_start(struct bpf_timer *timer, u64 nsecs, u64
    /// flags)`: the kernel starts the timer `timer` holds.
    safe fn bpf_timer_start(timer: *mut u8, nsecs: u64, flags: u64) -> i64;

    /// `long bpf_getsockopt(void *bpf_socket, int level, int optname, void
    /// *optval, int optlen)`: the kernel takes `optval` as writable memory
    /// of `optlen` bytes (`ARG_PTR_TO_UNINIT_MEM`, `ARG_CONST_SIZE`), a
    /// frame region whose offset the kernel bounds on both sides.
    safe fn bpf_getsockopt(
        bpf_socket: *const u8,
        level: i32,
        optname: i32,
        optval: *mut u8,
        optlen: i32,
    ) -> i64;
}

/// `.rept` and the loop of a `.fill_helper`: the body once per unit of the
/// count, whose binary digits the brackets list lowest first, so `[0 1]`
/// spells 2 copies and `[1 0 1]` spells 5.
#[rustc_macro_transparency = "semiopaque"]
macro rept {
    ([] $($body:tt)*) => {},
    ([1] $($body:tt)*) => {
        $($body)*
    },
    ([0 $($bit:tt)*] $($body:tt)*) => {
        rept!([$($bit)*] $($body)* $($body)*)
    },
    ([1 $($bit:tt)*] $($body:tt)*) => {
        $($body)*
        rept!([$($bit)*] $($body)* $($body)*)
    },
}

/// The instruction every checker ends wherever it stands.
#[inline(always)]
fn ended() -> u64 {
    polyasm_assert_ebpf_ended()
}

/// The low 32 bits of a register: the `w` register a 32-bit instruction
/// reads.
#[inline(always)]
fn low32(value: u64) -> u32 {
    let [b0, b1, b2, b3, ..] = value.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

/// The low 16 bits of a register.
#[inline(always)]
fn low16(value: u64) -> u16 {
    let [b0, b1, ..] = value.to_le_bytes();
    u16::from_le_bytes([b0, b1])
}

/// The low 8 bits of a register.
#[inline(always)]
fn low8(value: u64) -> u8 {
    let [b0, ..] = value.to_le_bytes();
    b0
}

/// The address a pointer holds, as a register reads it.
#[inline(always)]
fn address<T>(pointer: *const T) -> u64 {
    u64::try_from(pointer.expose_provenance()).unwrap_or(u64::MAX)
}

/// A register offset as an index: an offset past the address space lands
/// on `usize::MAX`, outside every region.
#[inline(always)]
fn offset(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// `*(u8 *)(pointer + off)`: a load of 1 byte through a pointer the
/// program moves, zero-extended into the register.
#[inline(always)]
fn load8(pointer: *const u8, off: isize) -> u64 {
    // SAFETY: the load reads 1 byte at `pointer + off`, the access the
    // kernel checks against the region `pointer` points into.
    u64::from(unsafe { pointer.wrapping_offset(off).read() })
}

/// `*(u32 *)(pointer + off)`: a load of 4 bytes through a pointer the
/// program moves, zero-extended into the register.
#[inline(always)]
fn load32(pointer: *const u8, off: isize) -> u64 {
    // SAFETY: the load reads 4 bytes at `pointer + off`, the access the
    // kernel checks against the region `pointer` points into.
    u64::from(unsafe {
        pointer.wrapping_offset(off).cast::<u32>().read_unaligned()
    })
}

/// `*(u16 *)(pointer + off)`: a load of 2 bytes through a pointer the
/// program moves, zero-extended into the register.
#[inline(always)]
fn load16(pointer: *const u8, off: isize) -> u64 {
    // SAFETY: the load reads 2 bytes at `pointer + off`, the access the
    // kernel checks against the region `pointer` points into.
    u64::from(unsafe {
        pointer.wrapping_offset(off).cast::<u16>().read_unaligned()
    })
}

/// `*(u16 *)(pointer + off) = value`: a store of the low 2 bytes of the
/// register through a pointer the program moves.
#[inline(always)]
fn store16(pointer: *mut u8, off: isize, value: u64) {
    // SAFETY: the store writes 2 bytes at `pointer + off`, the access the
    // kernel checks against the region `pointer` points into.
    unsafe {
        pointer
            .wrapping_offset(off)
            .cast::<u16>()
            .write_unaligned(low16(value));
    }
}

/// `*(u32 *)(pointer + off) = value`: a store of the low 4 bytes of the
/// register through a pointer the program moves.
#[inline(always)]
fn store32(pointer: *mut u8, off: isize, value: u64) {
    // SAFETY: the store writes 4 bytes at `pointer + off`, the access the
    // kernel checks against the region `pointer` points into.
    unsafe {
        pointer
            .wrapping_offset(off)
            .cast::<u32>()
            .write_unaligned(low32(value));
    }
}

/// `*(u64 *)(pointer + off)`: a load of 8 bytes through a pointer the
/// program moves.
#[inline(always)]
fn load64(pointer: *const u8, off: isize) -> u64 {
    // SAFETY: the load reads 8 bytes at `pointer + off`, the access the
    // kernel checks against the region `pointer` points into.
    unsafe { pointer.wrapping_offset(off).cast::<u64>().read_unaligned() }
}

/// `*(u8 *)(pointer + off) = value`: a store of the low byte of the
/// register through a pointer the program moves.
#[inline(always)]
fn store8(pointer: *mut u8, off: isize, value: u64) {
    // SAFETY: the store writes 1 byte at `pointer + off`, the access the
    // kernel checks against the region `pointer` points into.
    unsafe { pointer.wrapping_offset(off).write(low8(value)) };
}

/// `*(u64 *)(pointer + off) = value`: a store of 8 bytes through a pointer
/// the program moves.
#[inline(always)]
fn store64(pointer: *mut u8, off: isize, value: u64) {
    // SAFETY: the store writes 8 bytes at `pointer + off`, the access the
    // kernel checks against the region `pointer` points into.
    unsafe {
        pointer
            .wrapping_offset(off)
            .cast::<u64>()
            .write_unaligned(value);
    }
}

/// `dst /= src` on the full registers: a zero divisor answers zero.
#[inline(always)]
fn div64(lhs: u64, rhs: u64) -> u64 {
    lhs.checked_div(rhs).unwrap_or(0)
}

/// `dst /= src` on the `w` registers: a zero divisor answers zero.
#[inline(always)]
fn div32(lhs: u32, rhs: u32) -> u32 {
    lhs.checked_div(rhs).unwrap_or(0)
}

/// `dst %= src` on the full registers: a zero divisor keeps the dividend.
#[inline(always)]
fn mod64(lhs: u64, rhs: u64) -> u64 {
    lhs.checked_rem(rhs).unwrap_or(lhs)
}

/// `dst %= src` on the `w` registers: a zero divisor keeps the dividend.
#[inline(always)]
fn mod32(lhs: u32, rhs: u32) -> u32 {
    lhs.checked_rem(rhs).unwrap_or(lhs)
}

/// `dst s/= src` on the full registers: a zero divisor answers zero, and
/// `-1` negates the dividend, so `i64::MIN s/ -1` answers `i64::MIN`.
#[inline(always)]
fn sdiv64(lhs: i64, rhs: i64) -> i64 {
    if rhs == -1 {
        lhs.wrapping_neg()
    } else {
        lhs.checked_div(rhs).unwrap_or(0)
    }
}

/// `dst s/= src` on the `w` registers: a zero divisor answers zero, and
/// `-1` negates the dividend, so `i32::MIN s/ -1` answers `i32::MIN`.
#[inline(always)]
fn sdiv32(lhs: i32, rhs: i32) -> i32 {
    if rhs == -1 {
        lhs.wrapping_neg()
    } else {
        lhs.checked_div(rhs).unwrap_or(0)
    }
}

/// `dst s%= src` on the full registers: a zero divisor keeps the dividend,
/// and `-1` answers zero.
#[inline(always)]
fn smod64(lhs: i64, rhs: i64) -> i64 {
    if rhs == -1 {
        0
    } else {
        lhs.checked_rem(rhs).unwrap_or(lhs)
    }
}

/// `dst s%= src` on the `w` registers: a zero divisor keeps the dividend,
/// and `-1` answers zero.
#[inline(always)]
fn smod32(lhs: i32, rhs: i32) -> i32 {
    if rhs == -1 {
        0
    } else {
        lhs.checked_rem(rhs).unwrap_or(lhs)
    }
}
