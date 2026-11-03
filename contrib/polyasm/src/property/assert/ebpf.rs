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
//! share. A program both checkers judge, there and in every family that
//! gathers programs of the uBPF suite (`3rd/ubpf/tests`,
//! `3rd/ubpf/custom_tests`), reads twice: the uBPF reading under the name of
//! the check takes the inputs of the program alone, the entry this scheme
//! gives uBPF, and carries the eBPF verdict, and the kernel reading under the
//! same name plus `_kernel` opens with the context of the program type the
//! kernel test loads the program under (`struct __sk_buff` of
//! `BPF_PROG_TYPE_SOCKET_FILTER` where the check names no program type, as
//! `test_verifier.c` loads a program whose `.prog_type` stays zero), takes the
//! same inputs past it, holds the same instructions, calls the same local
//! functions and carries the Kernel Safe and Express Data Path verdicts; a
//! program one checker alone judges reads once, with the entry of that
//! checker. Every other submodule carries one family of checks, gathered
//! from every file of the kernel selftests that checks it
//! (`tools/testing/selftests/bpf`: the `progs/verifier_*.c` programs, the
//! `verifier/*.c` arrays of `test_verifier.c`, the range edges of
//! `prog_tests/reg_bounds.c` and every other `progs/*.c` program that states
//! its verdict), each program rewritten as the Rust body that spells the
//! same program, under the name the kernel gives it. Each body takes the
//! verdict the kernel gives the program: the holding sense for a program the
//! kernel loads and the contrary sense for a program the kernel ends with an
//! error. Under the cfg `polyasm_assert_pending` the crate compiles exactly
//! where every verdict of the analysis agrees with the kernel, so a crate
//! compiled so states that the Always conditions of the Kernel Safe and
//! Express Data Path lanes decide each of these programs the way the kernel
//! verifier decides it.
//!
//! The default build holds every `breaks!` requirement, so a crate compiled
//! by default states that the analysis reads every program a checker ends as
//! `NotAlways` on each lane the requirement names: the safety half of the
//! specification stands checked in full there. A `holds!` requirement the
//! analysis reads as `Always` stands in the default build beside them, and a
//! `holds!` requirement the analysis leaves open stands in [`pending`], per
//! body and per lane, with the program and its doc as the verdict spells
//! them: [`pending`] holds the requirement the way `holds!` holds it in a
//! build under the cfg `polyasm_assert_pending` alone, and names the body in
//! the default build. The requirement moves back into `holds!` once the
//! analysis reads it as `Always`.
//!
//! A body reads one loader, and its verdict is the verdict the kernel gives
//! that loader, so an identical body carries one verdict wherever it stands.
//! A plain body reads the privileged loader, which holds every capability
//! the program type asks for (`CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN`,
//! `CAP_SYS_ADMIN`). A test that states a separate verdict for the
//! unprivileged loader (`__failure_unpriv`, `__success_unpriv`,
//! `__msg_unpriv`, `__not_msg_unpriv`, `.result_unpriv`, `.errstr_unpriv`)
//! takes two bodies: the plain body with the privileged verdict, and a second
//! body under the same name plus `_unprivileged` that opens with a call of
//! [`unprivileged`] and carries the unprivileged verdict, the unprivileged
//! message standing in the doc of its block. A test that grants the
//! unprivileged loader capabilities (`__caps_unpriv(CAP_BPF)`) follows the
//! call of [`unprivileged`] with one call of [`capable`] per capability. A
//! test that states the unprivileged verdict alone gives its plain body the
//! verdict of the privileged loader, which loads every program the
//! unprivileged loader loads, and a test that states the unprivileged
//! message alone (`__msg_unpriv`, `.errstr_unpriv`) gives both bodies its one
//! verdict. The loaders run on the x86-64 kernel with its JIT
//! (`jit_requested`); a test the selftests run on a kernel without a JIT
//! alone (`__load_if_no_JITed`) takes a body that opens with a call of
//! [`interpreter`]. A program the loader loads with `BPF_F_SLEEPABLE` takes a
//! body that opens with a call of [`sleepable`], past the call of
//! [`unprivileged`] where the body holds one: a `SEC()` libbpf defines with
//! `SEC_SLEEPABLE` (`syscall` and every section of the `.s` suffix, `lsm.s`,
//! `fentry.s`, `fexit.s`, `fmod_ret.s`, `iter.s`, `tp_btf.s`, `raw_tp.s`,
//! `tp.s`, `uprobe.s`, `usdt.s`, `struct_ops.s`, the multi and session forms,
//! `tools/lib/bpf/libbpf.c:10128` to `:10243`), a `sched_ext` operator of
//! `BPF_STRUCT_OPS_SLEEPABLE`, `__flag(BPF_F_SLEEPABLE)` and `.flags =
//! BPF_F_SLEEPABLE` of a `verifier/*.c` program, and a load a
//! `prog_tests/*.c` file sets the flag on (`prog_flags`,
//! `bpf_program__set_flags`). The kernel walks such a program with
//! `in_sleepable` set (`kernel/bpf/verifier.c:4573`, `:19511`, `:19738`), so
//! its RCU read region spans the `bpf_rcu_read_lock` sections alone
//! (`in_rcu_cs`, `:4578`) and it admits the helpers, kfuncs and global
//! functions that may sleep outside them (`:9960`, `:10905`, `:13875`); every
//! other body reads a program the kernel walks with `in_sleepable` clear.
//!
//! A test program reads as Rust in one fixed way:
//!
//! - A scalar register is an integer of its width. A 64-bit operation reads
//!   `u64` or `i64`, and a 32-bit operation (the `w` registers) reads `u32` or
//!   `i32`, which `u64::from` zero-extends into the full register the way the
//!   `w` operations do. Every operation wraps the way the instruction wraps
//!   (`wrapping_add`, `wrapping_sub`, `wrapping_mul`). An arithmetic operation
//!   a C program performs on unsigned values (`+`, `-`, `*`, `++`, `--` and the
//!   scaling of an unsigned array index) wraps modulo the width of its type and
//!   reads the same wrapping forms, while an operation on signed values keeps
//!   the plain Rust operator.
//! - An unknown scalar (the answer of `bpf_get_prandom_u32`, a field of the
//!   context the program reads) is an argument of the body at the width the
//!   kernel tracks for it. A helper answer (`RET_INTEGER`) holds the 64 unknown
//!   bits `mark_reg_unknown` writes into `r0`, so the body takes it as a `u64`
//!   and reaches its 32-bit subregister through [`low32`] exactly where the
//!   program reads a `w` register; a program that narrows the answer before any
//!   64-bit read (`w1 = w0`, `w0 &= 0xff`, a sign extension `(s8)r0`, the
//!   `__u32` a C program assigns it to) reads it as the `u32` of that
//!   narrowing. A field of the context or of a map value reads at the width of
//!   its load: `u32` for a 4-byte field, `u64` for an 8-byte one.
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
//!   too: a division by the immediate zero (`div by zero`), a shift by an
//!   immediate past the width of its operation (`invalid shift 64`, which the
//!   uBPF reading spells `wrapping_shl` or `wrapping_shr`), a load or store
//!   through a scalar register (`R1 invalid mem access 'scalar'`) and an
//!   encoding outside the instruction set (`unknown opcode`), a read of a
//!   register the program leaves unwritten (`R1 !read_ok`, the caller-saved
//!   `r1` to `r5` past a helper call), and an exit whose `r0` lies outside the
//!   range the program type returns (an `fentry` program returns 0). A program
//!   the kernel loads holds such an instruction on a path the kernel walks as
//!   dead.
//! - A 64-bit move of an immediate (`r0 = imm`) sign-extends the 32-bit
//!   immediate (`i64::from(imm).cast_unsigned()`), a `w` move zero-extends it,
//!   and a 64-bit immediate load (`r0 = imm ll`) takes all 64 bits. Every other
//!   64-bit operation with an immediate (`r0 &= 0x80000000`, `r6 +=
//!   0xffffffff`, `if r0 & 0xffffffff`) sign-extends it the same way, so
//!   `0xffffffff` there stands for -1.
//! - A write the program overwrites before any read binds a local whose name
//!   opens with `_`, and a move of a register onto itself reads `identity`.
//! - The context pointer `r1` holds at entry reads as the reference to its
//!   struct the context reading below names, and a local function that takes
//!   the context from its caller (a `static` subprogram of the source) takes
//!   the pointer to the context struct of the caller (`context: *const
//!   SkBuff<BPF_PROG_TYPE_SCHED_CLS>`), which it reads as bytes
//!   (`context.cast::<u8>()`), or the reference itself where it reads the
//!   fields.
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
//!   the kernel's terms for the call. Each declaration carries the compiler
//!   identity the kernel gives it (`rustc_diagnostic_item`):
//!   `polyasm_ebpf_helper_<name>` for a helper, `<name>` the entry of `enum
//!   bpf_func_id` without `BPF_FUNC_`, `polyasm_ebpf_kfunc_<name>` for a kfunc,
//!   `polyasm_ubpf_helper_<name>` for a helper of the uBPF runner,
//!   `polyasm_ebpf_arena_<access>` for the probe access the JIT emits for an
//!   arena pointer (`load`, `store`, `xchg`, `cmpxchg`, `fetch_add`,
//!   `fetch_and`, `fetch_or`, `fetch_xor`), `polyasm_ebpf_classic_<name>` for a
//!   kernel function the classic conversion calls (`BPF_EMIT_CALL` of
//!   `convert_bpf_extensions`) and for the packet loads `bpf_gen_ld_abs` calls
//!   in place of a legacy load, `polyasm_ebpf_loader_<loader>` and
//!   `polyasm_ebpf_ended` for the loader marks and [`ended`], and
//!   `polyasm_ebpf_unreachable_instruction` for [`unreachable_instruction`].
//!   Its signature spells the register each scalar of the prototype travels in:
//!   every scalar argument (`ARG_ANYTHING`, `ARG_CONST_SIZE`, a kfunc `int`)
//!   and every scalar answer (`RET_INTEGER`, a kfunc `int`, `u32` or `bool`) is
//!   a `u64`, and a helper the kernel types `RET_VOID` answers nothing. A body
//!   passes a 32-bit value through `u64::from` (`i64::from` for a signed one)
//!   and reads an answer through [`low32`] or `cast_signed` exactly where the
//!   source narrows it (a C `int`, `__u32` or `bool`); the helpers that answer
//!   an unknown number (`bpf_get_prandom_u32`, `bpf_ktime_get_ns`,
//!   `bpf_get_cgroup_classid`, `bpf_get_netns_cookie`,
//!   `bpf_get_current_pid_tgid`) read as arguments of the body. The helper and
//!   the kfuncs that move an object a field or a root types keep their foreign
//!   declaration in [`raw`]: [`bpf_kptr_xchg`], the graph insertions
//!   [`bpf_list_push_front`], [`bpf_list_push_back`] and [`bpf_rbtree_add`],
//!   the removals [`bpf_list_pop_front`], [`bpf_list_pop_back`],
//!   [`bpf_list_del`] and [`bpf_rbtree_remove`], and the peeks
//!   [`bpf_list_front`], [`bpf_list_back`] and [`bpf_rbtree_first`]. A body
//!   reads each such call through the Rust function of the same name in this
//!   module, generic over the object the BTF of the field or of the root names,
//!   which calls the declaration of [`raw`] with the raw pointers of the
//!   kernel's prototype (the field, the root, and the node at the offset `NODE`
//!   the `__contains` of the root gives); a body whose program does to the
//!   register what an owned value leaves unspelled calls the declaration of
//!   [`raw`] itself (`raw::bpf_kptr_xchg`), the raw form below.
//! - A legacy packet load (`r0 = *(u8 *)skb[off]`, `LD_ABS`) reads the byte at
//!   `off` of the packet slice and returns 0 where the packet ends before it,
//!   the exit the instruction carries.
//! - A program of the `verifier/*.c` arrays takes its description string,
//!   spelled in snake case, as its name.
//! - The eBPF programs of `lib/test_bpf.c` (the `INTERNAL` programs of
//!   `tests[]`, the programs its `.fill_helper` functions write and the
//!   programs of `tail_call_tests[]`) reach the kernel through
//!   `bpf_prog_select_runtime` alone, `bpf_check` uncalled, so each body
//!   carries the verdict `bpf_check` of the 7.3 tree gives the same
//!   instructions loaded by the privileged loader as the program type
//!   `test_bpf` names, a socket filter (`BPF_PROG_TYPE_SOCKET_FILTER`) whose
//!   `r1` holds its `struct __sk_buff` context, on the Kernel Safe and Express
//!   Data Path lanes, and the verdict of uBPF `validate` on the eBPF lane. Each
//!   verdict follows the rules of `kernel/bpf/verifier.c` the way the
//!   `verifier/*.c` translations read their raw instruction arrays: the
//!   encoding checks (`check_insn_fields`, `bpf_opcode_in_insntable`, the two
//!   halves of `ld_imm64`), the jump ranges and the last instruction
//!   (`check_subprogs`), the instructions no edge reaches (`check_cfg`), the
//!   reads of unwritten registers, the division by the immediate zero, the
//!   immediate shift past the width of its operation (`invalid shift 64`), the
//!   pointer arithmetic, the frame and context accesses and the instruction
//!   limit of the walk, with the `FLAG_*` flags of the row and the
//!   `.stack_depth` it gives. A program takes its description string, spelled
//!   in snake case, as its name; where two descriptions spell one name, a minus
//!   sign reads `neg`, `<` reads `lt` and `>` reads `gt` in both. A program
//!   whose two verdicts agree reads once, taking the socket filter context
//!   (`_context` where it leaves `r1` unread); a program whose verdicts part
//!   reads twice, the way a program both checkers judge reads: the uBPF reading
//!   under the name of the program, taking as an argument of the body each
//!   register the program reads unwritten (`ubpf_exec_ex` writes `r1`, `r2` and
//!   `r10` alone), and the kernel reading under the same name plus `_kernel`. A
//!   frame slot an atomic of the program addresses reads as a local atomic of
//!   the slot's width (`slot`), every plain access of the slot reading `load`
//!   and `store` with `Relaxed`, and `r10` reads as the address of `slot` plus
//!   the depth of the slot where the program reads the frame pointer itself;
//!   where the program also stores a narrower value into the slot, the frame
//!   reads as `MaybeUninit` of 8-byte words and `slot` as `from_ptr` on the
//!   address of the slot. The uBPF reading of a program that reads `r1` or `r2`
//!   unwritten takes the 0 both hold for a program uBPF runs without memory,
//!   and a comparison the width of its operands settles (`if w0 > 0xffffffff`,
//!   `if r1 < 0`) reads in the method form of the same comparison
//!   (`low32(r0).gt(&0xffffffff)`). The doc of each block states, for each
//!   program, its line, its description, the value its row expects (`{ { 0, 2 }
//!   }`) and the flags of its row.
//! - A program a `.fill_helper` of `lib/test_bpf.c` writes reads as the loop of
//!   the helper, the way [`classic`] reads the classic ones: Rust loops run the
//!   counters of the helper over their ranges ([`fill_pattern`] the two
//!   patterns of `__bpf_fill_pattern`), one turn per group of instructions the
//!   helper emits, and the turn spells that group, each operand the helper
//!   draws ([`pattern_value`], the generator of `__bpf_fill_ld_imm64_bytes`)
//!   and each value it expects ([`alu_result`], [`jmp_match`]) computed the way
//!   the helper computes it; a group the helper leaves out (`__bpf_alu_result`
//!   answering false) stays out of its turn. A helper whose groups name the
//!   registers in turn (`R0` to `R9`, the register pairs) or the shift amounts
//!   in turn reads as one group per register or amount through a local macro,
//!   each register under its own name and each constant the helper writes into
//!   an immediate as a `const` block. A program whose instructions reach the
//!   65536 of `UBPF_MAX_INSTS` reads on the eBPF lane as a body of [`ended`]
//!   alone, the load `validate` ends before it reads an instruction (`too many
//!   instructions (max 65536)`), beside its kernel reading under the same name
//!   plus `_kernel`. The doc of each block states the instruction count of each
//!   program: the programs past `BPF_MAXINSNS` (4096 instructions) form the
//!   huge bodies of the block, which the privileged loader loads up to the
//!   1000000 instructions of `BPF_COMPLEXITY_LIMIT_INSNS`, and the doc names
//!   each of them.
//! - A forward jump reads as an `if` around the instructions it skips, or as a
//!   `break` out of a labeled block that ends at its target (`'insn22` names
//!   the target instruction 22); a backward jump onto instructions that end in
//!   `exit` reads as those instructions placed after the jump. A run of jumps
//!   whose targets cross reads as a program counter `pc` the body steps one
//!   instruction at a time.
//! - A 64-bit comparison with an immediate sign-extends the 32-bit immediate
//!   the way a 64-bit move does, and a `w` comparison compares the low 32 bits
//!   with the 32 bits of the immediate.
//! - A map the program addresses (`r1 = map ll`, `BPF_LD_MAP_FD`, `&map` of a C
//!   program) reads as a `static` of the block of type [`BpfMap`], under the
//!   name the source gives the map in upper case, built from the attributes the
//!   loader creates the map with (`BpfMap::new(type, key_size, value_size,
//!   max_entries, map_flags)`, `.extra(map_extra)` and `.inner(&INNER)` for the
//!   inner map of a map of maps): the BTF map definition of the source, the
//!   `create_map` call of `test_verifier.c` for a fixup, or the
//!   `bpf_map_create` call of a `prog_tests/*.c` file. A map whose BTF value
//!   (`__type(value, struct ...)`) holds a special field (a kptr, a uptr, a
//!   `struct bpf_spin_lock`, `struct bpf_res_spin_lock`, `struct bpf_timer`,
//!   `struct bpf_wq`, `struct bpf_task_work`, `struct bpf_refcount`, a list or
//!   tree root or node) carries the `#[repr(C)]` struct of that value through
//!   [`BpfMap::value`], each field at the offset and width of its C member and
//!   each special field typed by its identity ([`Kptr`], [`KptrUntrusted`],
//!   [`PercpuKptr`], [`Uptr`], [`BpfSpinLock`], [`BpfResSpinLock`],
//!   [`BpfTimer`], [`BpfWq`], [`BpfTaskWork`], [`BpfRefcount`],
//!   [`BpfListHead`], [`BpfListNode`], [`BpfRbRoot`], [`BpfRbNode`]), the
//!   record (`btf_record`, `btf_parse_fields`) `check_map_access` reads; a kptr
//!   field names the struct of [`kernel`] it points to, or the local struct of
//!   the program (a `#[repr(C)]` struct of the block) for an object the program
//!   allocates, and a list or tree root names the struct and the offset of the
//!   node its `__contains` gives (`BpfListHead<NodeData, { offset_of!(NodeData,
//!   node) }>`). A body that takes the value of a lookup as an argument, the
//!   map the lookup names standing in its doc, takes it as `Option<&mut V>`
//!   (`Option<&V>` where the program leaves it unwritten) of that struct where
//!   the value holds a special field (`struct val` of `map_spin_lock` reads
//!   `Option<&mut Val>`), each access spelled on
//!   `ptr::from_mut(value).cast::<u8>()`, so the analysis reads the record from
//!   `V` the way it reads it from [`BpfMap::value`]; a map whose value holds no
//!   special field carries the value size alone. The register the `ld_imm64`
//!   writes reads as `&raw const MAP`, a `*const BpfMap` local under the name
//!   of the register or of the map, which every helper and kfunc that takes a
//!   map (`ARG_CONST_MAP_PTR`, `p__map`) takes as a `*const BpfMap`; a local
//!   function that receives the map from its caller takes the static the caller
//!   names as `&'static BpfMap` (`&MAP` at the call), the map the kernel holds
//!   non-null as `CONST_PTR_TO_MAP`. A program that reads the kernel struct of
//!   the map through it (`(struct bpf_htab *)&m_hash`, a
//!   `preserve_access_index` cast) reads it `cast` to the struct of [`kernel`]
//!   its map type answers (`*map->ops->map_btf_id`: [`kernel::BpfHtab`] for the
//!   hash maps, [`kernel::BpfArray`] for the array maps,
//!   [`kernel::BpfRingbufMap`] for the ring buffer and the struct of every
//!   other type), or to [`kernel::BpfMap`] where the source casts to `struct
//!   bpf_map`, and loads each field at its [`field`] offset in that struct, the
//!   first member `map` of each standing for its `struct bpf_map`;
//!   `check_ptr_to_map_access` (`kernel/bpf/verifier.c:6156` to `:6215`) admits
//!   the loads inside the struct for a loader that holds `CAP_PERFMON`, ends
//!   every store (`only read from bpf_htab is supported`) and types a pointer
//!   field it loads as the BTF pointer of its struct (`ringbuf->rb`). A program
//!   that moves the map pointer reads it `cast` to bytes. A lookup answers the
//!   `*mut u8` of the value, `value_size` bytes of the map the call names, the
//!   way the kernel types the answer from `reg->map_ptr`; a lookup in a map of
//!   maps answers the inner map, which the program hands on as a map through
//!   `cast`, and the scalar or null a program hands where a map stands reads as
//!   the raw pointer it holds.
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
//!   the global through a callback, whose parameters the helper fixes, reads it
//!   as a `static mut` of the block written through `&raw mut`.
//! - A `.rodata` string the program hands where the kernel takes a constant
//!   string (`ARG_PTR_TO_CONST_STR`: the `s2` of `bpf_strncmp`, the `fmt` of
//!   `bpf_snprintf`), which `check_arg_const_str`
//!   (`kernel/bpf/verifier.c:8577`) reads from the frozen value of the
//!   read-only map at its constant offset, reads as a `static` byte array of
//!   the block holding the bytes the loader freezes there (`static TARGET: [u8;
//!   8] = *b"EEEEEEE\0"`), or as a byte-string literal at the call where the
//!   source spells the string there, so the analysis reads the bytes up to the
//!   zero the way the kernel reads them.
//! - The frame array `___param` a format macro of `bpf_helpers.h` fills
//!   (`bpf_printk` past three arguments, `__bpf_vprintk`, `BPF_SNPRINTF`,
//!   `BPF_SEQ_PRINTF`, `bpf_stream_printk`) reads as a local `[u64; N]` of the
//!   frame, one 8-byte element per argument, whose address and size in bytes
//!   the call hands to the helper, so a call of zero arguments hands the
//!   address of the empty local and the size 0, the frame address the
//!   zero-length C array gives.
//! - An encoding the kernel ends before it walks a path (`check_cfg`, the
//!   reserved fields of an instruction, the two halves of `ld_imm64`, the
//!   offset of a `BPF_PSEUDO_MAP_VALUE` load at or past `value_size`) reads as
//!   a body of [`ended`] alone, after the instructions that precede it.
//! - Instructions no edge of the instruction graph reaches (an instruction past
//!   an `exit` or an unconditional jump that no jump or call targets) read as
//!   the block an `if` on [`unreachable_instruction`] guards, in the function
//!   that holds them, at the place the source spells them; where they follow
//!   the `exit` that ends the function, the block stands right before the Rust
//!   expression of that `exit`, since Rust spells nothing past a return. The
//!   program ends wherever the call stands in any of its functions, reached or
//!   unreached, the way `bpf_check_cfg` scans the whole instruction stream for
//!   an instruction its walk from the entry leaves unexplored (`unreachable
//!   insn 6`) and ends the load for every loader: the Kernel Safe and Express
//!   Data Path lanes read the call so. The eBPF lane reads uBPF `validate`,
//!   which admits such instructions, and there the call answers false, so no
//!   path enters the block.
//! - A direct load of a map value address (`BPF_LD_MAP_VALUE`, `r1 = map_value
//!   ll` with an offset) reads as the value of the array map the loader
//!   resolves, lent as `&mut [u8; N]`, moved by the offset.
//! - A semi-random immediate (`bpf_semi_rand_get`) reads as the first pattern
//!   of the generator with its random bits at zero (`0x000000ff00000000`, or
//!   its low 32 bits for a 32-bit immediate), the verdict resting on the
//!   instruction count alone.
//! - A map the program may only read (`BPF_F_RDONLY_PROG`, `.rodata`) lends its
//!   value as `&[u8; N]`, and a map the program may only write
//!   (`BPF_F_WRONLY_PROG`) lends it as `&mut MaybeUninit<[u8; N]>`, so a read
//!   of the value reads bytes the program holds unwritten.
//! - A lookup whose answer the program dereferences before any null check (the
//!   array map lookup the kernel holds non-null for a constant key below
//!   `max_entries`) reads as the foreign [`bpf_map_lookup_elem`] on the map and
//!   the key the program writes, and the access through the answer as a raw
//!   access.
//! - The frame access the kernel ends wherever it stands reads as [`ended`]
//!   too: a frame access at a constant offset that breaks the alignment of its
//!   size (`misaligned stack access`, the frame taking strict alignment for
//!   every loader) and a subtraction from the frame pointer (`R1 subtraction
//!   from stack pointer`); under `BPF_F_STRICT_ALIGNMENT` a misaligned access
//!   to a map value reads the same way (`misaligned value access`).
//! - A plain atomic (`lock *(u64 *)(r10 - 8) += r1`, the operations apart from
//!   `BPF_FETCH`) reads `Relaxed`, a load-acquire reads `Acquire` and a
//!   store-release reads `Release`; a plain load or store of the slot an atomic
//!   addresses reads `load` or `store` with `Relaxed`. An atomic through a
//!   pointer the program receives (the context, the packet, `flow_keys`, a
//!   socket, kernel memory) reads `from_ptr` on that pointer, and an atomic at
//!   an offset that breaks the alignment of its size reads as [`ended`], the
//!   kernel taking strict alignment for every atomic.
//! - A frame that a program addresses past 512 bytes takes the 512 bytes of
//!   `MAX_BPF_STACK`, so `r10` still reads as its length and an access below it
//!   lands outside the array.
//! - `may_goto` reads as a jump on an argument `exhausted: bool`, the state of
//!   the counter the kernel keeps in 8 hidden bytes of the frame.
//! - A program that reaches `may_goto` more than once (a loop, a batch of them,
//!   `can_loop`, `cond_break`) reads each `may_goto` as [`may_goto`] on an
//!   argument `count: u64`, the counter itself, which every step that falls
//!   through takes down by one: `can_loop` reads as `!may_goto(&mut count)` and
//!   `cond_break` as a `break` where [`may_goto`] answers true. A local
//!   function that loops on `may_goto` takes the counter of its own frame as a
//!   parameter.
//! - A helper that answers an unknown number reads as a call of its foreign
//!   declaration where the program calls it inside a loop ([`bpf_jiffies64`]),
//!   each call answering a number of its own.
//! - A local function the program hands to a helper (`bpf_loop`,
//!   `bpf_timer_set_callback`, the `ld_imm64` of `BPF_PSEUDO_FUNC`) reads as an
//!   `extern "C" fn` of the same block, passed by name.
//! - The context a program addresses through `r1` reads as a reference to the
//!   `#[repr(C)]` struct of its kernel layout, `&mut` where the program writes
//!   it, each struct carrying the compiler identity
//!   `polyasm_ebpf_context_<struct name>`: [`SkBuff`] (`struct __sk_buff`),
//!   [`XdpMd`], [`BpfSock`], [`BpfSockAddr`], [`BpfSockOps`], [`SkMsgMd`],
//!   [`SkReuseportMd`], [`BpfSockopt`], [`BpfSysctl`], [`BpfCgroupDevCtx`],
//!   [`BpfSkLookup`], [`PtRegs`], [`BpfPerfEventData`], [`BpfNfCtx`],
//!   [`TraceEntry`] (`struct trace_entry`), [`Syscall`] (the `ctx_in` of a
//!   `syscall` program), [`LircMode2`] (`polyasm_ebpf_context_lirc_mode2`, the
//!   `__u32` sample of a `lirc_mode2` program), and [`BpfRawTracepointArgs`]
//!   for the 8-byte argument array of a `raw_tp` program and of the BTF
//!   programs. The program type of the source chooses the struct, and the
//!   struct carries it as its const parameters: the program type (`PROG_TYPE`,
//!   the entry of `enum bpf_prog_type`) and the expected attach type
//!   (`EXPECTED_ATTACH_TYPE`, the entry of `enum bpf_attach_type`, 0 where the
//!   loader leaves it unset), as libbpf derives them from the `SEC()` of the
//!   program (`SkBuff<BPF_PROG_TYPE_SCHED_CLS>`,
//!   `BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_CONNECT>`)
//!   or as `.prog_type` and `.expected_attach_type` of a `verifier/*.c` program
//!   or the load of a `prog_tests/*.c` file state them; a local function that
//!   receives the context from callers of several program types takes the two
//!   parameters generically. An access at a field reads [`load8`] to
//!   [`store64`] on `ptr::from_ref(context).cast::<u8>()` at the value of the
//!   `offsetof` the source spells and at the width of the source's access, so a
//!   narrow or unaligned access stays narrow or unaligned through the bytes of
//!   the struct, the field named in the doc; a body whose program reads none of
//!   the fields opens with `let context = ptr::from_ref(context).cast::<u8>()`,
//!   the context pointer `r1` holds. The record of a `tracepoint` program reads
//!   as [`TraceEntry`] (`polyasm_ebpf_context_trace_entry`, `struct
//!   trace_entry` and the event fields past it, the 8192 bytes of
//!   `PERF_MAX_TRACE_SIZE`): `tp_prog_is_valid_access`
//!   (`kernel/trace/bpf_trace.c:1486` to `:1499`) admits a load alone, at a
//!   constant offset from 8 up to 8192 aligned to its size, the context moved
//!   by a constant offset counting from the start of the record, and the kernel
//!   ends a store, a load of the 8 bytes of the common header, a misaligned
//!   load, a variable offset and every helper or kfunc argument of memory on
//!   the record. The context of a `syscall` program reads as [`Syscall`]
//!   (`polyasm_ebpf_context_syscall`), the 65535 bytes (`U16_MAX`) of the user
//!   buffer `ctx_in`: `check_ctx_access` (`kernel/bpf/verifier.c:4931`) reads
//!   it as a region of memory, so the program loads and stores at any constant
//!   or variable offset and at any alignment inside the 65535 bytes, and so do
//!   the memory arguments of helpers and kfuncs, `syscall_prog_is_valid_access`
//!   (`kernel/bpf/syscall.c:6509`) admitting every offset below `U16_MAX`. Each
//!   of the two structs states the kernel's terms in its doc. Every entry takes
//!   the context of its program type as its first parameter, `_context` where
//!   the program leaves `r1` unread, so the program type and the expected
//!   attach type stand in the signature of the entry for the analysis to read
//!   (`get_func_proto`, `is_valid_access`, `check_return_code` and
//!   `can_be_sleepable` follow them). A body of [`ended`] alone (a load the
//!   loader or the kernel ends before it walks the program, an access the
//!   program type ends wherever it stands) takes the context of the program it
//!   loads all the same. An extension program (`freplace`,
//!   `BPF_PROG_TYPE_EXT`), which the kernel walks as a program of the type of
//!   its target (`resolve_prog_type`), takes the context struct of the program
//!   type and expected attach type of the target program, followed by the
//!   arguments of the target prototype; a target that takes the context as an
//!   argument hands it in that place, so the context stands at the place of
//!   that argument alone (`new_get_skb_ifindex`, which replaces `int
//!   get_skb_ifindex(int val, struct __sk_buff *skb, int var)` of the `tc`
//!   program `test_pkt_access`, takes `val: i32`, `skb:
//!   &SkBuff<BPF_PROG_TYPE_SCHED_CLS>` and `var: i32`). An extension program
//!   loaded without an attach target (`attach_prog_fd` 0) keeps
//!   `BPF_PROG_TYPE_EXT` in its context. A local function that receives the
//!   context from its caller, a global function of `__arg_ctx` among them,
//!   takes the typed pointer of the context of its caller (`*const
//!   SkBuff<BPF_PROG_TYPE_SCHED_CLS>`), generic over the context struct
//!   (`*const C`) where callers of several program types reach it, as
//!   `btf_check_func_arg_match` reads the context argument of a global function
//!   against the program type of its caller; a frame struct or a callback
//!   context that keeps the context pointer (`struct loop_ctx` of
//!   `progs/setget_sockopt.c`) holds the same typed pointer. The sample of a
//!   `lirc_mode2` program reads as [`LircMode2`], whose doc states the kernel's
//!   terms (`lirc_mode2_is_valid_access` admits the 4-byte load at 0 alone),
//!   and the helpers of the program type take it as the context
//!   (`ARG_PTR_TO_CTX` of `bpf_rc_keydown`, `bpf_rc_pointer_rel` and
//!   `bpf_rc_repeat`). A classic program reads the socket buffer the classic
//!   socket filter hands it (`bpf_convert_filter`, `net/core/filter.c:584`,
//!   moves the `struct sk_buff` of `BPF_REG_ARG1` into `BPF_REG_CTX` at `:623`)
//!   as the packet slice, `BPF_LEN` and the ancillary arguments the classic
//!   reading of [`classic`] names, and a seccomp filter the `struct
//!   seccomp_data` its hook hands it; `bpf_check_classic` (`:1079`) checks the
//!   instructions and the eBPF verifier leaves the converted program unwalked,
//!   so a classic entry takes no eBPF context. A uBPF program reads the memory
//!   the runner hands it (`ubpf_exec_ex`, `vm/ubpf_vm.c:850` and `:851`: `r1`
//!   the address of `mem`, `r2` its length) as the bytes of its `-- mem`
//!   section (`mem: &[u8; N]`, the length the `N` of the array), and `validate`
//!   reads no program type, so a uBPF entry takes that memory where the program
//!   reads `r1` and nothing where it leaves `r1` unread.
//! - A BTF program (`tp_btf`, `fentry`, `fexit`, `fmod_ret`, `lsm`,
//!   `lsm_cgroup`, `struct_ops`, `iter`) and a `raw_tp` program take their
//!   context alone in `r1`, so the body takes the [`BpfRawTracepointArgs`] of
//!   the program and reads every argument from it. `N` counts the arguments of
//!   the BTF prototype of the attach target (the `TP_PROTO` of a tracepoint,
//!   the function of an `fentry`, the hook of an `lsm` program, the member of a
//!   `struct_ops` map), plus the return slot an `fexit`, `fmod_ret`, `lsm` or
//!   `lsm_cgroup` program reads past the arguments of a target that returns a
//!   value (`btf_ctx_access`, `kernel/bpf/btf.c:6902`, `arg == nr_args`); an
//!   `iter` program counts the fields of `struct bpf_iter__<target>` (`meta`
//!   and the object, `fd`, `uid` or `bucket` each in an 8-byte slot). A
//!   `raw_tp` program whose `SEC()` names no tracepoint (`SEC("raw_tp")`,
//!   `SEC("?raw_tp")`, `SEC("raw_tp.w")`) counts the 12 slots of
//!   `MAX_BPF_FUNC_ARGS` (`include/linux/bpf.h:973`), the reads
//!   `bpf_tracing_ctx_access` (`include/linux/bpf.h:3164`) admits at load
//!   through `raw_tp_prog_is_valid_access` and
//!   `raw_tp_writable_prog_is_valid_access` (`kernel/trace/bpf_trace.c:1800`,
//!   `:1843`); the kernel holds the bytes the program reaches
//!   (`max_ctx_offset`, `kernel/bpf/verifier.c:4922`) against the arguments of
//!   a tracepoint at attach alone (`bpf_probe_register`,
//!   `kernel/trace/bpf_trace.c:2195`). The program reads argument `i` at `8 *
//!   i` at the width the prototype gives it: [`load8`] for `bool`, `char` and
//!   `u8`, [`load16`] for `u16`, [`load32`] for `int`, `u32` and an `enum`, and
//!   [`load64`] for a pointer and the 8-byte scalars; a pointer reads as the
//!   pointer type of its trust (the reading of BTF pointers below), a trusted
//!   task as a reference to [`kernel::TaskStruct`] lent from its [`Trusted`]
//!   pointer (`task_argument` for the operators of a `sched_ext` scheduler),
//!   and the `meta` of an `iter` program as the [`Trusted`] pointer to
//!   [`kernel::BpfIterMeta`] whose `seq` and `seq_num` the program reads as
//!   fields, the object past it as the [`nullable_argument`] the kernel types
//!   `PTR_TO_BTF_ID_OR_NULL | PTR_TRUSTED` (`bpf_iter_reg` `ctx_arg_info`), and
//!   the `key` and the `value` of a map element iterator (`PTR_TO_BUF |
//!   PTR_MAYBE_NULL`, `MEM_RDONLY` on the key) as [`buffer_argument`] and
//!   [`buffer_argument_mut`] of the key and value size of the map the program
//!   attaches to; a load the source states before any attach reads the pointer
//!   [`kernel_pointer`] makes of the 8 bytes of the field, the kernel holding
//!   the bytes the program reaches against the map at attach
//!   (`kernel/bpf/map_iter.c:100` to `:131`). The return slot of an `lsm`
//!   program (`BPF_LSM_MAC`), the `int ret` its `BPF_PROG` names past the
//!   arguments of the hook, reads from its context slot as an `int` argument,
//!   [`load32`] at `8 * i` taken on its low 32 bits, signed, and the kernel
//!   types the load as a scalar inside the range of the hook (`is_retval`,
//!   `kernel/bpf/btf.c:6948`, through `get_func_retval_range`): `[-MAX_ERRNO,
//!   0]` (`[-4095, 0]`), and `[0, 1]` for a hook of `bool_lsm_hooks`
//!   (`bpf_lsm_get_retval_range`, `kernel/bpf/bpf_lsm.c:452`). The context of
//!   an `lsm` and an `lsm_cgroup` program carries the hook its `SEC()` names
//!   (`lsm/<hook>`, `lsm.s/<hook>`, `lsm_cgroup/<hook>`) as its fourth
//!   parameter `HOOK`, the marker of [`lsm`] named after the `LSM_HOOK` line of
//!   `include/linux/lsm_hook_defs.h` under the compiler identity
//!   `polyasm_ebpf_lsm_<hook>` (`lsm/file_mprotect` reads
//!   `BpfRawTracepointArgs<4, BPF_PROG_TYPE_LSM, BPF_LSM_MAC,
//!   lsm::FileMprotect>`): the attach target the kernel reads from
//!   `attach_btf_id` (the BTF function `bpf_lsm_<hook>`), the way
//!   `EXPECTED_ATTACH_TYPE` carries the attach type. The compiler reads the
//!   range of the return slot from the hook identity the way
//!   `bpf_lsm_get_retval_range` reads it from `attach_btf_id`: `[0, 1]` for a
//!   hook of `bool_lsm_hooks` (`kernel/bpf/bpf_lsm.c:422`), `[-MAX_ERRNO, 0]`
//!   for every other `int` hook, and a `void` hook (`void_lsm_hooks`,
//!   `kernel/bpf/bpf_lsm.c:436`) leaves the slot out of the context and admits
//!   any exit of a `BPF_LSM_MAC` program (`program_returns_void`,
//!   `kernel/bpf/verifier.c:17555`); an `lsm_cgroup` program exits inside `[0,
//!   1]`, and inside `[1, 1]` on a `void` hook (`return_retval_range`,
//!   `kernel/bpf/verifier.c:17444`). The context of an `iter` program carries
//!   the target its `SEC()` names (`iter/<target>`, `iter.s/<target>`) as its
//!   fourth parameter `HOOK`, the marker of [`iter`] named after the target
//!   `bpf_iter_reg` registers (the `DEFINE_BPF_ITER_FUNC` line of the target)
//!   under the compiler identity `polyasm_ebpf_iter_<target>` (`iter/tcp` reads
//!   `BpfRawTracepointArgs<3, BPF_PROG_TYPE_TRACING, BPF_TRACE_ITER,
//!   iter::Tcp>`): the attach target the kernel reads from `attach_btf_id` (the
//!   BTF function `bpf_iter_<target>`, `bpf_iter_prog_supported`,
//!   `kernel/bpf/bpf_iter.c:337`), the way the hook of an `lsm` program rides
//!   on the same parameter. The compiler reads the helpers the program reaches
//!   from the target identity the way `bpf_iter_get_func_proto`
//!   (`kernel/bpf/bpf_iter.c:370`) reads them from `attach_btf_id`:
//!   `bpf_setsockopt` and `bpf_getsockopt` for a `tcp` and a `unix` iterator
//!   (`bpf_iter_tcp_get_func_proto`, `net/ipv4/tcp_ipv4.c:3617`;
//!   `bpf_iter_unix_get_func_proto`, `net/unix/af_unix.c:3913`).
//! - An access at a constant offset of the unmoved context that the program
//!   type ends wherever it stands reads as [`ended`]: a field the type hides, a
//!   size or an offset inside a field outside the accesses the field admits,
//!   the padding and the bytes past the struct, a write to a field the type
//!   keeps read-only (`invalid bpf_context access`, `size 4 must be 8`), an
//!   access that breaks the alignment of its size under
//!   `BPF_F_STRICT_ALIGNMENT` (`misaligned context access`), and, in a body of
//!   the unprivileged loader, an access the program type admits for the
//!   privileged loader alone (`data` and `tstamp` of a `cgroup/skb` program,
//!   which the unprivileged loader ends as `invalid bpf_context access`), the
//!   plain body of the privileged loader spelling the access itself. An access
//!   through a context pointer the program moves spells the move, and so do an
//!   atomic on the context and a store of a pointer into it, whose [`address`]
//!   stands for the leak the unprivileged loader ends (`R1 leaks addr`).
//! - The packet of a program type that keeps it read-only (`lwt_in`, `lwt_out`)
//!   reads as `&[u8]`, so a store into it writes through a shared reference
//!   (`cannot write into packet`). A field of a kernel object the program
//!   reaches through a pointer of the context (`ctx->skb->len`,
//!   `ctx->state->pf` of a `netfilter` program) reads as a shared reference to
//!   the field, written the same way (`only read is supported`), and a pointer
//!   the kernel answers as untrusted memory (`ctx->skb->data`) reads as a raw
//!   pointer argument. The `skb` a `netfilter` program hands on
//!   (`bpf_dynptr_from_skb((struct __sk_buff *)ctx->skb, ...)`) reads as the
//!   [`kernel::SkBuff`] pointer [`kernel_pointer`] makes of the 8 bytes it
//!   loads at 8 of the context, the register the source passes.
//! - `skb->flow_keys` reads as the [`BpfFlowKeys`] pointer [`kernel_pointer`]
//!   makes of the 8 bytes the program loads at 144 of the context
//!   (`PTR_TO_FLOW_KEYS`, non-null), each access through it a [`load8`] to
//!   [`store64`] on the pointer cast to bytes; the buffer of a writable raw
//!   tracepoint reads as `&mut [u8; 8]`, the bytes of `struct
//!   bpf_testmod_test_writable_ctx`.
//! - The socket a pointer field of the context answers reads as the pointer
//!   [`kernel_pointer`] makes of the 8 bytes the program loads from the field,
//!   at the place the source loads it, typed by the kind and the null-ness the
//!   `is_valid_access` of the program type gives the field
//!   (`net/core/filter.c`, `kernel/bpf/cgroup.c`):
//!   `kernel_pointer::<SockCommon>(load64(ctx, 168))` for `skb->sk`
//!   (`PTR_TO_SOCK_COMMON_OR_NULL`) and the same at 48 for `migrating_sk` of
//!   `struct sk_reuseport_md`, and `kernel_pointer::<Socket>` for the `sk` of
//!   `struct bpf_sock_addr` (64), `struct sk_msg_md` (72), `struct bpf_sockopt`
//!   (0) and `struct sk_reuseport_md` (40), each `PTR_TO_SOCKET` and non-null,
//!   and for the `sk` of `struct bpf_sock_ops` (184) and `struct bpf_sk_lookup`
//!   (0), each `PTR_TO_SOCKET_OR_NULL`; the analysis reads the kind and the
//!   null-ness from the context struct and the offset of the load, so a body
//!   takes the context and never the socket as an argument. The `sk` of the
//!   `iter/sockmap` context reads through [`nullable_argument`] as
//!   `kernel::Sock` (`PTR_TO_BTF_ID_OR_NULL | PTR_TRUSTED`,
//!   `net/core/sock_map.c:1979`), and every other scalar field a body uses
//!   (`op` of `struct bpf_sock_ops`, `level` of `struct bpf_sockopt`) reads at
//!   its offset of the context the same way. A local function that receives the
//!   context from its caller takes the typed pointer (`*const
//!   SkBuff<BPF_PROG_TYPE_SCHED_CLS>`), generic over the two const parameters
//!   where callers of several attach types reach it and over the context struct
//!   (`*const C`) where callers of several program types reach it (`check` of
//!   `progs/test_check_mtu.c` from `xdp` and `tc` programs), and hands it to a
//!   helper or kfunc that takes the context through `cast`, the register the
//!   caller passes. The socket a helper answers takes the kind of the helper's
//!   answer: [`Socket`] from [`bpf_sk_lookup_tcp`], [`bpf_sk_lookup_udp`],
//!   [`bpf_sk_fullsock`] and [`bpf_get_listener_sock`], [`SockCommon`] from
//!   `bpf_skc_lookup_tcp`, [`TcpSock`] (`PTR_TO_TCP_SOCK`) from
//!   [`bpf_tcp_sock`], and [`XdpSock`] (`PTR_TO_XDP_SOCK`) from a lookup in an
//!   `xskmap`. Each is checked with `is_null`; a helper that takes any kind
//!   (`ARG_PTR_TO_SOCK_COMMON`, [`bpf_sk_release`] among them) takes
//!   [`SockCommon`], which a narrower kind reaches through `cast`, and an
//!   access at a field reads [`load8`] to [`load64`] on the pointer cast to
//!   bytes at the value of the `offsetof` the source spells, in `struct
//!   bpf_sock` (80 bytes), `struct bpf_tcp_sock` (112 bytes) or `struct
//!   bpf_xdp_sock` (4 bytes) as the kernel types the pointer.
//! - An access at a constant offset of a socket that the kernel ends from the
//!   type of the pointer wherever it stands reads as [`ended`]: a field of the
//!   full socket read through a `sock_common` pointer (`invalid sock_common
//!   access`), a size or an offset inside a field outside the accesses the
//!   field admits and the bytes past the struct (`invalid sock access`,
//!   `invalid tcp_sock access`), and a field the attach type of a `cgroup/sock`
//!   program hides (`invalid bpf_context access`). So does a helper call the
//!   program type ends wherever it stands (`cannot update sockmap in this
//!   context`), and a helper call on a map whose type
//!   `check_map_func_compatibility` closes to the helper (`cannot pass map_type
//!   1 into func bpf_get_local_storage`).
//! - A global variable a program hands to a helper as a key (`&zero`) reads as
//!   a shared reference argument, passed through `ptr::from_ref`.
//! - A program that moves packet pointers reads its packet through the raw
//!   pointer range of the slice (`as_ptr_range`, or `as_mut_ptr_range` where
//!   the program writes the packet): `data` reads as its start and `data_end`
//!   as its end, so a moved packet pointer compares with `data_end` as a raw
//!   pointer, the comparison with the length the packet reading above names,
//!   and `data_end - data` reads as the difference of the two addresses. A
//!   packet pointer the program spills reads as a frame local of the pointer,
//!   and as an atomic of its address where the program applies an atomic to the
//!   slot.
//! - The `optval` buffer of a `cgroup/getsockopt` or `cgroup/setsockopt`
//!   program reads as the packet does: the slice the caller passes (`optval:
//!   &mut [u8]`, `&[u8]` where the program leaves it unwritten), `optval` as
//!   its start and `optval_end` as its end, so an access through `optval`
//!   before its comparison with `optval_end` lands outside the slice where the
//!   buffer holds fewer bytes.
//! - The buffer of an XDP program that reads `data_meta` reads as one slice
//!   (`buffer: &mut [u8]`) holding the metadata and the packet: `data_meta`
//!   reads as its start, `data_end` as its end and `data` as the pointer `meta`
//!   bytes past the start, `meta` an argument the body bounds by the length of
//!   the buffer (`meta.min(buffer.len())`), the order `data_meta <= data <=
//!   data_end` the kernel keeps.
//! - A legacy packet load of 1, 2 or 4 bytes at `off` (`LD_ABS`) or at `src +
//!   off` (`LD_IND`, the sum taken on 32 bits) reads [`legacy_load`], which
//!   answers the bytes in network order or `None` for the exit with `r0 = 0`
//!   the instruction carries; the load writes `r0` and leaves `r1` to `r5`
//!   unwritten the way a helper call does. A legacy load of 8 bytes (`unknown
//!   opcode`), a legacy load in a callback or in a local function the callback
//!   reaches (`cannot use BPF_LD_[ABS|IND] within callback`) and a legacy load
//!   in a local function whose BTF returns `void` (`LD_ABS is only allowed in
//!   functions that return 'int'`) read as [`ended`]. A legacy load in a global
//!   function, which takes the context alone, reads [`skb_load`] on that
//!   context: the call of the kernel function `bpf_gen_ld_abs`
//!   (`net/core/filter.c:9392`) writes in place of the load, which answers the
//!   bytes in network order or `None` for the same exit.
//! - The exit of a program type that bounds its return value reads as
//!   [`bounded`] on `r0` with the range of the type (`[0, 1]` for
//!   `cgroup/sock`, `cgroup/dev`, `lsm_cgroup` and `netfilter`), which answers
//!   `r0` inside the range and ends outside it (`At program exit the register
//!   R0 has smin=2 smax=2 should have been in [0, 1]`, `R0 is not a known
//!   value`); the argument of `bpf_set_retval` reads as [`bounded32`] on its
//!   low 32 bits with the range of the hook (`[-4095, 0]`).
//! - Under `BPF_F_STRICT_ALIGNMENT` a packet access whose offset from the
//!   packet start, plus the 2 bytes of `NET_IP_ALIGN`, breaks the alignment of
//!   its size reads as [`ended`] (`misaligned packet access`), on the path that
//!   reaches it.
//! - A kernel variable the program addresses (`__ksym`, the `ld_imm64` of
//!   `BPF_PSEUDO_BTF_ID`) reads as a shared reference argument of its type,
//!   under the kernel's own name. A per-CPU kernel variable (a symbol of
//!   `.data..percpu`, which `__check_pseudo_btf_id` types `PTR_TO_BTF_ID |
//!   MEM_PERCPU`) reads as a `static` of the block of type [`PerCpu`] (the
//!   compiler identity `polyasm_ebpf_ksym_percpu`) of its type, a struct of
//!   [`kernel`] for a struct (`static RUNQUEUES: PerCpu<kernel::Rq> =
//!   PerCpu::new()`), under the kernel's name in upper case; the program hands
//!   its address (`&raw const RUNQUEUES`) to [`bpf_per_cpu_ptr`] and
//!   [`bpf_this_cpu_ptr`], and `bpf_ksym_exists` of a weak one reads as the
//!   comparison of that address with zero.
//! - The outgoing argument slots (`*(u64 *)(r11 - 8)` to `r11 - 56`) hold the
//!   arguments 6 to 12 of the next local call, which reads them as the
//!   parameters of the Rust function, and a local function reads its incoming
//!   slots (`r11 + 8` on) as those parameters. A call whose callee takes an
//!   argument the program leaves unwritten or ended (`callee expects 7 args,
//!   stack arg1 is not initialized`), and an access through `r11` outside that
//!   use (`R11 is invalid`, a load past a store or a call), read as [`ended`],
//!   the way a read of an unwritten register does.
//! - A global function (a function the BTF of the program marks global, the
//!   `__weak` and global `__noinline` functions) reads as a Rust function of
//!   the block that opens with a call of [`global`], which the kernel checks
//!   once for every argument its prototype admits and whose calls it checks
//!   against that prototype alone; a `static` function (`static`, `__hidden`,
//!   every local function of a program without BTF) opens without it and takes
//!   the arguments of each call that reaches it: a pointer to a scalar or a
//!   struct reads as a raw pointer to the pointee the source types, which the
//!   kernel takes as null or as memory of the size of the pointee (a local
//!   `#[repr(C)]` struct of the fields the source names, `*mut u32` for `u32
//!   *`, `*mut i32` for `int *`, and `*mut U8` for `u8 *` and `unsigned char
//!   *`, the byte [`U8`] of the compiler identity `polyasm_ebpf_u8`, apart from
//!   the byte pointer `*mut u8` that spells `void *`), a pointer of the context
//!   type of the program or `__arg_ctx` as the unmoved context, `__arg_nonnull`
//!   as a reference, `__arg_trusted` as a reference to the kernel object,
//!   `__arg_trusted __arg_nullable` as an `Option` of that reference, and
//!   `__arg_untrusted` as a raw pointer whose loads read
//!   [`bpf_probe_read_kernel`], the probe load the kernel translates them to. A
//!   global function the program calls on a dead path alone stays outside the
//!   check, the way the kernel leaves it unwalked.
//! - A global variable of `.rodata` (`const volatile`), which the loader
//!   freezes before the load, reads as a `const` of the value the program gives
//!   it, and as a shared reference argument where the program takes its
//!   address; a `.bss` or `.data` variable a global function reaches with no
//!   parameter reads as a `static mut` of the block. A private section of a
//!   lock and a root or head that a callback reaches (`.data.A` to `.data.C` of
//!   `progs/bpf_qdisc_fq.c`) reads as a `static mut` of the `#[repr(C)]` struct
//!   of the section, its lock a [`BpfSpinLock`] and its root or head a
//!   [`BpfRbRoot`] or [`BpfListHead`] of its `__contains`, each field reached
//!   through `&raw mut` on its place, the address the `ld_imm64` of the section
//!   moved by the offset of the field.
//! - A kernel struct a program reads through BTF reads as the `#[repr(C)]`
//!   struct of the module [`kernel`] under the compiler identity
//!   `polyasm_ebpf_btf_<struct name>`, laid out as the configured 7.3 tree lays
//!   it out (`kernel73-build`, with the options of
//!   `tools/testing/selftests/bpf/config` and
//!   `tools/testing/selftests/sched_ext/config` set over it): each field the
//!   programs read at its offset in the width of its kernel type, a pointer
//!   field as the 8 bytes of the address it holds (`u64`, read as a pointer
//!   through [`kernel_pointer`]), a bitfield as the byte that holds it with its
//!   bits named in the doc (`sk_kern_sock` 574 (bit 1)), the bytes between the
//!   fields standing as byte arrays named by their offset, so the size of the
//!   struct is the size of the kernel struct (`struct task_struct` reads as
//!   [`kernel::TaskStruct`], with `struct sched_ext_entity` as
//!   [`kernel::SchedExtEntity`]); a struct the kernel defines inside a source
//!   file (`struct bpf_htab` of `kernel/bpf/hashtab.c`, `struct bpf_mem_cache`
//!   of `kernel/bpf/memalloc.c`, `struct kallsym_iter` of `kernel/kallsyms.c`)
//!   reads the same way, its doc naming that file. A pointer argument of a BTF
//!   program whose pointee is a kernel struct reads as [`kernel_pointer`] of
//!   the 8 bytes of its slot, a raw pointer to the struct (`struct socket
//!   *sock` at 0 reads `load64(context, 0)` as `*const kernel::Socket`), and a
//!   map pointer the program receives from the kernel (`struct bpf_map *` of a
//!   hook or of an iterator) as a raw pointer to [`kernel::BpfMap`]. A program
//!   reaches a field by name and the loader relocates the access against the
//!   BTF of the running kernel (CO-RE), so the verdict follows the field: a
//!   trusted pointer reads as a reference to the struct and its loads as reads
//!   of the fields, and every other BTF pointer reads as a raw pointer to the
//!   struct, `*const kernel::Sock`, whose loads read the probe load at the
//!   [`field`] offset of the member the source names (`field!(Sock,
//!   __sk_common.skc_family)`), `&ptr->member` reading [`field_of`].
//! - A BTF pointer reads as the type of the trust and the ownership the kernel
//!   gives it, each type generic over the struct of [`kernel`] it points to and
//!   carrying its compiler identity. [`Trusted`] (`polyasm_ebpf_trusted`,
//!   `PTR_TO_BTF_ID | PTR_TRUSTED`) holds a pointer argument of a `tp_btf`,
//!   `iter` or `struct_ops` program and of an `lsm` program outside the hooks
//!   of `untrusted_lsm_hooks` (`prog_args_trusted`, `kernel/bpf/btf.c:6669`;
//!   `btf_ctx_access`, `kernel/bpf/btf.c:7065`), read through
//!   [`trusted_argument`], or through [`nullable_argument`] as an `Option`
//!   where the kernel adds `PTR_MAYBE_NULL` (an argument named `__nullable`, an
//!   argument `raw_tp_null_args` marks). [`Rcu`] (`polyasm_ebpf_rcu`,
//!   `PTR_TO_BTF_ID | MEM_RCU`) holds a field that `BTF_TYPE_SAFE_RCU` lists
//!   (`kernel/bpf/verifier.c:5869`), loaded through a trusted or RCU pointer
//!   inside an RCU read region, read through [`rcu_pointer`] on the field
//!   (`task->cgroups->dfl_cgrp` reads `rcu_pointer(task.cgroups)` and then
//!   `rcu_pointer(cgroups.dfl_cgrp)`, `check_ptr_to_btf_access`,
//!   `kernel/bpf/verifier.c:6115`). A field `BTF_TYPE_SAFE_TRUSTED` lists
//!   (`bprm->file`, `file->f_inode`, `meta->seq`, `kernel/bpf/verifier.c:5909`
//!   to `:5924`) reads as the [`Trusted`] pointer [`trusted_pointer`] makes of
//!   the field the program loads through the [`Trusted`] deref, a field
//!   `BTF_TYPE_SAFE_TRUSTED_OR_NULL` lists (`dentry->d_inode`, `socket->sk`,
//!   `kernel/bpf/verifier.c:5926` to `:5937`) as the `Option` of that pointer
//!   [`nullable_pointer`] makes, `None` for null (`:6111`), and the bytes of an
//!   array field of a trusted struct (`bprm->buf`) as the elements of the field
//!   through the deref, each a load the kernel admits inside the struct.
//!   [`Referenced`] (`polyasm_ebpf_referenced`, `ref_obj_id`) holds an argument
//!   of a `struct_ops` member the kernel tags `__ref`, whose reference
//!   `do_check_common` acquires at the entry (`kernel/bpf/verifier.c:19624`),
//!   read through [`referenced_argument`], and the answer of a kfunc the kernel
//!   registers with `KF_ACQUIRE` (`acquire_reference`,
//!   `kernel/bpf/verifier.c:14153`): the declaration answers
//!   `Option<Referenced<'static, T>>` for `KF_RET_NULL`, `None` for null, so
//!   the null check reads `let Some(p) = ... else`. The program hands it on, by
//!   value, to a kfunc the kernel registers with `KF_RELEASE` (its parameter a
//!   `Referenced`), to [`bpf_kptr_xchg`] (`Some(p)`) or a graph insertion
//!   ([`bpf_list_push_front`], [`bpf_list_push_back`], [`bpf_rbtree_add`]), or
//!   through [`Referenced::into_raw`] to the return of the member, on every
//!   path to `exit`, the load ending at an exit that still holds it
//!   (`check_reference_leak`, `kernel/bpf/verifier.c:10593`). The old kptr
//!   [`bpf_kptr_xchg`] answers and the object a graph removal answers read as
//!   the [`Referenced`] object the program owns again (`None` for null). A raw
//!   pointer the program owns again through a declaration of [`raw`] and a
//!   reference the program hands to a release kfunc a second time or past its
//!   release (`release kfunc expects referenced PTR_TO_BTF_ID`) read through
//!   [`Referenced::from_raw`], the form the Rust ownership leaves to the
//!   analysis. Every kfunc the kernel registers with `KF_ACQUIRE` answers the
//!   [`Referenced`] object of the struct of [`kernel`] its BTF prototype
//!   returns (`struct cgroup` reads [`kernel::Cgroup`], `struct bpf_cpumask`
//!   [`kernel::BpfCpumask`], `struct nf_conn___init` [`kernel::NfConnInit`],
//!   `struct prog_test_ref_kfunc` [`kernel::ProgTestRefKfunc`], the `int`
//!   memory of `bpf_kfunc_call_test_acq_rdonly_mem` `i32`), as an `Option`
//!   where it adds `KF_RET_NULL`, and every kfunc it registers with
//!   `KF_RELEASE` takes that object by value (`bpf_ct_insert_entry`, which
//!   carries both flags, takes the `NfConnInit` and answers the `NfConn`). The
//!   kernel takes every pointer argument of a kfunc trusted and non-null
//!   (`check_kfunc_args`, `kernel/bpf/verifier.c:12745` to `:12760` and
//!   `:13094` to `:13115`: the flag `KF_TRUSTED_ARGS` of earlier trees stands
//!   as the rule for every kfunc, and `KF_RCU` admits an RCU pointer beside
//!   it), so an object argument reads as `&kernel::T`, lent through
//!   [`Trusted::get`], [`Rcu::get`], the deref of a [`Referenced`] or the
//!   trusted answer of a helper, and a raw pointer the program hands there (a
//!   kptr it loads, a pointer it moves, a frame address) through
//!   [`kernel_object`], the register whose trust and null-ness the kernel
//!   checks at the call. A helper takes a BTF argument as its proto types it:
//!   an argument the proto admits null for (`ARG_PTR_TO_BTF_ID_OR_NULL` of
//!   [`bpf_cgrp_storage_get`]) reads as `Option<&kernel::T>`, `Some` of the
//!   object lent the same way and [`nullable_object`] of a raw pointer the
//!   program loads, `None` for null; a kfunc that takes the context the kernel
//!   hands the program (`struct hid_bpf_ctx *` of the `hid_bpf_*` kfuncs) takes
//!   it as `&kernel::T` of the [`Trusted`] argument or of the [`Referenced`]
//!   context. A body takes one of two forms for each reference, chosen by what
//!   the program does with the register that holds it. The owned form is the
//!   default: where the program keeps the reference in its register from the
//!   acquire to the release or the hand-off, the body binds the [`Referenced`]
//!   itself, reads the null check of the source as `let Some(p) = ... else`
//!   (`if let Some(p)` where both sides of the check continue, an `Option`
//!   local where the program writes the register on some paths and checks it
//!   later), hands `&p` (or a field of it, `&mask.cpumask` for the `struct
//!   cpumask` at the start of a `struct bpf_cpumask`) to a kfunc that takes the
//!   object and `p.as_ptr()` to one that takes raw memory, reads its fields
//!   through the deref, and moves `p` into the release, into a local function
//!   that takes it by value (a `static` function of the source, which also
//!   answers a reference by value where it hands one to its caller through an
//!   out-pointer), into [`bpf_kptr_xchg`] as `Some(p)` with the field the
//!   program names (`&raw mut v.field` of a value the body takes as its struct,
//!   [`member`] of a raw pointer), or into a graph insertion with the root the
//!   program names, the owned answer of an exchange or a removal binding the
//!   same way (`if let Some(old) = bpf_kptr_xchg(...)`, a labeled block that
//!   answers the reference it ends with where several paths reach one release);
//!   a reference the program leaks stays bound to the end of the body, and a
//!   register the program overwrites with a second acquire reads as a second
//!   binding that shadows the first, which stays held. The raw form stays where
//!   the program does to the register what an owned value leaves unspelled: a
//!   call or a release of the register before its null check, a second release
//!   or an access past the release, a move of the register by an offset (the
//!   address of a field, `&f->node` or `&f->lock`, and a negative or variable
//!   offset), a store of the register into a frame slot a callback or the
//!   caller reads, two registers that hold the same reference at once (`r6 =
//!   r0` in the raw instructions of `verifier/calls.c`), a release as an object
//!   of another type, an exchange whose destination the program moves by a
//!   register or computes off a field (`r3 + r2`), an object the program uses
//!   past its insertion into a graph (the non-owning reference the kernel
//!   leaves until the unlock, removed or read under the lock) or past its
//!   exchange into a kptr field (the per-CPU object `bpf_this_cpu_ptr` reads
//!   past the exchange), an object a frame array or a register several paths
//!   write holds (`nodes[i][j]`), and the lock and misuse programs of a graph
//!   whose nodes or roots the program addresses at another offset than the
//!   `__contains` gives (`check!` of `progs/linked_list_fail.c`). There the
//!   body reads the answer through `map_or(ptr::null_mut(),
//!   Referenced::into_raw)` (or `into_raw` where the kfunc answers non-null)
//!   and hands the register to the release through [`Referenced::from_raw`], so
//!   the program the kernel ends for a leak, a double release, a release before
//!   the null check or a release of a moved pointer keeps its own instructions;
//!   the kernel tracks the reference on the register, which the analysis
//!   follows through both forms. An object the program allocates
//!   (`bpf_obj_new`, `bpf_percpu_obj_new`, `bpf_refcount_acquire`) reads as
//!   `Referenced<'static, u8>`, the bytes of the local type the type id names,
//!   which `bpf_obj_drop` and `bpf_percpu_obj_drop` take, and which
//!   [`Referenced::cast`] reads as the `#[repr(C)]` struct of that type where a
//!   kptr field or a root of the struct takes it (`n.cast::<NodeData>()`), the
//!   same register; a graph kfunc that removes a node ([`bpf_list_pop_front`],
//!   [`bpf_list_pop_back`], [`bpf_list_del`], [`bpf_rbtree_remove`]) answers
//!   the owning [`Referenced`] object of `T` whose node it takes out, the node
//!   moved back by `NODE` inside the Rust function, and a peek
//!   ([`bpf_list_front`], [`bpf_list_back`], [`bpf_rbtree_first`]) answers null
//!   or the raw pointer of that object, the non-owning reference the unlock
//!   ends; the declarations of [`raw`] answer the node itself ([`BpfListNode`],
//!   [`BpfRbNode`]). The memory cgroup kfuncs take and answer
//!   [`kernel::MemCgroup`] (`struct mem_cgroup` of the tree with
//!   `CONFIG_MEMCG`), and the wakeup source lock kfuncs the opaque
//!   [`kernel::BpfWsLock`], which the kernel declares without a body. Each type
//!   reads the fields of its object through `Deref` and lends the object
//!   through `get` (the reference a kfunc or helper takes) or `as_ptr` (the raw
//!   pointer), and [`Referenced`] lends it as a [`Trusted`] pointer through
//!   [`Referenced::trusted`] and as the raw pointer through
//!   [`Referenced::as_ptr`], the reference staying with the program. The answer
//!   of a helper typed `RET_PTR_TO_BTF_ID_TRUSTED` (`bpf_get_current_task_btf`)
//!   reads as the reference its declaration answers, the same trusted object. A
//!   pointer argument of an `fentry`, `fexit` or `fmod_ret` program and of an
//!   `lsm` hook of `untrusted_lsm_hooks` holds `PTR_TO_BTF_ID` without
//!   `PTR_TRUSTED` (`prog_args_trusted` answers false for them): it reads as
//!   the raw pointer [`kernel_pointer`] makes of its 8 bytes, which a kfunc
//!   that takes a trusted argument ends (`must be referenced or trusted`). The
//!   kernel admits a store through a BTF pointer where the `btf_struct_access`
//!   of the program type admits it, and a body spells such a store on the
//!   `as_ptr` of the [`Trusted`] pointer cast to bytes:
//!   `bpf_dummy_ops_btf_struct_access` admits the 4 bytes of
//!   [`kernel::BpfDummyOpsState`] (`net/bpf/bpf_dummy_struct_ops.c:236`),
//!   `st_ops_btf_struct_access` of `bpf_testmod` the 8 bytes of
//!   [`kernel::StOpsArgs`], and `bpf_qdisc_qdisc_access` the `limit`, `q.qlen`
//!   and `qstats` of `struct Qdisc` (`net/sched/bpf_qdisc.c`); every other
//!   store through a BTF pointer ends the load (`only read is supported`). The
//!   `to_free` argument of the `enqueue` operator of `struct Qdisc_ops` reads
//!   through [`trusted_argument`] as [`kernel::BpfSkBuffPtr`]
//!   (`bpf_qdisc_is_valid_access`). The `struct sock *` argument of a member of
//!   `struct tcp_congestion_ops` reads through [`trusted_argument`] as
//!   `kernel::TcpSock`, the type `bpf_tcp_ca_is_valid_access` promotes it to
//!   (`net/ipv4/bpf_tcp_ca.c:55`), and its fields as the loads of a trusted
//!   pointer at their offsets.
//! - `bpf_for(i, start, end)` reads as the loop of [`bpf_iter_num_new`],
//!   [`bpf_iter_num_next`] and [`bpf_iter_num_destroy`] the macro expands to,
//!   `i` the number each step answers, checked against `start` and `end`.
//! - A scalar the program hands to a parameter that reads as a reference reads
//!   as the reference `ptr::with_exposed_provenance` makes of it, and the
//!   constant null handed there reads as [`ended`].
//! - The exit of a callback reads as [`bounded`] on `r0` with the range the
//!   helper takes from it (`[0, 1]` for `bpf_loop`, `At callback return the
//!   register R0 has smin=1001 should have been in [0, 1]`).
//! - A tail call in a local function reads as the call of [`bpf_tail_call`]
//!   followed by a return of `landed`, an `Option<u64>` argument of the body:
//!   `Some` holds the answer of the program the call jumps into, which the
//!   kernel returns to the caller of the local function as an unknown number,
//!   and `None` stands for the empty slot the call falls through. A global
//!   function, which the kernel checks against its prototype alone, takes the
//!   arguments of its prototype and no `landed`: its tail call reads as the
//!   call of [`bpf_tail_call`] followed by the instructions past it, and each
//!   caller reads the answer of the global function as the unknown number the
//!   kernel gives it.
//! - A register the program writes on some paths alone reads as an
//!   `Option<u64>`, `None` on the paths that leave it unwritten, and its read
//!   reads as [`ended`] there (`R0 !read_ok`).
//! - A load or store of the `struct bpf_spin_lock` field of a map value
//!   (`bpf_spin_lock cannot be accessed directly by load/store`) reads as
//!   [`ended`].
//! - A call of the kfunc `__bpf_trap` reads as [`ended`] (`unexpected
//!   __bpf_trap() due to uninitialized variable?`), and a program the kernel
//!   loads holds it on a path the kernel walks as dead.
//! - A jump table (`.jumptables`, the instruction array the `ld_imm64` of its
//!   label addresses) reads as a `static` array of `u64` in the block, each
//!   entry the index of the instruction its label names, counted from the start
//!   of the program, the value the loader resolves `ret0 - socket` to; the
//!   program reads the table through a raw pointer to it and writes it through
//!   that pointer alone (`write into map forbidden`). `gotox` reads as a
//!   `match` on the loaded entry, one arm per label and [`ended`] for any other
//!   value. A load of fewer than 8 bytes from the table (`Invalid read of 4
//!   bytes from insn_array`) or off an 8-byte boundary of it (`misaligned value
//!   access`), a `gotox` through anything but a loaded entry (`R1 has type
//!   scalar, expected PTR_TO_INSN`), a `gotox` with reserved fields set or with
//!   no table in its function, and a table whose label lies outside the
//!   function (`points outside of the subprog`) read as [`ended`].
//! - A kptr field (`__kptr`, `__kptr_untrusted`, `__percpu_kptr`) or a uptr
//!   field (`__uptr`) of a map value or of an allocated object holds the 8
//!   bytes of a pointer at its offset: a load of the field reads [`load_kptr`],
//!   the pointer the program checks with `is_null`, and [`bpf_kptr_xchg`] swaps
//!   it, taking the typed field ([`Kptr`] or [`PercpuKptr`] of the struct of
//!   the value, the [`Exchange`] the kernel admits as `ARG_KPTR_XCHG_DEST`) and
//!   the [`Referenced`] object of the type the field names; a load through an
//!   untrusted pointer (a `__kptr_untrusted` field, a referenced kptr loaded
//!   outside an RCU region) reads [`bpf_probe_read_kernel`], the probe load the
//!   kernel translates it to.
//! - An object a program allocates (`bpf_obj_new`, `bpf_percpu_obj_new`) reads
//!   as the raw pointer the kfunc answers, an access of a field as [`load32`]
//!   to [`store64`] at the offset of the field in the struct the doc names, and
//!   `container_of(node, T, field)` as `wrapping_sub` of that offset; the
//!   constant `bpf_core_type_id_local(T)` the loader writes reads as an
//!   argument of the body (`local_type_id`, or `<t>_id` where the program
//!   allocates more than one type), and the constant
//!   `bpf_core_type_id_kernel(T)` a program hands to [`bpf_rdonly_cast`]
//!   (`bpf_core_cast(ptr, T)`, whose `btf_id__k` the kernel reads as a known
//!   constant) reads as [`kernel_type_id`] of the struct of [`kernel`]. A
//!   `struct bpf_spin_lock`, `struct bpf_rb_root` or `struct bpf_list_head`
//!   global of a `.data.*` or `.bss.*` section reads as a `&mut [u8; 4]` or
//!   `&mut [u8; 16]` argument under its own name; a root or head global the
//!   program reaches through the Rust graph functions reads as `&mut
//!   BpfRbRoot<T, NODE>` or `&mut BpfListHead<T, NODE>` of its `__contains` (an
//!   array of them as the array, a struct that holds one as its `#[repr(C)]`
//!   struct), and a `__kptr` global the program swaps through [`bpf_kptr_xchg`]
//!   as `&mut Kptr<T>`. A `static` function the compiler inlines into the
//!   program (`__always_inline`, the `static` helpers of a C program) as an
//!   `#[inline(always)]` Rust function of the block.
//! - An access or an argument the kernel ends from the BTF of a field or of a
//!   pointer wherever it stands reads as [`ended`]: an access of a kptr field
//!   of a size other than 8 (`kptr access size must be BPF_DW`), off its start
//!   (`kptr access misaligned`) or at a variable offset whose range reaches it
//!   (`kptr access cannot have variable offset`, `R1 doesn't have constant
//!   offset`), a store into a referenced kptr or a uptr (`store to referenced
//!   kptr disallowed`, `store to uptr disallowed`), a store of an immediate
//!   other than 0 (`BPF_ST imm must be 0`), a helper or a global function
//!   reading over the field (`kptr cannot be accessed indirectly by helper`), a
//!   pointer whose BTF type or flag the argument or the field leaves out
//!   (`invalid kptr access`, `R1 type=untrusted_ptr_ expected=percpu_ptr_`, `R1
//!   expected for bpf_obj_drop()`, `off=8 kptr isn't referenced kptr`, `doesn't
//!   point to kptr`, `R1 is neither owning or non-owning ref`), a load past the
//!   struct the BTF of a pointer names (`access beyond struct
//!   prog_test_ref_kfunc at off 32`), a field load through an untrusted pointer
//!   the program has yet to check against null (`invalid mem access
//!   'untrusted_ptr_or_null_'`) and a type the allocation kfunc leaves out
//!   (`must be of a struct of scalars`, `must not contain special fields`,
//!   `type size (600) is greater than 512`).
//! - `return __LINE__` returns the number of the line the source spells it on.
//! - A `struct bpf_dynptr` of the frame reads as a local `MaybeUninit<[u8;
//!   16]>` (`[0_u8; 16]` where its initializer zeroes it), the 16 bytes the
//!   kernel tracks as one dynptr object, handed to the dynptr helpers and
//!   kfuncs through `as_mut_ptr().cast()` or `as_ptr().cast()`. An access of
//!   those bytes other than a dynptr call reads as [`ended`] where the kernel
//!   ends it wherever it stands: a load of them, a helper or global function
//!   reading them as memory (`invalid read from stack`), a store into a dynptr
//!   that holds the last copy of its reference, directly, through a helper
//!   writing memory over it or through a dynptr constructor (`cannot overwrite
//!   referenced dynptr`), a dynptr argument off the start of its object
//!   (`cannot pass in dynptr at an offset`, `negative offset dynptr_ptr ptr`,
//!   `dereference of modified dynptr_ptr ptr`) or at a variable offset (`dynptr
//!   has to be at a constant offset`), a dynptr argument outside the frame
//!   (`type=map_value expected=fp`, `R1 expected pointer to stack or const
//!   struct bpf_dynptr`), a dynptr of another type or flag than the call takes
//!   (`Expected a dynptr of type file`, `CONST_PTR_TO_DYNPTR cannot be
//!   released`, `Dynptr has to be an uninitialized dynptr`), memory of another
//!   type than the call takes (`Unsupported reg type fp for bpf_dynptr_from_mem
//!   data`, `type=mem expected=ringbuf_mem`), a store into a read-only slice
//!   (`cannot write into rdonly_mem`), a size the kernel requires constant
//!   passed from a global (`must be a known constant`) and a dynptr constructor
//!   the program type or the trust of its argument leaves out (`calling kernel
//!   function bpf_dynptr_from_skb is not allowed`, `must be referenced or
//!   trusted`, `the prog does not allow writes to packet data`). A store into a
//!   local, skb or xdp dynptr, or into a ring buffer dynptr whose clone still
//!   holds its reference, stands as a store of its bytes, which ends the dynptr
//!   and its slices.
//! - An open-coded iterator of the frame (`struct bpf_iter_num` and the other
//!   `struct bpf_iter_*`) reads the same way: a local `MaybeUninit` of its size
//!   handed to its kfuncs, a load of its bytes (`invalid read from stack`), an
//!   iterator argument off the start of its slot (`cannot pass in iter at an
//!   offset`) or outside the frame (`R1 expected pointer to an iterator on
//!   stack`) and a constructor the program type leaves out (`css_task_iter is
//!   only allowed in bpf_lsm, bpf_iter and sleepable progs`) read as [`ended`],
//!   and a store into its bytes, directly or through a helper, stands as a
//!   store of the bytes, which ends the iterator. The kernel walks a loop over
//!   `_next` to a fixed point of its states, so such a loop stands as the plain
//!   loop it spells.
//! - A register that holds a frame pointer on some paths and a scalar on others
//!   reads as an `Option` of the pointer, `None` where it holds the scalar, and
//!   a call that takes it as frame memory reads as [`ended`] on the `None`
//!   paths (`R1 type=scalar expected=fp`).
//! - An arena (`BPF_MAP_TYPE_ARENA`) reads as the [`BpfMap`] static of its
//!   definition, which the program hands to [`bpf_arena_alloc_pages`],
//!   [`bpf_arena_reserve_pages`] and [`bpf_arena_free_pages`], and an arena
//!   pointer (`__arena`, `PTR_TO_ARENA`) as the `u64` address it holds. The
//!   kernel admits every arithmetic on an arena pointer and every access
//!   through it at any offset and size, since the JIT turns the access into a
//!   probe access of the kernel mapping of the arena at the low 32 bits of the
//!   address: a load reads [`arena_load`] and a store [`arena_store`], which
//!   answer zero and drop the store where the arena holds no page, and a
//!   sign-extending load widens the narrow value [`arena_load`] answers.
//!   `addr_space_cast(r, 0x0, 0x1)` reads as the low 32 bits of `r`,
//!   zero-extended, the 32-bit arena pointer the kernel keeps;
//!   `arena_base(&arena)` reads as `user_vm_start`, an argument of the body
//!   holding the field the program loads from the map, and an arena global
//!   (`__arena`, the `.addr_space.1` section) as the arena address the loader
//!   places it at, an argument of the body under its own name.
//! - An instruction the program reaches with an arena pointer on one path and
//!   with a scalar or a pointer of another region on another (`same insn cannot
//!   be used with and without arena pointer`, `same insn cannot be used with
//!   different pointers`) reads as [`ended`] on the paths that reach it with
//!   the arena pointer.
//! - A program of a `prog_tests/*.c` file that loads raw instructions
//!   (`bpf_prog_load`, `bpf_test_load_program`, `sys_bpf_prog_load`) takes as
//!   its name the path `test_progs` prints for it, its entry and its
//!   `test__start_subtest` name joined by `_`, with the label of its load
//!   (`control_load`, `poisoned_load`) where one path loads more than one
//!   program, and the assertion on the load (`ASSERT_GE(prog_fd, 0)`,
//!   `ASSERT_LT(prog_fd, 0)`, `ASSERT_EQ(prog_fd, -EACCES)`) as its verdict,
//!   the log line it asserts standing in the doc.
//! - A CO-RE relocation the kernel applies at load (`core_relos`) and fails to
//!   resolve poisons its instruction with a call the kernel ends where a path
//!   reaches it, so the instruction reads as [`ended`] on its path; a
//!   relocation of an instruction outside the forms the kernel poisons reads as
//!   a body of [`ended`] alone.
//! - A program a `prog_tests/*.c` file loads against a target BTF of its own
//!   (`btf_custom_path`, the `progs/btf__core_reloc_*.c` objects of
//!   `prog_tests/core_reloc.c`) takes every value libbpf relocates from that
//!   target, and reads once per target. A relocation whose candidates all leave
//!   its accessor unmatched, or whose memory access changes size and sign,
//!   poisons its instruction (`call 0xbad2310`, "invalid func
//!   unknown#195896080"), which reads as [`ended`] on its path; a relocation
//!   libbpf ends before the load (candidates that disagree on an offset or a
//!   value, a bitfield past one 8-byte load, an accessor nested past
//!   `BPF_CORE_SPEC_MAX_LEN`) reads as a body of [`ended`] alone.
//! - A load the kernel ends at an attribute of `BPF_PROG_LOAD` or at the loader
//!   before it walks the program (an `fd_array` entry that names neither a map
//!   nor a BTF object, a map past `MAX_USED_MAPS`, a program name outside what
//!   `bpf_obj_name_cpy` admits, a device that offloads no program, an
//!   instruction array the loader leaves unfrozen, names outside the program or
//!   another program holds, a `func_info` or `line_info` table that breaks the
//!   layout of the program, a signature that leaves the instructions uncovered,
//!   a loader without the capabilities or the token the program type asks for)
//!   reads as a body of [`ended`] alone, and a load of the same program the
//!   kernel admits reads as the program. So does a load the kernel ends past
//!   the walk at a program array whose first program fixed other attributes
//!   (`bpf_check_tail_call`: the program type, the sleepable flag, the expected
//!   attach type, the cgroup storage).
//! - A writable raw tracepoint program the kernel loads and then ends at
//!   `bpf_raw_tracepoint_open`, where the bytes it reaches (`max_tp_access`)
//!   pass the writable size of the tracepoint, takes the contrary sense: its
//!   buffer reads as the bytes of that size, so the access past them lands
//!   outside the array.
//! - A value the loader writes into an instruction before the load (the
//!   `ld_imm64` at `fixup_value_insn` of `prog_tests/test_sysctl.c`, which
//!   takes the first bytes the sysctl file reads) reads as an argument of the
//!   body (`fixup_value`).
//! - A `progs/*.c` program whose verdict a `prog_tests/*.c` file states in code
//!   (a `{ "prog name", "message" }` table that loads each program alone
//!   through `bpf_program__set_autoload`, `ASSERT_ERR`, `ASSERT_OK` or
//!   `ASSERT_ERR_PTR` on `<skel>__load`, `<skel>__open_and_load` or
//!   `bpf_object__load`) keeps its own name and takes that verdict, the log
//!   line the file asserts standing in the doc; an `__open_and_load` the file
//!   states as loading holds every program the object loads with it. A load the
//!   loader ends before the programs reach the kernel (a `struct_ops` map whose
//!   BTF the loader leaves unmatched, a program in two `struct_ops` maps of
//!   different types) and an attach target or a map the kernel ends before it
//!   walks the program (a function the kernel denies to tracing, a tracing
//!   program beside a map that holds a `struct bpf_list_head`) read as a body
//!   of [`ended`] alone.
//! - A field of a kernel struct the loader relocates (CO-RE) stands at the
//!   [`field`] offset of its member in the struct of [`kernel`]. A load the
//!   source spells as a probe read through a BTF pointer
//!   (`bpf_probe_read_kernel`, `BPF_CORE_READ`, `bpf_core_read`) reads
//!   [`bpf_probe_read_kernel`] at such an offset, into the frame bytes the
//!   kernel holds as a scalar. A direct member load the source spells through a
//!   BTF pointer the kernel holds untrusted (`sock->sk` and `skb->len` of a
//!   pointer argument of an `fentry`, `fexit` or `fmod_ret` program and of an
//!   `lsm` hook of `untrusted_lsm_hooks`, and of every pointer such a load or a
//!   socket cast of it, `bpf_skc_to_unix_sock`, answers) reads [`btf_member`]
//!   (the compiler identity `polyasm_ebpf_btf_member`) of the struct, the
//!   member type and the [`field`] offset (`btf_member::<kernel::Socket, *const
//!   kernel::Sock>(sock, field!(Socket, sk))`), the load `btf_struct_access`
//!   types by its member: the scalar of a scalar member, the untrusted BTF
//!   pointer of the struct a pointer member names, and the untrusted read-only
//!   memory a pointer to a scalar names (`skb->head`, `U` the `*const` of that
//!   scalar). A map a callback, a global function or a local function reaches
//!   reads as the [`BpfMap`] static of the block, the map pointer its own
//!   `ld_imm64` loads.
//! - A packet the program reads again after a helper that ends its packet
//!   pointers (`bpf_xdp_adjust_tail`, `bpf_xdp_adjust_meta`,
//!   `bpf_xdp_pull_data`, `bpf_skb_pull_data`) reads as a second slice argument
//!   (`pulled: &[u8]`), the packet the helper leaves, whose range the program
//!   checks afresh.
//! - A global variable of a size the loader sets before the load
//!   (`bpf_map__set_value_size`) or a `.rodata` value the loader freezes
//!   (`skel->rodata->x = ...`) takes the size and the value of that load, and a
//!   program the file loads under more than one such setting reads once per
//!   load, in one block per setting or one row per setting under the name of
//!   the subtest.
//! - A frame slot a helper writes before the program reads it (the
//!   `ARG_PTR_TO_UNINIT_MEM` buffers of `bpf_getsockopt`, `bpf_skb_load_bytes`
//!   and `bpf_probe_read_kernel`) reads as a local the body zeroes, the bytes
//!   the helper writes taking the place of the zeroes.
//! - A pointer field of the context the program reads again after a helper that
//!   changes it (`ctx->sk` of `struct bpf_sk_lookup` past `bpf_sk_assign`)
//!   reads as the 8 bytes of the field at each read, the pointer they hold.
//! - A `static` function of a C program that the compiler keeps or inlines
//!   (`static int`, `static bool`, `__noinline` helpers of one object) and a
//!   function of a header the object includes (`get_set_sk_priority` of
//!   `bpf_sockopt_helpers.h`) read as Rust functions of the block, a
//!   `__noinline` one as `#[inline(never)]` under its own name.
//! - A pointer field of a trusted task that `BTF_TYPE_SAFE_RCU` lists, loaded
//!   inside an RCU read region (`task->cgroups`, `cgroups->dfl_cgrp`,
//!   `dfl_cgrp->kn`, `task->real_parent`, `real_parent->real_parent`), reads as
//!   the [`Rcu`] pointer [`rcu_pointer`] makes of the field the program loads,
//!   at the place the source loads it, lent through `get` where a kfunc or
//!   helper takes it (`Some` of it where the source checks it against null); a
//!   field the program reads past it through [`bpf_probe_read_kernel`] reads as
//!   the raw pointer argument it holds. Inside an RCU read region the kernel
//!   holds such a field as an RCU pointer; its use as a trusted argument
//!   outside the region that loaded it, or past a load outside any region in a
//!   sleepable program (`R2 type=untrusted_ptr_ expected=ptr_, trusted_ptr_,
//!   rcu_ptr_`), reads as [`ended`].
//! - A `static` C variable the program leaves unwritten (`static u64
//!   delay_tolerance_nsec`, `static siphash_key_t test_key_siphash`), which
//!   clang folds into its value, reads as a `const` of that value, and a weak
//!   `.kconfig` extern (`CONFIG_CGROUP_PIDS`), which the loader sets from the
//!   running kernel, as an argument of the body.
//! - A local the C program leaves unwritten on a path that reads it (the
//!   `delay` of a `switch` without a `default`), a value clang chooses freely,
//!   reads as 0 there, the doc of the body naming the path.
//! - A C source that more than one object compiles under different settings
//!   (`progs/profiler.inc.h` under the `INLINE` of `progs/profiler1.c` to
//!   `progs/profiler3.c`) reads as one local macro of the block, expanded once
//!   per object with the attribute the setting gives its `static` functions
//!   (`#[inline(always)]`, none, `#[inline(never)]`).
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
//!   div tests" of `verifier/jit.c`; `progs/twfw.c` with the verdict
//!   `prog_tests/bpf_verif_scale.c` states.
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
//!   `prog_tests/reg_bounds.c`: its crafted cases, its 16 generated groups of a
//!   32-bit init domain in full and the covering sets of its 16 generated
//!   groups of a 64-bit init domain.
//! - [`scalar`]: `progs/verifier_scalar_ids.c`,
//!   `progs/verifier_linked_scalars.c`, `progs/verifier_const_or.c`,
//!   `progs/verifier_regalloc.c`.
//! - [`immediate`]: `verifier/ld_imm64.c`, `verifier/ld_dw.c`, "jit: mov32 for
//!   ldimm64, 1" and "jit: mov32 for ldimm64, 2" of `verifier/jit.c`;
//!   `progs/verifier_call_large_imm.c`; the programs the runner `test_tag.c`
//!   generates.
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
//!   `verifier/scale.c`; `prog_tests/global_data_init.c`; the program of the
//!   runner `test_lru_map.c`; the global data and map objects whose load a
//!   `prog_tests/*.c` file states: `progs/test_mmap.c`,
//!   `progs/test_skeleton.c`, `progs/test_subskeleton.c` with its libraries,
//!   `progs/linked_vars*.c`, `progs/test_static_linked*.c`,
//!   `progs/linked_maps*.c`, `progs/lru_bug.c`, `progs/set_global_vars.c`,
//!   `progs/bloom_filter_map.c`, `progs/test_queue_map.c`,
//!   `progs/test_stack_map.c`, `progs/test_map_ops.c`,
//!   `progs/test_pe_preserve_elems.c`, `progs/test_btf_newkv.c`,
//!   `progs/test_btf_nokv.c`, `progs/test_obj_id.c`, `progs/rhash.c`,
//!   `progs/metadata_used.c`, `progs/metadata_unused.c`, the map benchmarks
//!   (`progs/bpf_hashmap_lookup.c`, `progs/bpf_hashmap_full_update_bench.c`,
//!   `progs/bloom_filter_bench.c`, `progs/htab_mem_bench.c`,
//!   `progs/lpm_trie_bench.c`, `progs/local_storage_bench.c`) with the verdicts
//!   of `benchs/*.c`, and the map-only objects (`progs/test_pinning*.c`,
//!   `progs/priv_map.c`, `progs/lpm_trie_map.c`), among the others the module
//!   doc of the family names.
//! - [`map_pointer`]: `progs/verifier_map_ptr.c`,
//!   `progs/verifier_map_ptr_mixing.c`, `progs/verifier_map_in_map.c`,
//!   `progs/verifier_prevent_map_lookup.c`; `prog_tests/fd_array.c`, its
//!   `fd_array_cnt` paths with the trash and the 65 maps included;
//!   `progs/test_map_in_map.c`, `progs/test_map_in_map_invalid.c`,
//!   `progs/test_prog_array_init.c`, `progs/map_ptr_kern.c`, among the others
//!   the module doc of the family names.
//! - [`alignment`]: `progs/verifier_align.c`.
//! - [`atomic`]: `verifier/atomic_*.c`; `progs/verifier_xadd.c`,
//!   `progs/verifier_load_acquire.c`, `progs/verifier_store_release.c`.
//! - [`context`]: `progs/verifier_ctx.c`, `progs/verifier_ctx_sk_msg.c`,
//!   `progs/verifier_ctx_ptr_param.c`, `progs/verifier_btf_ctx_access.c`,
//!   `progs/verifier_flow_keys.c`, `progs/verifier_netfilter_ctx.c`,
//!   `progs/verifier_sock_addr.c`, `progs/verifier_cgroup_skb.c`,
//!   `progs/verifier_lwt.c`, `progs/verifier_raw_tp_writable.c`,
//!   `progs/verifier_bitfield_write.c`, `progs/verifier_leak_ptr.c`,
//!   `progs/lwt_misc.c`, the context programs of `progs/verifier_ldsx.c`
//!   (`ldsx_ctx_1` to `ldsx_ctx_8`); `verifier/ctx_skb.c`,
//!   `verifier/ctx_sk_lookup.c`, `verifier/perf_event_sample_period.c`,
//!   `verifier/wide_access.c`;
//!   `prog_tests/raw_tp_writable_reject_bad_access.c`,
//!   `prog_tests/raw_tp_writable_test_run.c`, `prog_tests/ctx_rewrite.c`,
//!   `prog_tests/sock_create.c`, `prog_tests/sock_post_bind.c`,
//!   `prog_tests/sockopt.c`, `prog_tests/test_sysctl.c` with
//!   `progs/test_sysctl_prog.c`; the `cgroup/sock_addr` objects whose load
//!   `prog_tests/sock_addr.c`, `prog_tests/bind_perm.c`,
//!   `prog_tests/connect_force_port.c`, `prog_tests/connect_ping.c` and
//!   `prog_tests/cgroup_v1v2.c` state (`progs/bind4_prog.c`,
//!   `progs/bind6_prog.c`, `progs/bind_perm.c`, `progs/connect4_prog.c`,
//!   `progs/connect6_prog.c`, `progs/connect_unix_prog.c`,
//!   `progs/connect4_dropper.c`, `progs/connect_force_port4.c`,
//!   `progs/connect_force_port6.c`, `progs/connect_ping.c`,
//!   `progs/sendmsg4_prog.c`, `progs/sendmsg6_prog.c`,
//!   `progs/sendmsg_unix_prog.c`, `progs/recvmsg4_prog.c`,
//!   `progs/recvmsg6_prog.c`, `progs/recvmsg_unix_prog.c`,
//!   `progs/getsockname4_prog.c`, `progs/getsockname6_prog.c`,
//!   `progs/getsockname_unix_prog.c`, `progs/getpeername4_prog.c`,
//!   `progs/getpeername6_prog.c`, `progs/getpeername_unix_prog.c`,
//!   `progs/sock_addr_kern.c`, with the six loads under a wrong
//!   `expected_attach_type`); the sockopt objects (`progs/sockopt_inherit.c`,
//!   `progs/sockopt_multi.c`, `progs/sockopt_qos_to_cc.c`,
//!   `progs/sockopt_sk.c`, `progs/setget_sockopt.c`,
//!   `progs/cgroup_getset_retval_getsockopt.c`,
//!   `progs/cgroup_getset_retval_setsockopt.c`,
//!   `progs/cgroup_getset_retval_hooks.c` with the 23 hook loads of
//!   `prog_tests/cgroup_getset_retval.c`); the `sockops` objects
//!   (`progs/tcp_rtt.c`, `progs/test_tcpnotify_kern.c`,
//!   `progs/test_tcpbpf_kern.c`, `progs/sock_ops_get_sk.c`) and
//!   `progs/netcnt_prog.c`; `progs/kprobe_write_ctx.c`,
//!   `progs/test_lirc_mode2_kern.c`, `progs/dev_cgroup.c`,
//!   `progs/cgroup_ancestor.c`, `progs/cgroup_mprog.c`,
//!   `progs/cgroup_preorder.c`, `progs/prepare.c`, `progs/test_cgroup_link.c`,
//!   `progs/test_netfilter_link_attach.c`, `progs/bpf_syscall_macro.c`,
//!   `progs/net_timestamping.c`, `progs/test_misc_tcp_hdr_options.c`,
//!   `progs/test_tcp_hdr_options.c`, which the module doc of the family names
//!   one by one with the files that state their verdicts.
//! - [`socket`]: `progs/verifier_sock.c`, `progs/verifier_sockmap_mutate.c`;
//!   the socket lookup, selection and storage objects whose load a
//!   `prog_tests/*.c` file states: `progs/test_sk_lookup.c`,
//!   `progs/cgroup_skb_sk_lookup_kern.c`, `progs/vrf_socket_lookup.c`,
//!   `progs/test_sock_fields.c`, `progs/test_select_reuseport_kern.c`,
//!   `progs/test_migrate_reuseport.c`, `progs/test_sk_assign.c`,
//!   `progs/test_sk_assign_libbpf.c`, `progs/test_assign_reuse.c`,
//!   `progs/udp_limit.c`; the MPTCP objects of `prog_tests/mptcp.c`
//!   (`progs/mptcp_sock.c`, `progs/mptcp_subflow.c`, `progs/mptcpify.c`),
//!   `progs/test_skc_to_unix_sock.c`, `progs/sk_bypass_prot_mem.c` and
//!   `progs/cgroup_tcp_skb.c`.
//! - [`socket_map`]: `progs/test_sockmap_kern.h` as `progs/test_sockmap_kern.c`
//!   and `progs/test_sockhash_kern.c` compile it, `progs/sockmap_parse_prog.c`,
//!   `progs/sockmap_tcp_msg_prog.c`, `progs/sockmap_verdict_prog.c`,
//!   `progs/test_sockmap_skb_verdict_attach.c`,
//!   `progs/test_sockmap_progs_query.c`, `progs/test_sockmap_drop_prog.c`,
//!   `progs/test_sockmap_pass_prog.c`, `progs/test_sockmap_change_tail.c`,
//!   `progs/test_sockmap_msg_pop_data.c`, `progs/test_skmsg_load_helpers.c`,
//!   `progs/test_sockmap_strp.c`, `progs/test_sockmap_redir.c`,
//!   `progs/test_sockmap_listen.c`, `progs/mptcp_sockmap.c`,
//!   `progs/bench_sockmap_prog.c`, with the verdicts `test_sockmap.c`,
//!   `test_maps.c`, the `prog_tests/sockmap_*.c` files, `prog_tests/mptcp.c`
//!   and `benchs/bench_sockmap.c` state on their loads.
//! - [`packet`]: `progs/verifier_direct_packet_access.c`,
//!   `progs/verifier_xdp_direct_packet_access.c`,
//!   `progs/verifier_meta_access.c`, `progs/verifier_xdp.c`,
//!   `progs/verifier_mtu.c`, `progs/verifier_ld_ind.c`,
//!   `progs/verifier_helper_packet_access.c`; `verifier/ld_abs.c`; the `tc`,
//!   `xdp`, `lwt` and `netfilter` objects whose load a `prog_tests/*.c` file
//!   states: `progs/tc_dummy.c`, `progs/xdp_tx.c`, `progs/test_tc_qevent.c`,
//!   `progs/xdp_metadata.c`, `progs/xdp_metadata2.c`, `progs/tc_bpf2bpf.c`,
//!   `progs/test_lwt_reroute.c`, `progs/test_lwt_redirect.c`,
//!   `progs/xfrm_info.c`, `progs/test_xdp_attach_fail.c`,
//!   `progs/test_dst_clear.c`, `progs/decap_sanity.c`,
//!   `progs/test_xdp_bpf2bpf.c`, `progs/test_tc_peer.c`,
//!   `progs/ip_check_defrag.c`, `progs/test_tc_change_tail.c`,
//!   `progs/test_tc_change_tail_pmtu.c`, `progs/test_tc_edt.c`,
//!   `progs/xdp_redirect_multi_kern.c`, `progs/xdp_redirect_map.c`,
//!   `progs/icmp_send.c`, `progs/test_tc_link.c`, `progs/xsk_xdp_progs.c`,
//!   `progs/test_xdp_do_redirect.c`, `progs/test_tc_neigh.c`,
//!   `progs/test_tc_neigh_fib.c`, `progs/test_pkt_access.c`,
//!   `progs/xdp_flowtable.c`, `progs/test_xdp.c`, `progs/xdp_hw_metadata.c`,
//!   `progs/xdp_features.c`, `progs/xdp_synproxy_kern.c`,
//!   `progs/test_xdp_loop.c`, `progs/test_seg6_loop.c`,
//!   `progs/test_lwt_ip_encap.c`, `progs/test_lwt_seg6local.c`,
//!   `progs/test_xdp_dynptr.c`, `progs/test_xdp_vlan.c`, `progs/xdpwall.c`,
//!   `progs/test_xdp_meta.c`, `progs/test_xdp_noinline.c`,
//!   `progs/test_tc_dtime.c`, `progs/test_l4lb.c`,
//!   `progs/test_l4lb_noinline.c`, `progs/test_l4lb_noinline_dynptr.c`,
//!   `progs/test_tc_tunnel.c`, `progs/test_tunnel_kern.c`,
//!   `progs/test_cls_redirect.c`, `progs/test_cls_redirect_subprogs.c`,
//!   `progs/test_cls_redirect_dynptr.c`, `progs/test_parse_tcp_hdr_opt.c`,
//!   `progs/test_parse_tcp_hdr_opt_dynptr.c`,
//!   `progs/test_btf_skc_cls_ingress.c`, `progs/bpf_flow.c`,
//!   `progs/test_tcp_custom_syncookie.c`, `progs/xdp_lb_bench.c`, among the
//!   others the module doc of the family names.
//! - [`return_value`]: `progs/verifier_cgroup_inv_retcode.c`,
//!   `progs/verifier_netfilter_retcode.c`, `progs/verifier_set_retval.c`.
//! - [`helper`]: `progs/verifier_helper_access_var_len.c`,
//!   `progs/verifier_helper_value_access.c`, `progs/verifier_bpf_get_stack.c`,
//!   `progs/verifier_ringbuf.c`, `progs/verifier_cgroup_storage.c`,
//!   `progs/verifier_mem_size_reg.c`, `progs/verifier_int_ptr.c`,
//!   `progs/verifier_jit_inline.c`; `verifier/event_output.c`;
//!   `prog_tests/flow_dissector_load_bytes.c`; the helper objects whose load a
//!   `prog_tests/*.c` file states: the format helpers (`progs/test_snprintf.c`,
//!   the sixteen formats of `progs/test_snprintf_single.c`,
//!   `progs/trace_printk.c`, `progs/trace_vprintk.c`), the probe and copy
//!   helpers (`progs/test_probe_read_user_str.c`, `progs/test_probe_user.c`,
//!   `progs/test_varlen.c`, `progs/read_vsyscall.c`), `progs/strncmp_test.c`,
//!   the stack helpers (`progs/test_get_stack_rawtp*.c`,
//!   `progs/stacktrace_*.c`, `progs/perf_event_stackmap.c`,
//!   `progs/test_stacktrace_build_id.c`, `progs/test_build_id.c`), the perf and
//!   branch helpers, the ring buffer helpers (`progs/test_ringbuf*.c`), the
//!   pid, signal and register helpers, the cookie helpers,
//!   `progs/fib_lookup.c`, `progs/test_check_mtu.c`,
//!   `progs/snprintf_btf_void.c`, `progs/netif_receive_skb.c`, the cgroup
//!   storage helpers (`progs/cgroup_storage.c`, `progs/cg_storage_multi_*.c`)
//!   and the output benchmarks (`progs/ringbuf_bench.c`,
//!   `progs/perfbuf_bench.c`, `progs/strncmp_bench.c`), which the module doc of
//!   the family names one by one.
//! - [`unprivileged`]: `progs/verifier_unpriv.c`.
//! - [`call`]: `progs/verifier_subprog_topo.c`,
//!   `progs/verifier_subprog_insn_stats.c`, `progs/verifier_bpf_fastcall.c`,
//!   `progs/verifier_stack_arg.c`, `progs/verifier_stack_arg_order.c`,
//!   `progs/stack_arg_fail.c`; `verifier/calls.c`, `verifier/basic_call.c`,
//!   `verifier/pseudo_func.c`; `progs/stack_arg.c`, `progs/stack_arg_kfunc.c`,
//!   `progs/test_subprogs.c`, `progs/test_subprogs_unused.c`,
//!   `progs/linked_funcs1.c` and `progs/linked_funcs2.c` with the verdicts
//!   `prog_tests/stack_arg.c`, `prog_tests/subprogs.c` and
//!   `prog_tests/linked_funcs.c` state.
//! - [`global_function`]: `progs/verifier_global_subprogs.c`,
//!   `progs/verifier_global_ptr_args.c`,
//!   `progs/verifier_btf_unreliable_prog.c`, `progs/test_global_func*.c`.
//! - [`loop`](r#loop): `progs/verifier_loops1.c`,
//!   `progs/verifier_iterating_callbacks.c`, `progs/verifier_may_goto_1.c`,
//!   `progs/verifier_may_goto_2.c`; `verifier/bpf_loop_inline.c`; the scale
//!   objects of `prog_tests/bpf_verif_scale.c` (`progs/loop1.c` to
//!   `progs/loop6.c`, `progs/test_verif_scale*.c`, `progs/pyperf*.c` with
//!   `progs/pyperf.h`, `progs/strobemeta*.c` with `progs/strobemeta.h`), the
//!   `bpf_loop`, `bpf_for_each_map_elem` and `bpf_find_vma` objects, which the
//!   module doc of the family names one by one.
//! - [`precision`]: `progs/verifier_precision.c`,
//!   `progs/verifier_subprog_precision.c`, `progs/stack_arg_precision.c`;
//!   `verifier/precise.c`.
//! - [`liveness`]: `progs/verifier_live_stack.c`,
//!   `progs/verifier_liveness_exp.c`, `progs/verifier_search_pruning.c`,
//!   `progs/compute_live_registers.c` apart from its `gotox` and
//!   `addr_space_cast` programs.
//! - [`control_flow`]: `progs/verifier_cfg.c`, `progs/verifier_gotox.c`,
//!   `progs/verifier_bpf_trap.c`, the `gotox` program of
//!   `progs/compute_live_registers.c`; `verifier/dead_code.c`,
//!   `verifier/junk_insn.c`, `verifier/basic.c`; `prog_tests/bpf_gotox.c` with
//!   `progs/bpf_gotox.c`, `prog_tests/bpf_insn_array.c`.
//! - [`reference`]: `progs/verifier_ref_tracking.c`, `progs/nested_acquire.c`;
//!   `progs/test_sk_lookup_kern.c` with the verdicts of
//!   `prog_tests/reference_tracking.c`.
//! - [`null_pointer`]: `progs/verifier_jeq_infer_not_null.c`,
//!   `progs/jeq_infer_not_null_fail.c`, `progs/raw_tp_null_fail.c`,
//!   `progs/test_tp_btf_nullable.c`, `progs/test_kfunc_param_nullable.c`;
//!   `progs/raw_tp_null.c` with the verdict `prog_tests/raw_tp_null.c` states.
//! - [`lock`]: `progs/verifier_spin_lock.c`, `progs/res_spin_lock_fail.c`,
//!   `progs/irq.c`, `progs/preempt_lock.c`; the lock objects whose load a
//!   `prog_tests/*.c` file states: `progs/test_spin_lock_fail.c`,
//!   `progs/test_spin_lock.c`, `progs/res_spin_lock.c`,
//!   `progs/test_map_lock.c`, `progs/lru_lock_nmi.c` and
//!   `progs/rcu_read_lock.c`, which the module doc of the family names with the
//!   files that state their verdicts.
//! - [`kptr`]: `progs/map_kptr_fail.c`, `progs/local_kptr_stash_fail.c`,
//!   `progs/refcounted_kptr.c`, `progs/refcounted_kptr_fail.c`,
//!   `progs/percpu_alloc_fail.c`, `progs/uptr_failure.c`;
//!   `verifier/map_kptr.c`; the kptr objects whose load a `prog_tests/*.c` file
//!   states: `progs/map_kptr.c`, `progs/local_kptr_stash.c`,
//!   `progs/kptr_xchg_inline.c`, `progs/map_kptr_race.c`,
//!   `progs/percpu_alloc_array.c`, `progs/percpu_alloc_cgrp_local_storage.c`,
//!   `progs/task_ls_uptr.c`, `progs/uptr_update_failure.c`; the local storage
//!   objects (`progs/local_storage.c`, `progs/task_local_storage*.c`,
//!   `progs/task_ls_recursion.c`, `progs/task_storage_nodeadlock.c`,
//!   `progs/cgrp_ls_*.c`, `progs/test_task_local_data.c`), the storage
//!   benchmarks and the `bpf_mem_alloc` objects (`progs/test_bpf_ma.c` among
//!   them), which the module doc of the family names one by one.
//! - [`graph`]: `progs/linked_list_peek.c`, `progs/rbtree_fail.c`,
//!   `progs/rbtree_search.c`, `progs/rbtree_search_kptr.c`.
//! - [`dynptr`]: `progs/dynptr_fail.c`, `progs/test_kfunc_dynptr_param.c`,
//!   `progs/user_ringbuf_fail.c`, `progs/file_reader_fail.c`,
//!   `progs/bpf_qdisc_dynptr_use_after_invalidate_clone.c`,
//!   `progs/bpf_qdisc_fail__invalid_dynptr.c`,
//!   `progs/bpf_qdisc_fail__invalid_dynptr_cross_frame.c`,
//!   `progs/bpf_qdisc_fail__invalid_dynptr_slice.c`; the dynptr objects whose
//!   load a `prog_tests/*.c` file states: `progs/dynptr_success.c`,
//!   `progs/user_ringbuf_success.c`, `progs/file_reader.c`.
//! - [`iterator`]: `progs/verifier_bits_iter.c`, `progs/verifier_ptr_to_buf.c`,
//!   `progs/iters.c`, `progs/iters_looping.c`, `progs/iters_state_safety.c`,
//!   `progs/iters_task_failure.c`, `progs/iters_testmod.c`,
//!   `progs/iters_testmod_seq.c`, `progs/iter_buf_null_fail.c`; the iterator
//!   objects whose load a `prog_tests/*.c` file states: `progs/iters_num.c`,
//!   `progs/iters_task.c`, `progs/iters_task_vma.c`, `progs/iters_css.c`,
//!   `progs/iters_css_task.c`, the `progs/bpf_iter_*.c` objects of
//!   `prog_tests/bpf_iter.c` (with their attaches to maps),
//!   `progs/cgroup_iter.c`, `progs/cgroup_iter_memcg.c`,
//!   `progs/kmem_cache_iter.c`, `progs/dmabuf_iter.c` and
//!   `progs/sock_iter_batch.c`, and `progs/map_percpu_stats.c` with the verdict
//!   of `map_tests/map_percpu_stats.c`, which the module doc of the family
//!   names one by one.
//! - [`arena`]: `progs/verifier_arena.c`, `progs/verifier_arena_globals1.c`,
//!   `progs/verifier_arena_globals2.c`, `progs/verifier_arena_large.c`,
//!   `progs/arena_kfunc.c`, `progs/arena_kfunc_jit.c`, the arena programs of
//!   `progs/verifier_ldsx.c` (`arena_ldsx_disasm` to `arena_ldsx_s32`) and of
//!   `progs/verifier_zext.c` (`arena_ptr`, `zext_arena_cmpxchg32`) and the
//!   `addr_space_cast` program of `progs/compute_live_registers.c`;
//!   `prog_tests/arena_direct_value.c`; the arena objects whose load a
//!   `prog_tests/*.c` file states: `progs/arena_mem_usage.c`,
//!   `progs/arena_atomics.c`, `progs/arena_htab.c`, `progs/arena_htab_asm.c`,
//!   `progs/arena_list.c`, `progs/arena_strsearch.c`,
//!   `progs/arena_spin_lock.c`; the objects `libarena.bpf.o` and
//!   `libarena_asan.bpf.o` that `libarena/Makefile` links from
//!   `libarena/src/*.bpf.c` and `libarena/selftests/*.bpf.c`, with the verdicts
//!   `prog_tests/libarena.c` and `prog_tests/libarena_asan.c` state.
//! - [`kfunc`]: `progs/verifier_kfunc_prog_types.c`,
//!   `progs/verifier_kfunc_perfmon.c`, `progs/cgrp_kfunc_failure.c`,
//!   `progs/task_kfunc_failure.c`, `progs/cpumask_failure.c`,
//!   `progs/crypto_basic.c`, `progs/kfunc_implicit_args.c`,
//!   `progs/test_bpf_nf_fail.c`, `progs/cgroup_read_xattr.c`,
//!   `progs/sock_read_xattr.c`, `progs/string_kfuncs_success.c`,
//!   `progs/sock_destroy_prog_fail.c`, `progs/stream.c`, `progs/stream_fail.c`,
//!   `progs/mem_rdonly_untrusted.c`, `progs/test_wakeup_source.c`,
//!   `progs/wakeup_source_fail.c`, `progs/unsupported_ops.c`; the kfunc objects
//!   whose load a `prog_tests/*.c` or `benchs/*.c` file states:
//!   `progs/cpumask_success.c`, `progs/task_kfunc_success.c`,
//!   `progs/cgrp_kfunc_success.c`, `progs/crypto_sanity.c`,
//!   `progs/crypto_bench.c`, `progs/kfunc_implicit_args_tracing.c`,
//!   `progs/sock_destroy_prog.c`, `progs/test_bpf_nf.c`, the extended
//!   attribute, fsverity and key objects (`progs/read_cgroupfs_xattr.c`,
//!   `progs/test_get_xattr.c`, `progs/test_set_remove_xattr.c`,
//!   `progs/test_fsverity.c`, `progs/test_sig_in_xattr.c`,
//!   `progs/test_verify_pkcs7_sig.c`, `progs/test_lookup_key.c`), the cgroup
//!   objects (`progs/test_task_under_cgroup.c`,
//!   `progs/test_cgroup1_hierarchy.c`, `progs/cgroup_hierarchical_stats.c`) and
//!   the cast objects (`progs/type_cast.c`, `progs/jit_probe_mem.c`,
//!   `progs/test_ptr_untrusted.c`), among the others the module doc of the
//!   family names.
//! - [`btf`]: `progs/nested_trust_failure.c`, `progs/nested_trust_success.c`,
//!   `progs/verifier_default_trusted_ptr.c`, `progs/verifier_btf_flex_array.c`,
//!   `progs/verifier_typedef.c`, `progs/verifier_percpu_addr.c`;
//!   `prog_tests/core_reloc_raw.c`, the `info_raw_tests[]` of
//!   `prog_tests/btf.c`; `prog_tests/core_reloc.c` with the programs
//!   `progs/test_core_reloc_*.c` and the target objects
//!   `progs/btf__core_reloc_*.c`; the CO-RE, extern and ksym objects
//!   `progs/test_log_fixup.c`, `progs/core_kern.c`,
//!   `progs/core_kern_overflow.c`, `progs/test_core_autosize.c`,
//!   `progs/test_core_extern.c`, `progs/test_core_retro.c`,
//!   `progs/test_core_read_macros.c`, `progs/test_btf_ext.c`,
//!   `progs/test_ksyms.c`, `progs/test_ksyms_weak.c`,
//!   `progs/test_ksyms_module.c`, `progs/test_ksyms_btf.c`, `progs/test_ctx.c`,
//!   and the CO-RE objects `progs/profiler1.c`, `progs/profiler2.c` and
//!   `progs/profiler3.c` with `progs/profiler.inc.h`, with the files that state
//!   their verdicts.
//! - [`attachment`]: `progs/verifier_vfs_accept.c`,
//!   `progs/verifier_vfs_reject.c`, `progs/verifier_lsm.c`,
//!   `progs/verifier_d_path.c`, `progs/verifier_helper_restricted.c`,
//!   `progs/kprobe_multi_verifier.c`, `progs/uprobe_multi_verifier.c`,
//!   `progs/tracing_multi_verifier.c`, `progs/ksock_lsm_verifier.c`;
//!   `prog_tests/cgroup_attach_autodetach.c`,
//!   `prog_tests/cgroup_attach_override.c`, `prog_tests/cgroup_attach_multi.c`,
//!   `prog_tests/tc_opts.c`, `prog_tests/flow_dissector_reattach.c`,
//!   `prog_tests/fexit_bpf2bpf.c`, `prog_tests/fexit_stress.c`,
//!   `prog_tests/module_fentry_shadow.c`, `prog_tests/xdp_dev_bound_only.c`;
//!   the tracing, probe, `usdt`, extension and `lsm` objects whose load a
//!   `prog_tests/*.c` or `benchs/*.c` file states (`progs/tracing_multi_*.c`,
//!   `progs/uprobe_multi*.c`, `progs/missed_*.c`, `progs/test_attach_probe*.c`,
//!   `progs/test_usdt*.c` with `usdt.bpf.h`, `progs/fexit_bpf2bpf*.c`,
//!   `progs/freplace_*.c`, `progs/test_module_attach.c`, `progs/lsm*.c`,
//!   `progs/ima.c`, `progs/trigger_bench.c`, `progs/test_tcp_estats.c`, among
//!   the others), which the module doc of the family names one by one.
//! - [`load`]: `prog_tests/obj_name.c`, `prog_tests/bpf_attr_size.c`,
//!   `prog_tests/signal_pending.c`, `prog_tests/log_buf.c` and
//!   `prog_tests/verifier_log.c` with `progs/test_log_buf.c`,
//!   `prog_tests/token.c`, `prog_tests/unpriv_bpf_disabled.c`,
//!   `prog_tests/signed_loader.c`; `progs/test_custom_sec_handlers.c`, the
//!   token objects (`progs/token_lsm.c`, `progs/priv_prog.c`,
//!   `progs/priv_freplace_prog.c`, `progs/token_kallsyms.c` and the token loads
//!   of `progs/dummy_st_ops_success.c`), `progs/test_unpriv_bpf_disabled.c` and
//!   `progs/test_libbpf_get_fd_by_id_opts.c` with the verdicts
//!   `prog_tests/custom_sec_handlers.c`, `prog_tests/token.c`,
//!   `prog_tests/unpriv_bpf_disabled.c` and
//!   `prog_tests/libbpf_get_fd_by_id_opts.c` state; the signed loader objects
//!   `progs/test_signed_loader.c`, `progs/test_signed_loader_data.c`,
//!   `progs/test_signed_loader_map.c`, `progs/test_signed_loader_lsm.c` and
//!   `progs/syscall.c` with the verdicts `prog_tests/signed_loader.c` and
//!   `prog_tests/syscall.c` state.
//! - [`sleepable`]: `progs/test_sleepable_tracepoints_fail.c`,
//!   `progs/test_sleepable_tracepoints.c`, `progs/fentry_sleepable.c`,
//!   `progs/fexit_sleep.c`, `progs/test_attach_kprobe_sleepable.c`;
//!   `verifier/sleepable.c`.
//! - [`tail_call`]: `progs/verifier_tailcall.c`,
//!   `progs/verifier_tailcall_jit.c`, `progs/verifier_runtime_jit.c`,
//!   `progs/tailcall_bpf2bpf_hierarchy2.c`,
//!   `progs/tailcall_bpf2bpf_hierarchy3.c`, `progs/tailcall_callback.c`,
//!   `progs/tailcall_fail.c`; the `tailcall*.c` objects whose loads
//!   `prog_tests/tailcalls.c` states (`progs/tailcall1.c` to
//!   `progs/tailcall6.c`, `progs/tailcall_bpf2bpf*.c`,
//!   `progs/tailcall_cgrp_storage*.c`, `progs/tailcall_freplace.c`,
//!   `progs/tailcall_poke.c`, `progs/tailcall_sleepable.c`),
//!   `progs/lsm_tailcall.c` and `progs/epilogue_tailcall.c`.
//! - [`async_callback`]: `progs/verifier_async_cb_context.c`,
//!   `progs/async_stack_depth.c`, `progs/timer_failure.c`,
//!   `progs/wq_failures.c`, `progs/task_work_fail.c`; the timer, workqueue and
//!   task work objects whose load a `prog_tests/*.c` file states:
//!   `progs/timer.c`, `progs/timer_interrupt.c`, `progs/timer_crash.c`,
//!   `progs/timer_lockup.c`, `progs/timer_mim.c`, `progs/timer_mim_reject.c`,
//!   `progs/timer_start_deadlock.c`, `progs/timer_start_delete_race.c`,
//!   `progs/free_timer.c`, `progs/rhash_timer.c`, `progs/wq.c`,
//!   `progs/task_work.c`, `progs/task_work_stress.c`, `progs/ksock_wq.c`.
//! - [`exception`]: `progs/exceptions_assert.c`, `progs/exceptions_fail.c`,
//!   `progs/exceptions.c`, `progs/exceptions_ext.c`, `progs/exhandler_kern.c`.
//! - [`struct_ops`]: `progs/dummy_st_ops_fail.c`,
//!   `progs/struct_ops_kptr_return_fail__*.c`, `progs/struct_ops_multi_args.c`,
//!   `progs/struct_ops_refcounted_fail__*.c`,
//!   `progs/bpf_qdisc_fail__untrusted_write.c`, `progs/epilogue_exit.c`,
//!   `progs/pro_epilogue.c`, `progs/pro_epilogue_goto_start.c`,
//!   `progs/pro_epilogue_with_kfunc.c`; the `struct_ops` objects whose load a
//!   `prog_tests/*.c` file states: `progs/struct_ops_maybe_null.c`,
//!   `progs/struct_ops_kptr_return.c`, `progs/struct_ops_refcounted.c`,
//!   `progs/struct_ops_autocreate.c`, `progs/struct_ops_autocreate2.c`,
//!   `progs/struct_ops_forgotten_cb.c`, `progs/struct_ops_module.c`,
//!   `progs/struct_ops_private_stack*.c`, `progs/struct_ops_multi_pages.c`,
//!   `progs/struct_ops_id_ops_mapping1.c`,
//!   `progs/struct_ops_id_ops_mapping2.c`, `progs/struct_ops_assoc*.c`,
//!   `progs/struct_ops_arena.c`, `progs/struct_ops_arena_attach.c`,
//!   `progs/dummy_st_ops_success.c`, `progs/trace_dummy_st_ops.c`; the
//!   congestion control objects of `prog_tests/bpf_tcp_ca.c`
//!   (`progs/bpf_cubic.c`, `progs/bpf_cc_cubic.c`, `progs/bpf_dctcp.c`,
//!   `progs/bpf_dctcp_release.c`, `progs/tcp_ca_incompl_cong_ops.c`,
//!   `progs/tcp_ca_kfunc.c`, `progs/tcp_ca_update.c`,
//!   `progs/tcp_ca_write_sk_pacing.c`), the qdisc objects of
//!   `prog_tests/bpf_qdisc.c` (`progs/bpf_qdisc_fifo.c`,
//!   `progs/bpf_qdisc_fq.c`, `progs/bpf_qdisc_fail__incompl_ops.c`) and
//!   `progs/bpf_smc.c`, among the others the module doc of the family names.
//!
//! The `progs/*.c` objects the selftests read for their types alone, each
//! named with the reader of its BTF: `progs/btf_data.c` (the BTF
//! `resolve_btfids` patches into `resolve_btfids.test.o` for
//! `prog_tests/resolve_btfids.c`); `progs/btf_dump_test_case_bitfields.c`,
//! `progs/btf_dump_test_case_multidim.c`,
//! `progs/btf_dump_test_case_namespacing.c`,
//! `progs/btf_dump_test_case_ordering.c`,
//! `progs/btf_dump_test_case_packing.c`,
//! `progs/btf_dump_test_case_padding.c` and
//! `progs/btf_dump_test_case_syntax.c` (the BTF `prog_tests/btf_dump.c` and
//! `prog_tests/btf_endian.c` parse with `btf__parse_elf` and print as C);
//! `progs/btf__stack_arg_precision.c` and
//! `progs/btf__verifier_stack_arg_order.c` (the function BTF
//! `__btf_func_path` lends to the programs of `progs/stack_arg_precision.c`
//! in [`precision`] and of `progs/verifier_stack_arg_order.c` in [`call`]).
//!
//! The `progs/*.c` objects a selftest loads without stating a verdict on a
//! program: `progs/veristat_foo.c` and `progs/veristat_bar.c` (the name
//! filters of `prog_tests/test_veristat.c` check which programs `veristat`
//! lists).
//!
//! The programs a runner loads as a probe of the kernel, without stating a
//! verdict on them, the answer choosing a setting of the run:
//! `testing_prog_flags` of `testing_helpers.c` (`r0 = 0; exit` under
//! `BPF_F_TEST_RND_HI32` and under `BPF_F_TEST_REG_INVARIANTS`, the flags
//! the kernel admits joining the flags of every later load),
//! `max_verifier_log_size` of `veristat.c` (`w0 = w0; exit` with a log
//! buffer at the address -1, `-EFAULT` choosing the large log size) and
//! `is_xdp_supported` of `xskxceiver.c` (`r0 = XDP_PASS; exit`, whose load
//! and attach choose the driver mode of the run).
//!
//! The families that gather the programs of the kernel tree outside
//! `tools/testing/selftests/bpf` whose verdict a kernel runner states, each
//! with the files it gathers:
//!
//! - [`scheduler`]: the `sched_ext` objects of
//!   `tools/testing/selftests/sched_ext` (`*.bpf.c` with the verdicts of the
//!   runners `*.c`) and the `scx_lib_init_probe` program of
//!   `tools/sched_ext/include/scx/common.bpf.h` each of them loads.
//! - [`classic`]: the classic programs `bpf_check_classic` decides, those of
//!   `lib/test_bpf.c`, the seccomp filters of `tools/testing/selftests/seccomp`
//!   and `tools/testing/selftests/arm64/abi`, and the socket filters of
//!   `tools/testing/selftests/net` and `tools/testing/selftests/drivers/net`.
//! - The eBPF programs of `lib/test_bpf.c`, each in the family of its
//!   instructions: [`arithmetic`] (the `INT:` programs, `ALU64_*` and `MOV
//!   REG64`), [`subregister`] (`ALU_*`, `ALU32_*` and `MOV REG32`),
//!   [`division`] (the divisions and remainders), [`byte_swap`] (`ALU_END_*`
//!   and `BSWAP`), [`sign_extension`] (`MOVSX` and `LDX_MEMSX`), [`immediate`]
//!   (`LD_IMM64` and `LD IMM64`), [`jump`] (`JMP_*`, `JMP32_*`, the short and
//!   long jumps and the conditional jumps with a constant decision), [`load`]
//!   (`LDX_MEM_*` and `BPF_LDX_MEM`), [`stack`] (`ST_MEM_*`, `STX_MEM_*` and
//!   `BPF_STX_MEM`), [`atomic`] (`BPF_ATOMIC`, `Atomic_*` and `ATOMIC_*`) and
//!   [`tail_call`] (`tail_call_tests[]`).
//!
//! The programs of the uBPF suite (`3rd/ubpf`) read the same way, each with
//! the verdict uBPF gives it on the eBPF lane:
//!
//! - A file of `tests` (`*.data`, and `err-write-r10.dst`) spells one program
//!   in its `-- asm` or `-- raw` section and its verdict in its `-- result`,
//!   `-- error` or `-- error pattern` section; its body takes the name of the
//!   file in snake case, the directories `errors`, `extensions` and `helpers`
//!   left out and `tcp-port-80`, `tcp-sack` and `elf` kept as a prefix
//!   (`errors/err-jmp-out.data` reads as `err_jmp_out`,
//!   `tcp-port-80/match.data` as `tcp_port_80_match`). A program uBPF loads and
//!   runs to its `-- result` takes the holding sense on the eBPF lane, and a
//!   program uBPF ends with an error takes the contrary sense, the message
//!   standing in the doc: an error of the load (`Failed to load code:`,
//!   `validate` and the loader around it) reads as [`ended`] in place of the
//!   instruction it names, and an error of the run (`uBPF error:`, the
//!   `bounds_check` of the interpreter) reads as the access itself outside the
//!   region it addresses. A file that states an error beside a result takes the
//!   error.
//! - uBPF hands `r1` the bytes of the `-- mem` section, which read as `mem:
//!   &[u8; N]` (`&mut` where the program writes them), and `r2` their count;
//!   without `-- mem`, `r1` and `r2` hold 0. The stack of
//!   `UBPF_EBPF_STACK_SIZE` (4096 bytes, 8 frames of 512) holds the frames,
//!   `r10` at its end for the program and 256 bytes
//!   (`UBPF_EBPF_LOCAL_FUNCTION_STACK_SIZE`) lower for each local function, or
//!   the size a registered `stack_usage_calculator` answers.
//! - uBPF answers zero for a division by zero and keeps the dividend for a
//!   remainder by zero, the immediate zero included, so [`div64`] to [`smod32`]
//!   read every division of a uBPF program.
//! - The helpers the runner registers (`vm/test.c`, `register_functions`: 0
//!   [`gather_bytes`], 1 [`memfrob`], 2 [`trash_registers`], 3 [`sqrti`], 4
//!   [`strcmp_ext`], 5 [`unwind`]) read as foreign functions declared once in
//!   this module under those names.
//! - Where the kernel selftests state a verdict on a program of the same form,
//!   the body carries that verdict on the Kernel Safe and Express Data Path
//!   lanes beside the uBPF verdict.
//! - A file of `tests/elf` patches, through its `-- pyelf` section, the ELF
//!   object `template` of `test_framework/test_elf.py` builds (`mov %r1, 1764;
//!   call sqrti; exit`); a load `ubpf_load_elf` ends before `validate` reads as
//!   a body of [`ended`] alone, and `ok.data` as the program.
//! - A program of `custom_tests/srcs/*.cc` that states a verdict on its load
//!   reads its instructions from `custom_tests/data/*.input` and takes the name
//!   of the source file, `ubpf_test_` left out.
//!
//! The uBPF families, each with the files it gathers: [`arithmetic`] (the
//! shifts), [`division`] (the divisions and remainders), [`control_flow`]
//! (the jumps, opcodes and registers `validate` ends, `early-exit.data`),
//! [`immediate`] (the 64-bit immediate loads), [`byte_swap`]
//! (`err-endian-size.data`), [`call`] (the local calls and the frames of
//! local functions), [`helper`] (the helper calls), [`stack`] (the stack and
//! the bounds check), [`packet`] (the programs that read `-- mem` through
//! `r1`), [`sign_extension`] (the sign-extending loads), [`loop`](r#loop)
//! (the multiplication loops), [`atomic`] (`ubpf_test_atomic_validate.cc`)
//! and [`load`] (the reloads, the instruction limit and the ELF loader).
//!
//! The uBPF files that state no verdict on a program: `alu.data`,
//! `alu64.data`, `jmp.data`, `ldx.data`, `st.data` and `stx.data` (the
//! encodings `test_framework/test_assembler.py` compares), and the
//! `custom_tests` that exercise the host interfaces of the machine
//! (`ubpf_test_constant_blinding.cc`, `ubpf_test_debug_function.cc`,
//! `ubpf_test_default_dispatcher_helper_context.cc`,
//! `ubpf_test_external_dispatcher_context_overwrite.cc`,
//! `ubpf_test_external_dispatcher_simple_context.cc`,
//! `ubpf_test_elf_unrelocated_local_call.cc`,
//! `ubpf_test_jit_buffer_too_small.cc`, `ubpf_test_readonly_bytecode.cc`,
//! `ubpf_test_reload_code_memleak.cc`, `ubpf_test_update_dispatcher.cc`,
//! `ubpf_test_update_helpers.cc`). The four `ubpf_test_safe_profile_*.cc`
//! read the safe execution profile (`vm/ubpf_safe.c`), the checker the
//! runner selects beside `validate`, which the eBPF lane leaves to its own
//! reading.
#![allow(
    unexpected_cfgs,
    reason = "`polyasm_assert_pending` opens the requirements of `pending!`"
)]

mod alignment;
mod arena;
mod arithmetic;
mod async_callback;
mod atomic;
mod attachment;
mod bounds;
mod btf;
mod byte_swap;
mod call;
mod checkers;
mod classic;
mod context;
mod control_flow;
mod division;
mod dynptr;
mod exception;
mod global_function;
mod graph;
mod helper;
mod immediate;
mod initialization;
mod iterator;
mod jump;
mod kfunc;
mod kptr;
mod liveness;
mod load;
mod lock;
mod r#loop;
mod map_pointer;
mod map_value;
mod null_pointer;
mod packet;
mod precision;
mod reference;
mod return_value;
mod scalar;
mod scheduler;
mod sign_extension;
mod sleepable;
mod socket;
mod socket_map;
mod spill_fill;
mod stack;
mod struct_ops;
mod subregister;
mod tail_call;
mod unprivileged;

use super::*;

/// `CAP_NET_ADMIN`, the capability of the network program types.
const CAP_NET_ADMIN: u32 = 12;

/// `CAP_BPF`, the capability of the `bpf` system call.
const CAP_BPF: u32 = 39;

/// `BPF_F_NO_COMMON_LRU`, the map creation flag `1U << 1`.
const BPF_F_NO_COMMON_LRU: u32 = 1 << 1;

/// `BPF_F_CLONE`, the map creation flag `1U << 9`.
const BPF_F_CLONE: u32 = 1 << 9;

/// `BPF_PROG_TYPE_SOCKET_FILTER`, entry 1 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_SOCKET_FILTER: u32 = 1;

/// `BPF_PROG_TYPE_KPROBE`, entry 2 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_KPROBE: u32 = 2;

/// `BPF_PROG_TYPE_SCHED_CLS`, entry 3 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;

/// `BPF_PROG_TYPE_SCHED_ACT`, entry 4 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_SCHED_ACT: u32 = 4;

/// `BPF_PROG_TYPE_TRACEPOINT`, entry 5 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_TRACEPOINT: u32 = 5;

/// `BPF_PROG_TYPE_XDP`, entry 6 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_XDP: u32 = 6;

/// `BPF_PROG_TYPE_PERF_EVENT`, entry 7 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_PERF_EVENT: u32 = 7;

/// `BPF_PROG_TYPE_CGROUP_SKB`, entry 8 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_CGROUP_SKB: u32 = 8;

/// `BPF_PROG_TYPE_CGROUP_SOCK`, entry 9 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_CGROUP_SOCK: u32 = 9;

/// `BPF_PROG_TYPE_LWT_IN`, entry 10 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_LWT_IN: u32 = 10;

/// `BPF_PROG_TYPE_LWT_OUT`, entry 11 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_LWT_OUT: u32 = 11;

/// `BPF_PROG_TYPE_LWT_XMIT`, entry 12 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_LWT_XMIT: u32 = 12;

/// `BPF_PROG_TYPE_SOCK_OPS`, entry 13 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_SOCK_OPS: u32 = 13;

/// `BPF_PROG_TYPE_SK_SKB`, entry 14 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_SK_SKB: u32 = 14;

/// `BPF_PROG_TYPE_CGROUP_DEVICE`, entry 15 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_CGROUP_DEVICE: u32 = 15;

/// `BPF_PROG_TYPE_SK_MSG`, entry 16 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_SK_MSG: u32 = 16;

/// `BPF_PROG_TYPE_RAW_TRACEPOINT`, entry 17 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_RAW_TRACEPOINT: u32 = 17;

/// `BPF_PROG_TYPE_CGROUP_SOCK_ADDR`, entry 18 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;

/// `BPF_PROG_TYPE_LWT_SEG6LOCAL`, entry 19 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_LWT_SEG6LOCAL: u32 = 19;

/// `BPF_PROG_TYPE_LIRC_MODE2`, entry 20 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_LIRC_MODE2: u32 = 20;

/// `BPF_PROG_TYPE_SK_REUSEPORT`, entry 21 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_SK_REUSEPORT: u32 = 21;

/// `BPF_PROG_TYPE_FLOW_DISSECTOR`, entry 22 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_FLOW_DISSECTOR: u32 = 22;

/// `BPF_PROG_TYPE_CGROUP_SYSCTL`, entry 23 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_CGROUP_SYSCTL: u32 = 23;

/// `BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE`, entry 24 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE: u32 = 24;

/// `BPF_PROG_TYPE_CGROUP_SOCKOPT`, entry 25 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_CGROUP_SOCKOPT: u32 = 25;

/// `BPF_PROG_TYPE_TRACING`, entry 26 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_TRACING: u32 = 26;

/// `BPF_PROG_TYPE_STRUCT_OPS`, entry 27 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_STRUCT_OPS: u32 = 27;

/// `BPF_PROG_TYPE_EXT`, entry 28 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_EXT: u32 = 28;

/// `BPF_PROG_TYPE_LSM`, entry 29 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_LSM: u32 = 29;

/// `BPF_PROG_TYPE_SK_LOOKUP`, entry 30 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_SK_LOOKUP: u32 = 30;

/// `BPF_PROG_TYPE_SYSCALL`, entry 31 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_SYSCALL: u32 = 31;

/// `BPF_PROG_TYPE_NETFILTER`, entry 32 of `enum bpf_prog_type`.
const BPF_PROG_TYPE_NETFILTER: u32 = 32;

/// `BPF_CGROUP_INET_INGRESS`, entry 0 of `enum bpf_attach_type`.
const BPF_CGROUP_INET_INGRESS: u32 = 0;

/// `BPF_CGROUP_INET_EGRESS`, entry 1 of `enum bpf_attach_type`.
const BPF_CGROUP_INET_EGRESS: u32 = 1;

/// `BPF_CGROUP_INET_SOCK_CREATE`, entry 2 of `enum bpf_attach_type`.
const BPF_CGROUP_INET_SOCK_CREATE: u32 = 2;

/// `BPF_CGROUP_SOCK_OPS`, entry 3 of `enum bpf_attach_type`.
const BPF_CGROUP_SOCK_OPS: u32 = 3;

/// `BPF_SK_SKB_STREAM_PARSER`, entry 4 of `enum bpf_attach_type`.
const BPF_SK_SKB_STREAM_PARSER: u32 = 4;

/// `BPF_SK_SKB_STREAM_VERDICT`, entry 5 of `enum bpf_attach_type`.
const BPF_SK_SKB_STREAM_VERDICT: u32 = 5;

/// `BPF_CGROUP_DEVICE`, entry 6 of `enum bpf_attach_type`.
const BPF_CGROUP_DEVICE: u32 = 6;

/// `BPF_SK_MSG_VERDICT`, entry 7 of `enum bpf_attach_type`.
const BPF_SK_MSG_VERDICT: u32 = 7;

/// `BPF_CGROUP_INET4_BIND`, entry 8 of `enum bpf_attach_type`.
const BPF_CGROUP_INET4_BIND: u32 = 8;

/// `BPF_CGROUP_INET6_BIND`, entry 9 of `enum bpf_attach_type`.
const BPF_CGROUP_INET6_BIND: u32 = 9;

/// `BPF_CGROUP_INET4_CONNECT`, entry 10 of `enum bpf_attach_type`.
const BPF_CGROUP_INET4_CONNECT: u32 = 10;

/// `BPF_CGROUP_INET6_CONNECT`, entry 11 of `enum bpf_attach_type`.
const BPF_CGROUP_INET6_CONNECT: u32 = 11;

/// `BPF_CGROUP_INET4_POST_BIND`, entry 12 of `enum bpf_attach_type`.
const BPF_CGROUP_INET4_POST_BIND: u32 = 12;

/// `BPF_CGROUP_INET6_POST_BIND`, entry 13 of `enum bpf_attach_type`.
const BPF_CGROUP_INET6_POST_BIND: u32 = 13;

/// `BPF_CGROUP_UDP4_SENDMSG`, entry 14 of `enum bpf_attach_type`.
const BPF_CGROUP_UDP4_SENDMSG: u32 = 14;

/// `BPF_CGROUP_UDP6_SENDMSG`, entry 15 of `enum bpf_attach_type`.
const BPF_CGROUP_UDP6_SENDMSG: u32 = 15;

/// `BPF_LIRC_MODE2`, entry 16 of `enum bpf_attach_type`.
const BPF_LIRC_MODE2: u32 = 16;

/// `BPF_FLOW_DISSECTOR`, entry 17 of `enum bpf_attach_type`.
const BPF_FLOW_DISSECTOR: u32 = 17;

/// `BPF_CGROUP_SYSCTL`, entry 18 of `enum bpf_attach_type`.
const BPF_CGROUP_SYSCTL: u32 = 18;

/// `BPF_CGROUP_UDP4_RECVMSG`, entry 19 of `enum bpf_attach_type`.
const BPF_CGROUP_UDP4_RECVMSG: u32 = 19;

/// `BPF_CGROUP_UDP6_RECVMSG`, entry 20 of `enum bpf_attach_type`.
const BPF_CGROUP_UDP6_RECVMSG: u32 = 20;

/// `BPF_CGROUP_GETSOCKOPT`, entry 21 of `enum bpf_attach_type`.
const BPF_CGROUP_GETSOCKOPT: u32 = 21;

/// `BPF_CGROUP_SETSOCKOPT`, entry 22 of `enum bpf_attach_type`.
const BPF_CGROUP_SETSOCKOPT: u32 = 22;

/// `BPF_TRACE_RAW_TP`, entry 23 of `enum bpf_attach_type`.
const BPF_TRACE_RAW_TP: u32 = 23;

/// `BPF_TRACE_FENTRY`, entry 24 of `enum bpf_attach_type`.
const BPF_TRACE_FENTRY: u32 = 24;

/// `BPF_TRACE_FEXIT`, entry 25 of `enum bpf_attach_type`.
const BPF_TRACE_FEXIT: u32 = 25;

/// `BPF_MODIFY_RETURN`, entry 26 of `enum bpf_attach_type`.
const BPF_MODIFY_RETURN: u32 = 26;

/// `BPF_LSM_MAC`, entry 27 of `enum bpf_attach_type`.
const BPF_LSM_MAC: u32 = 27;

/// `BPF_TRACE_ITER`, entry 28 of `enum bpf_attach_type`.
const BPF_TRACE_ITER: u32 = 28;

/// `BPF_CGROUP_INET4_GETPEERNAME`, entry 29 of `enum bpf_attach_type`.
const BPF_CGROUP_INET4_GETPEERNAME: u32 = 29;

/// `BPF_CGROUP_INET6_GETPEERNAME`, entry 30 of `enum bpf_attach_type`.
const BPF_CGROUP_INET6_GETPEERNAME: u32 = 30;

/// `BPF_CGROUP_INET4_GETSOCKNAME`, entry 31 of `enum bpf_attach_type`.
const BPF_CGROUP_INET4_GETSOCKNAME: u32 = 31;

/// `BPF_CGROUP_INET6_GETSOCKNAME`, entry 32 of `enum bpf_attach_type`.
const BPF_CGROUP_INET6_GETSOCKNAME: u32 = 32;

/// `BPF_XDP_DEVMAP`, entry 33 of `enum bpf_attach_type`.
const BPF_XDP_DEVMAP: u32 = 33;

/// `BPF_CGROUP_INET_SOCK_RELEASE`, entry 34 of `enum bpf_attach_type`.
const BPF_CGROUP_INET_SOCK_RELEASE: u32 = 34;

/// `BPF_XDP_CPUMAP`, entry 35 of `enum bpf_attach_type`.
const BPF_XDP_CPUMAP: u32 = 35;

/// `BPF_SK_LOOKUP`, entry 36 of `enum bpf_attach_type`.
const BPF_SK_LOOKUP: u32 = 36;

/// `BPF_XDP`, entry 37 of `enum bpf_attach_type`.
const BPF_XDP: u32 = 37;

/// `BPF_SK_SKB_VERDICT`, entry 38 of `enum bpf_attach_type`.
const BPF_SK_SKB_VERDICT: u32 = 38;

/// `BPF_SK_REUSEPORT_SELECT`, entry 39 of `enum bpf_attach_type`.
const BPF_SK_REUSEPORT_SELECT: u32 = 39;

/// `BPF_SK_REUSEPORT_SELECT_OR_MIGRATE`, entry 40 of `enum bpf_attach_type`.
const BPF_SK_REUSEPORT_SELECT_OR_MIGRATE: u32 = 40;

/// `BPF_TRACE_KPROBE_MULTI`, entry 42 of `enum bpf_attach_type`.
const BPF_TRACE_KPROBE_MULTI: u32 = 42;

/// `BPF_LSM_CGROUP`, entry 43 of `enum bpf_attach_type`.
const BPF_LSM_CGROUP: u32 = 43;

/// `BPF_NETFILTER`, entry 45 of `enum bpf_attach_type`.
const BPF_NETFILTER: u32 = 45;

/// `BPF_TCX_INGRESS`, entry 46 of `enum bpf_attach_type`.
const BPF_TCX_INGRESS: u32 = 46;

/// `BPF_TCX_EGRESS`, entry 47 of `enum bpf_attach_type`.
const BPF_TCX_EGRESS: u32 = 47;

/// `BPF_TRACE_UPROBE_MULTI`, entry 48 of `enum bpf_attach_type`.
const BPF_TRACE_UPROBE_MULTI: u32 = 48;

/// `BPF_CGROUP_UNIX_CONNECT`, entry 49 of `enum bpf_attach_type`.
const BPF_CGROUP_UNIX_CONNECT: u32 = 49;

/// `BPF_CGROUP_UNIX_SENDMSG`, entry 50 of `enum bpf_attach_type`.
const BPF_CGROUP_UNIX_SENDMSG: u32 = 50;

/// `BPF_CGROUP_UNIX_RECVMSG`, entry 51 of `enum bpf_attach_type`.
const BPF_CGROUP_UNIX_RECVMSG: u32 = 51;

/// `BPF_CGROUP_UNIX_GETPEERNAME`, entry 52 of `enum bpf_attach_type`.
const BPF_CGROUP_UNIX_GETPEERNAME: u32 = 52;

/// `BPF_CGROUP_UNIX_GETSOCKNAME`, entry 53 of `enum bpf_attach_type`.
const BPF_CGROUP_UNIX_GETSOCKNAME: u32 = 53;

/// `BPF_TRACE_KPROBE_SESSION`, entry 56 of `enum bpf_attach_type`.
const BPF_TRACE_KPROBE_SESSION: u32 = 56;

/// `BPF_TRACE_UPROBE_SESSION`, entry 57 of `enum bpf_attach_type`.
const BPF_TRACE_UPROBE_SESSION: u32 = 57;

/// `BPF_TRACE_FSESSION`, entry 58 of `enum bpf_attach_type`.
const BPF_TRACE_FSESSION: u32 = 58;

/// `BPF_TRACE_FENTRY_MULTI`, entry 59 of `enum bpf_attach_type`.
const BPF_TRACE_FENTRY_MULTI: u32 = 59;

/// `BPF_TRACE_FEXIT_MULTI`, entry 60 of `enum bpf_attach_type`.
const BPF_TRACE_FEXIT_MULTI: u32 = 60;

/// `BPF_TRACE_FSESSION_MULTI`, entry 61 of `enum bpf_attach_type`.
const BPF_TRACE_FSESSION_MULTI: u32 = 61;

/// `BPF_MAP_TYPE_HASH`, entry 1 of `enum bpf_map_type`.
const BPF_MAP_TYPE_HASH: u32 = 1;

/// `BPF_MAP_TYPE_ARRAY`, entry 2 of `enum bpf_map_type`.
const BPF_MAP_TYPE_ARRAY: u32 = 2;

/// `BPF_MAP_TYPE_PROG_ARRAY`, entry 3 of `enum bpf_map_type`.
const BPF_MAP_TYPE_PROG_ARRAY: u32 = 3;

/// `BPF_MAP_TYPE_PERF_EVENT_ARRAY`, entry 4 of `enum bpf_map_type`.
const BPF_MAP_TYPE_PERF_EVENT_ARRAY: u32 = 4;

/// `BPF_MAP_TYPE_PERCPU_HASH`, entry 5 of `enum bpf_map_type`.
const BPF_MAP_TYPE_PERCPU_HASH: u32 = 5;

/// `BPF_MAP_TYPE_PERCPU_ARRAY`, entry 6 of `enum bpf_map_type`.
const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;

/// `BPF_MAP_TYPE_STACK_TRACE`, entry 7 of `enum bpf_map_type`.
const BPF_MAP_TYPE_STACK_TRACE: u32 = 7;

/// `BPF_MAP_TYPE_CGROUP_ARRAY`, entry 8 of `enum bpf_map_type`.
const BPF_MAP_TYPE_CGROUP_ARRAY: u32 = 8;

/// `BPF_MAP_TYPE_LRU_HASH`, entry 9 of `enum bpf_map_type`.
const BPF_MAP_TYPE_LRU_HASH: u32 = 9;

/// `BPF_MAP_TYPE_LRU_PERCPU_HASH`, entry 10 of `enum bpf_map_type`.
const BPF_MAP_TYPE_LRU_PERCPU_HASH: u32 = 10;

/// `BPF_MAP_TYPE_LPM_TRIE`, entry 11 of `enum bpf_map_type`.
const BPF_MAP_TYPE_LPM_TRIE: u32 = 11;

/// `BPF_MAP_TYPE_ARRAY_OF_MAPS`, entry 12 of `enum bpf_map_type`.
const BPF_MAP_TYPE_ARRAY_OF_MAPS: u32 = 12;

/// `BPF_MAP_TYPE_HASH_OF_MAPS`, entry 13 of `enum bpf_map_type`.
const BPF_MAP_TYPE_HASH_OF_MAPS: u32 = 13;

/// `BPF_MAP_TYPE_DEVMAP`, entry 14 of `enum bpf_map_type`.
const BPF_MAP_TYPE_DEVMAP: u32 = 14;

/// `BPF_MAP_TYPE_SOCKMAP`, entry 15 of `enum bpf_map_type`.
const BPF_MAP_TYPE_SOCKMAP: u32 = 15;

/// `BPF_MAP_TYPE_CPUMAP`, entry 16 of `enum bpf_map_type`.
const BPF_MAP_TYPE_CPUMAP: u32 = 16;

/// `BPF_MAP_TYPE_XSKMAP`, entry 17 of `enum bpf_map_type`.
const BPF_MAP_TYPE_XSKMAP: u32 = 17;

/// `BPF_MAP_TYPE_SOCKHASH`, entry 18 of `enum bpf_map_type`.
const BPF_MAP_TYPE_SOCKHASH: u32 = 18;

/// `BPF_MAP_TYPE_CGROUP_STORAGE`, entry 19 of `enum bpf_map_type`.
const BPF_MAP_TYPE_CGROUP_STORAGE: u32 = 19;

/// `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY`, entry 20 of `enum bpf_map_type`.
const BPF_MAP_TYPE_REUSEPORT_SOCKARRAY: u32 = 20;

/// `BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE`, entry 21 of `enum bpf_map_type`.
const BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE: u32 = 21;

/// `BPF_MAP_TYPE_QUEUE`, entry 22 of `enum bpf_map_type`.
const BPF_MAP_TYPE_QUEUE: u32 = 22;

/// `BPF_MAP_TYPE_STACK`, entry 23 of `enum bpf_map_type`.
const BPF_MAP_TYPE_STACK: u32 = 23;

/// `BPF_MAP_TYPE_SK_STORAGE`, entry 24 of `enum bpf_map_type`.
const BPF_MAP_TYPE_SK_STORAGE: u32 = 24;

/// `BPF_MAP_TYPE_DEVMAP_HASH`, entry 25 of `enum bpf_map_type`.
const BPF_MAP_TYPE_DEVMAP_HASH: u32 = 25;

/// `BPF_MAP_TYPE_RINGBUF`, entry 27 of `enum bpf_map_type`.
const BPF_MAP_TYPE_RINGBUF: u32 = 27;

/// `BPF_MAP_TYPE_INODE_STORAGE`, entry 28 of `enum bpf_map_type`.
const BPF_MAP_TYPE_INODE_STORAGE: u32 = 28;

/// `BPF_MAP_TYPE_TASK_STORAGE`, entry 29 of `enum bpf_map_type`.
const BPF_MAP_TYPE_TASK_STORAGE: u32 = 29;

/// `BPF_MAP_TYPE_USER_RINGBUF`, entry 31 of `enum bpf_map_type`.
const BPF_MAP_TYPE_USER_RINGBUF: u32 = 31;

/// `BPF_MAP_TYPE_BLOOM_FILTER`, entry 30 of `enum bpf_map_type`.
const BPF_MAP_TYPE_BLOOM_FILTER: u32 = 30;

/// `BPF_MAP_TYPE_CGRP_STORAGE`, entry 32 of `enum bpf_map_type`.
const BPF_MAP_TYPE_CGRP_STORAGE: u32 = 32;

/// `BPF_MAP_TYPE_ARENA`, entry 33 of `enum bpf_map_type`.
const BPF_MAP_TYPE_ARENA: u32 = 33;

/// `BPF_MAP_TYPE_RHASH`, entry 35 of `enum bpf_map_type`.
const BPF_MAP_TYPE_RHASH: u32 = 35;

/// `BPF_F_NO_PREALLOC`, the map creation flag `1U << 0`.
const BPF_F_NO_PREALLOC: u32 = 1 << 0;

/// `BPF_F_STACK_BUILD_ID`, the map creation flag `1U << 5`.
const BPF_F_STACK_BUILD_ID: u32 = 1 << 5;

/// `BPF_F_MMAPABLE`, the map creation flag `1U << 10`.
const BPF_F_MMAPABLE: u32 = 1 << 10;

/// `BPF_F_PRESERVE_ELEMS`, the map creation flag `1U << 11`.
const BPF_F_PRESERVE_ELEMS: u32 = 1 << 11;

/// `BPF_F_INNER_MAP`, the map creation flag `1U << 12`.
const BPF_F_INNER_MAP: u32 = 1 << 12;

/// `BPF_F_NO_USER_CONV`, the map creation flag `1U << 18`.
const BPF_F_NO_USER_CONV: u32 = 1 << 18;

/// `BPF_F_RB_OVERWRITE`, the map creation flag `1U << 19`.
const BPF_F_RB_OVERWRITE: u32 = 1 << 19;

/// `BPF_ADD`, the operation field `0x00` of an ALU instruction.
const BPF_ADD: u8 = 0x00;

/// `BPF_SUB`, the operation field `0x10` of an ALU instruction.
const BPF_SUB: u8 = 0x10;

/// `BPF_MUL`, the operation field `0x20` of an ALU instruction.
const BPF_MUL: u8 = 0x20;

/// `BPF_DIV`, the operation field `0x30` of an ALU instruction.
const BPF_DIV: u8 = 0x30;

/// `BPF_OR`, the operation field `0x40` of an ALU instruction.
const BPF_OR: u8 = 0x40;

/// `BPF_AND`, the operation field `0x50` of an ALU instruction.
const BPF_AND: u8 = 0x50;

/// `BPF_LSH`, the operation field `0x60` of an ALU instruction.
const BPF_LSH: u8 = 0x60;

/// `BPF_RSH`, the operation field `0x70` of an ALU instruction.
const BPF_RSH: u8 = 0x70;

/// `BPF_MOD`, the operation field `0x90` of an ALU instruction.
const BPF_MOD: u8 = 0x90;

/// `BPF_XOR`, the operation field `0xa0` of an ALU instruction.
const BPF_XOR: u8 = 0xa0;

/// `BPF_MOV`, the operation field `0xb0` of an ALU instruction.
const BPF_MOV: u8 = 0xb0;

/// `BPF_ARSH`, the operation field `0xc0` of an ALU instruction.
const BPF_ARSH: u8 = 0xc0;

/// `BPF_JEQ`, the operation field `0x10` of a jump instruction.
const BPF_JEQ: u8 = 0x10;

/// `BPF_JGT`, the operation field `0x20` of a jump instruction.
const BPF_JGT: u8 = 0x20;

/// `BPF_JGE`, the operation field `0x30` of a jump instruction.
const BPF_JGE: u8 = 0x30;

/// `BPF_JSET`, the operation field `0x40` of a jump instruction.
const BPF_JSET: u8 = 0x40;

/// `BPF_JNE`, the operation field `0x50` of a jump instruction.
const BPF_JNE: u8 = 0x50;

/// `BPF_JSGT`, the operation field `0x60` of a jump instruction.
const BPF_JSGT: u8 = 0x60;

/// `BPF_JSGE`, the operation field `0x70` of a jump instruction.
const BPF_JSGE: u8 = 0x70;

/// `BPF_JLT`, the operation field `0xa0` of a jump instruction.
const BPF_JLT: u8 = 0xa0;

/// `BPF_JLE`, the operation field `0xb0` of a jump instruction.
const BPF_JLE: u8 = 0xb0;

/// `BPF_JSLT`, the operation field `0xc0` of a jump instruction.
const BPF_JSLT: u8 = 0xc0;

/// `BPF_JSLE`, the operation field `0xd0` of a jump instruction.
const BPF_JSLE: u8 = 0xd0;

/// `F_ALU32` of `lib/test_bpf.c`: [`alu_result`] narrows both operands to
/// their low 32 bits.
const F_ALU32: u32 = 1;

/// `F_SIGNED` of `lib/test_bpf.c`: [`alu_result`] reads both operands
/// signed, and narrows them by sign extension under [`F_ALU32`].
const F_SIGNED: u32 = 2;

unsafe extern "C" {
    /// An instruction every eBPF checker ends wherever it stands.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_ended"
    )]
    safe fn polyasm_assert_ebpf_ended() -> u64;

    /// The unprivileged loader, which every eBPF lane reads for the body
    /// this call opens: a process without `CAP_BPF`, `CAP_PERFMON`,
    /// `CAP_NET_ADMIN` and `CAP_SYS_ADMIN` under
    /// `kernel.unprivileged_bpf_disabled = 0`. The kernel loads a socket
    /// filter (`BPF_PROG_TYPE_SOCKET_FILTER`) and a `cgroup/skb` program alone
    /// for it and ends every other program type (`EPERM`), and admits the
    /// base helpers alone (`unknown func bpf_trace_printk#6`). It ends every
    /// bpf-to-bpf call, every `BPF_PSEUDO_FUNC` reference and every kfunc call
    /// (`loading/calling other bpf or kernel functions are allowed for CAP_BPF
    /// and CAP_SYS_ADMIN`), every back-edge (`back-edge from insn`) and every
    /// program past `BPF_MAXINSNS` (4096 instructions). It ends every pointer
    /// leak: a pointer returned in `r0` (`R0 leaks addr as return value`),
    /// stored into a map value, the context or other memory (`R1 leaks addr
    /// into map`), handed to a helper as a scalar (`leaks addr into helper
    /// function`), copied in part (`R1 partial copy of pointer`), spilled and
    /// filled as a scalar (`leaking pointer from stack`) or compared (`R1
    /// pointer comparison prohibited`), a null check of a pointer that may
    /// hold null and the comparison of two packet pointers aside. It ends
    /// every arithmetic on a pointer other than the addition or subtraction
    /// of a scalar the kernel bounds (`R1 pointer arithmetic prohibited`, `R1
    /// has unknown scalar with mixed signed bounds`, `R1 has pointer with
    /// unsupported alu operation`, `R1 stack pointer arithmetic goes out of
    /// range`, `R0 pointer arithmetic of map value goes out of range`), the
    /// subtraction of two pointers, and an access of the kernel memory a BTF
    /// pointer or a map pointer names (`access is allowed only to CAP_PERFMON
    /// and CAP_SYS_ADMIN`). It ends a read of a frame slot the program leaves
    /// unwritten (`invalid read from stack`), the kernel holding
    /// `allow_uninit_stack` for `CAP_PERFMON` alone. It hardens every path
    /// against speculation (`bypass_spec_v1` and `bypass_spec_v4` off): the
    /// kernel walks the path a mispredicted branch takes and ends there what
    /// it ends on a real path, apart from the paths a `nospec` barrier it
    /// places stops, masks the scalar of each pointer arithmetic against the
    /// range of its region, and ends a tail call that two map pointers reach
    /// (`tail_call abusing map_ptr`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_loader_unprivileged"
    )]
    safe fn polyasm_assert_ebpf_unprivileged();

    /// One capability the loader of [`polyasm_assert_ebpf_unprivileged`]
    /// takes back, the way `__caps_unpriv` grants it: `CAP_BPF` admits the
    /// bpf-to-bpf calls, the kfunc calls, the bounded loops, the 1 million
    /// instructions of `BPF_COMPLEXITY_LIMIT_INSNS` and the program types
    /// outside the network and tracing ones, and `CAP_NET_ADMIN` beside it
    /// admits the network program types (`tc`, `xdp`); the pointer leaks, the
    /// unwritten frame slots and the speculation hardening stay with the
    /// `CAP_PERFMON` the loader keeps out (`bpf_rdonly_cast is allowed only to
    /// CAP_PERFMON and CAP_SYS_ADMIN`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_loader_capable"
    )]
    safe fn polyasm_assert_ebpf_capable(capability: u32);

    /// The kernel without a JIT (`bpf_jit_enable = 0`, `jit_requested` off),
    /// which every eBPF lane reads for the body this call opens: the kernel
    /// runs the program in its interpreter, adds the hidden slots of
    /// `may_goto` to the frame and ends a frame past `MAX_BPF_STACK` (512
    /// bytes) once it adds them (`stack size 520(extra 8) is too large`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_loader_interpreter"
    )]
    safe fn polyasm_assert_ebpf_interpreter();

    /// The sleepable loader, which every eBPF lane reads for the body this
    /// call opens: the program loads with `BPF_F_SLEEPABLE`
    /// (`prog->sleepable`), and the kernel walks it from its entry with
    /// `in_sleepable` set (`do_check_common`, `kernel/bpf/verifier.c:19511`,
    /// `:19738`; `in_sleepable`, `:4573`). Such a program holds an RCU read
    /// region only inside `bpf_rcu_read_lock` and `bpf_rcu_read_unlock`, a
    /// lock, a non-preemptible region or an IRQ-disabled region (`in_rcu_cs`,
    /// `:4578` to `:4587`), so a load of a field `BTF_TYPE_SAFE_RCU` lists
    /// outside them answers an untrusted pointer (`:6102`); a helper that may
    /// sleep (`fn->might_sleep`: `bpf_copy_from_user`,
    /// `bpf_copy_from_user_task`, `bpf_d_path` and the rest), a kfunc flagged
    /// `KF_SLEEPABLE` and a global function that may sleep stand inside such a
    /// program and outside those regions alone (`in_sleepable_context`,
    /// `:10800`: `sleepable helper %s#%d in %s`, `:10905`; `program must be
    /// sleepable to call sleepable kfunc %s`, `:13875`; `kernel func %s is
    /// sleepable within %s`, `:13979`; `sleepable global function %s() called
    /// in %s`, `:9960`). It admits `css_task_iter` in every program type
    /// (`check_css_task_iter_allowlist`, `:12683`), ends every map type past
    /// the array, hash, trie, map of maps, ring buffer, local storage, queue,
    /// stack, arena, instruction array and program array types (`Sleepable
    /// programs can only use array, hash, ringbuf and local storage maps`,
    /// `:18875` to `:18901`), ends every program type past `fentry`, `fexit`,
    /// `fmod_ret`, `iter`, `tp_btf`, the session and multi attach types, `lsm`
    /// outside `lsm_cgroup`, `kprobe` (for the uprobes), `struct_ops`,
    /// `raw_tp` and `tracepoint` (`can_be_sleepable`, `:20507`, `:20552`), and
    /// ends a sleepable program at a tracepoint the task runs without faults
    /// (`Sleepable program cannot attach to non-faultable tracepoint`,
    /// `:20296`) and at a function outside the sleepable set (`%s is not
    /// sleepable`, `:20428`). A `syscall` program loads sleepable alone
    /// (`Syscall programs can only be sleepable`, `:20548`). A body without
    /// the call reads the program the kernel walks with `in_sleepable` clear,
    /// inside one RCU read region from its entry to its exit.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_loader_sleepable"
    )]
    safe fn polyasm_assert_ebpf_sleepable();

    /// The mark of a global function, which every eBPF lane reads for the
    /// function this call opens: the kernel checks the function once, apart
    /// from its callers, for every argument its prototype admits (a pointer
    /// argument null or memory of the size of its pointee, a scalar argument
    /// any value of its type), and checks each call against the prototype
    /// alone (`Func#1 ('global_func') is safe for any args that match its
    /// prototype`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_loader_global"
    )]
    safe fn polyasm_assert_ebpf_global();

    /// The guard of instructions no edge of the instruction graph reaches,
    /// which the body spells inside the block this call guards. The kernel
    /// scans the whole instruction stream before it walks a path
    /// (`bpf_check_cfg`, `kernel/bpf/cfg.c:650-661`): every instruction its
    /// depth-first walk from the entry leaves unexplored ends the load
    /// (`unreachable insn 6`), for every loader. The Kernel Safe and Express
    /// Data Path lanes end the program wherever this call stands in any
    /// function of the body, reached or unreached. The eBPF lane reads uBPF
    /// `validate`, which admits such instructions; there the call answers
    /// false, so no path enters the block it guards.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_unreachable_instruction"
    )]
    safe fn polyasm_assert_ebpf_unreachable_instruction() -> bool;

    /// `uint64_t gather_bytes(uint8_t a, uint8_t b, uint8_t c, uint8_t d,
    /// uint8_t e)`, helper 0 of the uBPF runner (`vm/test.c`,
    /// `register_functions`): answers `a << 32 | b << 24 | c << 16 | d << 8 |
    /// e` of the low byte of each argument register.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ubpf_helper_gather_bytes"
    )]
    safe fn gather_bytes(a: u64, b: u64, c: u64, d: u64, e: u64) -> u64;

    /// `void *memfrob(void *s, size_t n)`, helper 1 of the uBPF runner:
    /// takes the exclusive or of 42 into each of the `n` bytes at `s`, memory
    /// the run reaches past the bounds check of the interpreter, and answers
    /// `s`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ubpf_helper_memfrob"
    )]
    safe fn memfrob(s: *mut u8, n: u64) -> u64;

    /// `void trash_registers(void)`, helper 2 of the uBPF runner (`no_op` of
    /// `ubpf_plugin/test_helpers.h`): overwrites the caller-saved registers of
    /// the host, which leaves `r6` to `r9` as the program wrote them.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ubpf_helper_trash_registers"
    )]
    safe fn trash_registers() -> u64;

    /// `uint32_t sqrti(uint32_t x)`, helper 3 of the uBPF runner: answers the
    /// integer square root of the low 32 bits of `x`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ubpf_helper_sqrti"
    )]
    safe fn sqrti(x: u64) -> u64;

    /// `int strcmp(const char *a, const char *b)`, helper 4 of the uBPF
    /// runner (`strcmp_ext`): compares the two strings up to their first zero
    /// byte, memory the run reaches past the bounds check of the
    /// interpreter.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ubpf_helper_strcmp_ext"
    )]
    safe fn strcmp_ext(a: *const u8, b: *const u8) -> u64;

    /// `uint64_t unwind(uint64_t i)`, helper 5 of the uBPF runner, the
    /// function `ubpf_set_unwind_function_index` names: answers `i`, and an
    /// answer of 0 ends the run with `r0` at 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ubpf_helper_unwind"
    )]
    safe fn unwind(i: u64) -> u64;

    /// `long bpf_trace_printk(const char *fmt, u32 fmt_size, ...)`: the
    /// kernel takes `fmt` as readable memory of `fmt_size` bytes (a frame,
    /// packet, map key, map value or other memory pointer, `ARG_PTR_TO_MEM |
    /// MEM_RDONLY`) and `fmt_size` as its size (`ARG_CONST_SIZE`), and prints
    /// the format to the trace pipe.
    ///
    /// The kernel types the call through `bpf_trace_printk_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_trace_printk"
    )]
    safe fn bpf_trace_printk(fmt: *const u8, fmt_size: u64) -> u64;

    /// `void *bpf_rdonly_cast(const void *obj__ign, u32 btf_id__k)`: the
    /// kfunc answers `obj` as an untrusted pointer to the type `btf_id`
    /// names, read-only memory for `btf_id` 0, and the kernel translates
    /// every load through it to a probe load that answers zero where the
    /// address faults.
    ///
    /// The kernel registers the kfunc with `KF_FASTCALL | KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_rdonly_cast"
    )]
    safe fn bpf_rdonly_cast(obj: *const u8, btf_id: u64) -> *const u8;

    /// `long bpf_kfunc_call_test4(signed char a, short b, int c, long d)`:
    /// the `bpf_testmod` kfunc of the `tc` programs, reading each argument
    /// per its BTF type, so the kernel zero-extends every 32-bit write of an
    /// argument register.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test4"
    )]
    safe fn bpf_kfunc_call_test4(a: u64, b: u64, c: u64, d: u64) -> u64;

    /// `long bpf_map_delete_elem(struct bpf_map *map, const void *key)`: the
    /// kernel takes `map` as a map pointer (`ARG_CONST_MAP_PTR`) and `key` as
    /// readable memory of the key size of the map (`ARG_PTR_TO_MAP_KEY`), and
    /// answers 0, or `-ENOENT` for a key the map lacks.
    ///
    /// The kernel types the call through `bpf_map_delete_elem_proto`
    /// (`RET_INTEGER`, `ARG_CONST_MAP_PTR`, `ARG_PTR_TO_MAP_KEY`): the answer
    /// first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_map_delete_elem"
    )]
    safe fn bpf_map_delete_elem(map: *const BpfMap, key: *const u8) -> u64;

    /// `int bpf_iter_num_new(struct bpf_iter_num *it, int start, int end)`:
    /// the kfunc takes `it` as an uninitialized iterator slot of the frame
    /// and starts it over `start` to `end`; the kernel requires
    /// [`bpf_iter_num_destroy`] on every path that leaves the slot.
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEW | KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_num_new"
    )]
    safe fn bpf_iter_num_new(it: *mut u8, start: u64, end: u64) -> u64;

    /// `int *bpf_iter_num_next(struct bpf_iter_num *it)`: the kfunc answers a
    /// pointer to the next 4-byte number, or null past `end`, and the kernel
    /// walks each answer as one more loop iteration.
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEXT | KF_RET_NULL |
    /// KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_num_next"
    )]
    safe fn bpf_iter_num_next(it: *mut u8) -> *const u8;

    /// `void bpf_iter_num_destroy(struct bpf_iter_num *it)`: the kfunc ends
    /// the iterator `it` holds.
    ///
    /// The kernel registers the kfunc with `KF_ITER_DESTROY |
    /// KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_num_destroy"
    )]
    safe fn bpf_iter_num_destroy(it: *mut u8);

    /// `long bpf_probe_read_kernel(void *dst, u32 size, const void
    /// *unsafe_ptr)`: the kernel takes `dst` as writable memory of `size`
    /// bytes (`ARG_PTR_TO_UNINIT_MEM`), `size` as its size, 0 and above
    /// (`ARG_CONST_SIZE_OR_ZERO`), and `unsafe_ptr` as any value
    /// (`ARG_ANYTHING`), and copies kernel memory at `unsafe_ptr` into `dst`.
    ///
    /// The kernel types the call through `bpf_probe_read_kernel_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE_OR_ZERO`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_probe_read_kernel"
    )]
    safe fn bpf_probe_read_kernel(
        dst: *mut u8,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> u64;

    /// `long bpf_probe_read_user(void *dst, u32 size, const void
    /// *unsafe_ptr)`: the kernel takes `dst`, `size` and `unsafe_ptr` the way
    /// [`bpf_probe_read_kernel`] takes them and copies user memory at
    /// `unsafe_ptr` into `dst`, which the frame then holds as data.
    ///
    /// The kernel types the call through `bpf_probe_read_user_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE_OR_ZERO`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_probe_read_user"
    )]
    safe fn bpf_probe_read_user(
        dst: *mut u8,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> u64;

    /// `long bpf_skb_load_bytes(const void *skb, u32 offset, void *to, u32
    /// len)`: the kernel takes `skb` as the context, `to` as writable memory
    /// of `len` bytes (`ARG_PTR_TO_UNINIT_MEM`) and `len` as its size, 1 and
    /// above (`ARG_CONST_SIZE`), and copies the packet bytes at `offset`
    /// into it.
    ///
    /// The kernel types the call through `bpf_skb_load_bytes_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`,
    /// `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_load_bytes"
    )]
    safe fn bpf_skb_load_bytes(
        skb: *const u8,
        offset: u64,
        to: *mut u8,
        len: u64,
    ) -> u64;

    /// `long bpf_skb_store_bytes(struct sk_buff *skb, u32 offset, const void
    /// *from, u32 len, u64 flags)`: the kernel takes `skb` as the context,
    /// `from` as readable memory of `len` bytes (`ARG_PTR_TO_MEM |
    /// MEM_RDONLY`) and `len` as its size, 1 and above (`ARG_CONST_SIZE`),
    /// and writes the bytes into the packet at `offset`.
    ///
    /// The kernel types the call through `bpf_skb_store_bytes_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE`, `ARG_ANYTHING`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_store_bytes"
    )]
    safe fn bpf_skb_store_bytes(
        skb: *const u8,
        offset: u64,
        from: *const u8,
        len: u64,
        flags: u64,
    ) -> u64;

    /// `void *bpf_ringbuf_reserve(void *ringbuf, u64 size, u64 flags)`: the
    /// kernel takes `ringbuf` as a ring buffer map (`ARG_CONST_MAP_PTR`),
    /// `size` as a constant size (`ARG_CONST_ALLOC_SIZE_OR_ZERO`) and
    /// `flags` as any value, and answers null or a pointer to `size`
    /// writable bytes (`RET_PTR_TO_RINGBUF_MEM_OR_NULL`), a reference the
    /// program releases through [`bpf_ringbuf_submit`] or
    /// [`bpf_ringbuf_discard`] on every path; the kernel ends arithmetic on
    /// the answer before its null check.
    ///
    /// The kernel types the call through `bpf_ringbuf_reserve_proto`
    /// (`RET_PTR_TO_RINGBUF_MEM_OR_NULL`, `ARG_CONST_MAP_PTR`,
    /// `ARG_CONST_ALLOC_SIZE_OR_ZERO`, `ARG_ANYTHING`): the answer first, then
    /// the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_ringbuf_reserve"
    )]
    safe fn bpf_ringbuf_reserve(
        ringbuf: *const BpfMap,
        size: u64,
        flags: u64,
    ) -> *mut u8;

    /// `void bpf_ringbuf_submit(void *data, u64 flags)`: the kernel takes
    /// `data` as the unmoved pointer [`bpf_ringbuf_reserve`] answers
    /// (`ARG_PTR_TO_RINGBUF_MEM | OBJ_RELEASE`) and releases the reference.
    ///
    /// The kernel types the call through `bpf_ringbuf_submit_proto`
    /// (`RET_VOID`, `ARG_PTR_TO_RINGBUF_MEM | OBJ_RELEASE`, `ARG_ANYTHING`):
    /// the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_ringbuf_submit"
    )]
    safe fn bpf_ringbuf_submit(data: *mut u8, flags: u64);

    /// `void bpf_ringbuf_discard(void *data, u64 flags)`: the kernel takes
    /// `data` the way [`bpf_ringbuf_submit`] takes it and releases the
    /// reference.
    ///
    /// The kernel types the call through `bpf_ringbuf_discard_proto`
    /// (`RET_VOID`, `ARG_PTR_TO_RINGBUF_MEM | OBJ_RELEASE`, `ARG_ANYTHING`):
    /// the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_ringbuf_discard"
    )]
    safe fn bpf_ringbuf_discard(data: *mut u8, flags: u64);

    /// `long bpf_dynptr_from_mem(void *data, u64 size, u64 flags, struct
    /// bpf_dynptr *ptr)`: the kernel takes `data` as a map value or global
    /// region of `size` bytes (`ARG_PTR_TO_UNINIT_MEM`,
    /// `ARG_CONST_SIZE_OR_ZERO`), `flags` as 0 and `ptr` as an uninitialized
    /// 16-byte dynptr slot of the frame (`ARG_PTR_TO_DYNPTR | DYNPTR_TYPE_LOCAL
    /// | MEM_UNINIT`), which the call initializes over `data`.
    ///
    /// The kernel types the call through `bpf_dynptr_from_mem_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE_OR_ZERO`,
    /// `ARG_ANYTHING`, `ARG_PTR_TO_DYNPTR | DYNPTR_TYPE_LOCAL | MEM_UNINIT |
    /// MEM_WRITE`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_dynptr_from_mem"
    )]
    safe fn bpf_dynptr_from_mem(
        data: *mut u8,
        size: u64,
        flags: u64,
        ptr: *mut u8,
    ) -> u64;

    /// `void *bpf_dynptr_data(const struct bpf_dynptr *ptr, u64 offset, u64
    /// len)`: the kernel takes `ptr` as an initialized dynptr (a frame slot
    /// or a `CONST_PTR_TO_DYNPTR` argument) and `len` as a constant
    /// (`ARG_CONST_ALLOC_SIZE_OR_ZERO`), and answers null or a pointer to
    /// `len` bytes of the dynptr at `offset` (`RET_PTR_TO_DYNPTR_MEM_OR_NULL`).
    ///
    /// The kernel types the call through `bpf_dynptr_data_proto`
    /// (`RET_PTR_TO_DYNPTR_MEM_OR_NULL`, `ARG_PTR_TO_DYNPTR`, `ARG_ANYTHING`,
    /// `ARG_CONST_ALLOC_SIZE_OR_ZERO`): the answer first, then the arguments in
    /// order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_dynptr_data"
    )]
    safe fn bpf_dynptr_data(ptr: *const u8, offset: u64, len: u64) -> *mut u8;

    /// `void *bpf_map_lookup_elem(struct bpf_map *map, const void *key)`:
    /// the kernel takes `map` as a map pointer (`ARG_CONST_MAP_PTR`) and
    /// `key` as initialized readable memory of the key size of the map
    /// (`ARG_PTR_TO_MAP_KEY`, a frame region the privileged loader may
    /// leave unwritten), and answers null or a pointer to the value of the
    /// map (`RET_PTR_TO_MAP_VALUE_OR_NULL`). A program whose key stands
    /// written and in range reads the answer as the `Option` argument of
    /// the reading scheme above.
    ///
    /// The kernel types the call through `bpf_map_lookup_elem_proto`
    /// (`RET_PTR_TO_MAP_VALUE_OR_NULL`, `ARG_CONST_MAP_PTR`,
    /// `ARG_PTR_TO_MAP_KEY`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_map_lookup_elem"
    )]
    safe fn bpf_map_lookup_elem(map: *const BpfMap, key: *const u8) -> *mut u8;

    /// `s64 bpf_csum_diff(__be32 *from, u32 from_size, __be32 *to, u32
    /// to_size, __wsum seed)`: the kernel takes `from` and `to` as null or
    /// readable memory of `from_size` and `to_size` bytes (`ARG_PTR_TO_MEM |
    /// PTR_MAYBE_NULL | MEM_RDONLY`, `ARG_CONST_SIZE_OR_ZERO`), and answers
    /// the checksum difference.
    ///
    /// The kernel types the call through `bpf_csum_diff_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_MEM | PTR_MAYBE_NULL | MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`,
    /// `ARG_PTR_TO_MEM | PTR_MAYBE_NULL | MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_csum_diff"
    )]
    safe fn bpf_csum_diff(
        from: *const u8,
        from_size: u64,
        to: *const u8,
        to_size: u64,
        seed: u64,
    ) -> u64;

    /// `long bpf_strtol(const char *buf, size_t buf_len, u64 flags, long
    /// *res)`: the kernel takes `buf` as readable memory of `buf_len` bytes
    /// and `res` as 8 writable aligned bytes (`ARG_PTR_TO_FIXED_SIZE_MEM |
    /// MEM_UNINIT | MEM_WRITE | MEM_ALIGNED`), which a read-only map value
    /// fails (`write into map forbidden`).
    ///
    /// The kernel types the call through `bpf_strtol_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE`, `ARG_ANYTHING`,
    /// `ARG_PTR_TO_FIXED_SIZE_MEM | MEM_UNINIT | MEM_WRITE | MEM_ALIGNED`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_strtol"
    )]
    safe fn bpf_strtol(
        buf: *const u8,
        buf_len: u64,
        flags: u64,
        res: *mut i64,
    ) -> u64;

    /// `long bpf_check_mtu(void *ctx, u32 ifindex, u32 *mtu_len, s32
    /// len_diff, u64 flags)`: the kernel takes `mtu_len` as 4 writable
    /// aligned bytes (`ARG_PTR_TO_FIXED_SIZE_MEM | MEM_WRITE | MEM_ALIGNED`).
    ///
    /// The kernel types the call through `bpf_skb_check_mtu_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`,
    /// `ARG_PTR_TO_FIXED_SIZE_MEM | MEM_WRITE | MEM_ALIGNED`, `ARG_ANYTHING`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_check_mtu"
    )]
    safe fn bpf_check_mtu(
        ctx: *const u8,
        ifindex: u64,
        mtu_len: *mut u32,
        len_diff: u64,
        flags: u64,
    ) -> u64;

    /// `long bpf_copy_from_user(void *dst, u32 size, const void
    /// *user_ptr)`: the kernel takes `dst` as writable memory of `size`
    /// bytes (`ARG_PTR_TO_UNINIT_MEM`, `ARG_CONST_SIZE_OR_ZERO`) and admits
    /// the call in a sleepable program alone.
    ///
    /// The kernel types the call through `bpf_copy_from_user_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE_OR_ZERO`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_copy_from_user"
    )]
    safe fn bpf_copy_from_user(
        dst: *mut u8,
        size: u64,
        user_ptr: *const u8,
    ) -> u64;

    /// `s64 bpf_tcp_raw_check_syncookie_ipv4(struct iphdr *iph, struct
    /// tcphdr *th)`: the kernel takes `iph` and `th` as readable memory of
    /// 20 bytes each (`ARG_PTR_TO_FIXED_SIZE_MEM`).
    ///
    /// The kernel types the call through
    /// `bpf_tcp_raw_check_syncookie_ipv4_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_FIXED_SIZE_MEM | MEM_RDONLY`, `ARG_PTR_TO_FIXED_SIZE_MEM |
    /// MEM_RDONLY`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_tcp_raw_check_syncookie_ipv4"
    )]
    safe fn bpf_tcp_raw_check_syncookie_ipv4(
        iph: *const u8,
        th: *const u8,
    ) -> u64;

    /// `int bpf_dynptr_from_skb(struct __sk_buff *skb, u64 flags, struct
    /// bpf_dynptr *ptr__uninit)`: the kfunc initializes the 16-byte frame
    /// slot `ptr__uninit` as a dynptr over the packet of `skb`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_dynptr_from_skb"
    )]
    safe fn bpf_dynptr_from_skb(
        skb: *const u8,
        flags: u64,
        ptr: *mut u8,
    ) -> u64;

    /// `void *bpf_dynptr_slice(const struct bpf_dynptr *p, u64 offset, void
    /// *buffer__opt, u64 buffer__szk)`: the kfunc takes `buffer__opt` as
    /// null or writable memory of the constant `buffer__szk` bytes, and
    /// answers null or a pointer to `buffer__szk` readable bytes.
    ///
    /// The kernel registers the kfunc with `KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_dynptr_slice"
    )]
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
    ///
    /// The kernel types the call through `bpf_strncmp_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE`, `ARG_PTR_TO_CONST_STR`):
    /// the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_strncmp"
    )]
    safe fn bpf_strncmp(s1: *const u8, s1_sz: u64, s2: *const u8) -> u64;

    /// `long bpf_snprintf(char *str, u32 str_size, const char *fmt, u64
    /// *data, u32 data_len)`: the kernel takes `str` as writable memory of
    /// `str_size` bytes, `fmt` as a constant string (`ARG_PTR_TO_CONST_STR`)
    /// and `data` as readable memory of `data_len` bytes.
    ///
    /// The kernel types the call through `bpf_snprintf_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_MEM_OR_NULL | MEM_WRITE`, `ARG_MEM_SIZE_OR_ZERO`,
    /// `ARG_PTR_TO_CONST_STR`, `ARG_PTR_TO_MEM | PTR_MAYBE_NULL | MEM_RDONLY`,
    /// `ARG_MEM_SIZE_OR_ZERO`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_snprintf"
    )]
    safe fn bpf_snprintf(
        str: *mut u8,
        str_size: u64,
        fmt: *const u8,
        data: *const u64,
        data_len: u64,
    ) -> u64;

    /// `long bpf_tail_call(void *ctx, struct bpf_map *prog_array_map, u32
    /// index)`: the kernel takes `prog_array_map` as a program array map
    /// pointer, the same map on every path that reaches the call for an
    /// unprivileged loader (`tail_call abusing map_ptr`), and jumps into the
    /// program at `index`, returning to the caller where the slot stands
    /// empty.
    ///
    /// The kernel types the call through `bpf_tail_call_proto` (`RET_VOID`,
    /// `ARG_PTR_TO_CTX`, `ARG_CONST_MAP_PTR`, `ARG_ANYTHING`): the answer
    /// first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_tail_call"
    )]
    safe fn bpf_tail_call(
        ctx: *const u8,
        prog_array_map: *const BpfMap,
        index: u64,
    );

    /// `long bpf_ringbuf_reserve_dynptr(void *ringbuf, u32 size, u64 flags,
    /// struct bpf_dynptr *ptr)`: the kernel takes `ringbuf` as a ring buffer
    /// map and `ptr` as an uninitialized 16-byte dynptr slot of the frame,
    /// and initializes the slot as a reference the program releases through
    /// [`bpf_ringbuf_submit_dynptr`] on every path, whatever the reservation
    /// answers.
    ///
    /// The kernel types the call through `bpf_ringbuf_reserve_dynptr_proto`
    /// (`RET_INTEGER`, `ARG_CONST_MAP_PTR`, `ARG_ANYTHING`, `ARG_ANYTHING`,
    /// `ARG_PTR_TO_DYNPTR | DYNPTR_TYPE_RINGBUF | MEM_UNINIT | MEM_WRITE`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_ringbuf_reserve_dynptr"
    )]
    safe fn bpf_ringbuf_reserve_dynptr(
        ringbuf: *const BpfMap,
        size: u64,
        flags: u64,
        ptr: *mut u8,
    ) -> u64;

    /// `void bpf_ringbuf_submit_dynptr(struct bpf_dynptr *ptr, u64 flags)`:
    /// the kernel releases the ring buffer dynptr `ptr` holds.
    ///
    /// The kernel types the call through `bpf_ringbuf_submit_dynptr_proto`
    /// (`RET_VOID`, `ARG_PTR_TO_DYNPTR | DYNPTR_TYPE_RINGBUF | OBJ_RELEASE`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_ringbuf_submit_dynptr"
    )]
    safe fn bpf_ringbuf_submit_dynptr(ptr: *mut u8, flags: u64);

    /// `u32 bpf_get_smp_processor_id(void)`: the kernel answers the number
    /// of the running processor.
    ///
    /// The kernel bounds the answer past the call (`do_refine_retval_range`,
    /// `kernel/bpf/verifier.c:10477-10480`): `r0` holds an unsigned value in
    /// `[0, nr_cpu_ids - 1]` on its 64 bits and on its low 32 bits
    /// (`reg_set_urange64`, `reg_set_urange32`, `reg_bounds_sync`), and
    /// `nr_cpu_ids` stays at most the 128 of `CONFIG_NR_CPUS`
    /// (`config.x86_64`), so every machine of the configuration answers
    /// within `[0, 127]`.
    ///
    /// The kernel types the call through `bpf_get_smp_processor_id_proto`
    /// (`RET_INTEGER`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_smp_processor_id"
    )]
    safe fn bpf_get_smp_processor_id() -> u64;

    /// `u32 bpf_get_prandom_u32(void)`: the kernel answers a random number
    /// as `RET_INTEGER`, which `mark_reg_unknown` writes into all 64 bits of
    /// `r0`, so the answer reads as a `u64` and a program that narrows it (a
    /// `w` read, the `__u32` a C program assigns it to) reads it through
    /// [`low32`]; a body whose parameters the program fixes (a callback)
    /// calls it where the other bodies take the number as an argument.
    ///
    /// The kernel types the call through `bpf_get_prandom_u32_proto`
    /// (`RET_INTEGER`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_prandom_u32"
    )]
    safe fn bpf_get_prandom_u32() -> u64;

    /// `long bpf_loop(u32 nr_loops, void *callback_fn, void *callback_ctx,
    /// u64 flags)`: the kernel takes `callback_fn` as a local function of
    /// the program (`ARG_PTR_TO_FUNC`, the `ld_imm64` of
    /// `BPF_PSEUDO_FUNC`), `callback_ctx` as any pointer and `flags` as 0,
    /// and calls `callback_fn(index, callback_ctx)` for each `index` below
    /// `nr_loops` (at most `1 << 23`) until it returns 1; the callback
    /// returns 0 or 1.
    ///
    /// The kernel types the call through `bpf_loop_proto` (`RET_INTEGER`,
    /// `ARG_SCALAR`, `ARG_PTR_TO_FUNC`, `ARG_PTR_TO_STACK_OR_NULL`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_loop"
    )]
    safe fn bpf_loop(
        nr_loops: u64,
        callback_fn: extern "C" fn(u64, *mut u8) -> i64,
        callback_ctx: *mut u8,
        flags: u64,
    ) -> u64;

    /// `void bpf_throw(u64 cookie)`: the kfunc unwinds every frame of the
    /// program and returns `cookie` from the main program, which the
    /// kernel checks against the return range of the program type.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_throw"
    )]
    safe fn bpf_throw(cookie: u64) -> !;

    /// `long bpf_timer_init(struct bpf_timer *timer, struct bpf_map *map,
    /// u64 flags)`: the kernel takes `timer` as the `struct bpf_timer` field
    /// of a map value of `map` (`ARG_PTR_TO_TIMER`) and initializes it.
    ///
    /// The kernel types the call through `bpf_timer_init_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_TIMER`, `ARG_CONST_MAP_PTR`, `ARG_ANYTHING`): the answer
    /// first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_timer_init"
    )]
    safe fn bpf_timer_init(
        timer: *mut u8,
        map: *const BpfMap,
        flags: u64,
    ) -> u64;

    /// `long bpf_timer_set_callback(struct bpf_timer *timer, void
    /// *callback_fn)`: the kernel takes `callback_fn` as a local function of
    /// the program (`ARG_PTR_TO_FUNC`) that runs later in its own frame
    /// chain, as `callback_fn(map, key, value)` returning 0.
    ///
    /// The kernel types the call through `bpf_timer_set_callback_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_TIMER`, `ARG_PTR_TO_FUNC`): the answer
    /// first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_timer_set_callback"
    )]
    safe fn bpf_timer_set_callback(
        timer: *mut u8,
        callback_fn: extern "C" fn(*const BpfMap, *mut i32, *mut u8) -> i32,
    ) -> u64;

    /// `long bpf_timer_start(struct bpf_timer *timer, u64 nsecs, u64
    /// flags)`: the kernel starts the timer `timer` holds.
    ///
    /// The kernel types the call through `bpf_timer_start_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_TIMER`, `ARG_ANYTHING`, `ARG_ANYTHING`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_timer_start"
    )]
    safe fn bpf_timer_start(timer: *mut u8, nsecs: u64, flags: u64) -> u64;

    /// `long bpf_timer_cancel(struct bpf_timer *timer)`: the kernel takes
    /// `timer` as the `struct bpf_timer` field of a map value
    /// (`ARG_PTR_TO_TIMER`) and cancels the timer, answering 1 for a timer
    /// that stood armed, 0 for an idle one, `-EINVAL` for a timer left
    /// uninitialized and `-EDEADLK` from the callback of the timer itself.
    ///
    /// The kernel types the call through `bpf_timer_cancel_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_TIMER`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_timer_cancel"
    )]
    safe fn bpf_timer_cancel(timer: *mut u8) -> u64;

    /// `int bpf_timer_cancel_async(struct bpf_timer *timer)`: the kfunc
    /// takes `timer` as the `struct bpf_timer` field of a map value and
    /// deactivates the timer without waiting for a running callback.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_timer_cancel_async"
    )]
    safe fn bpf_timer_cancel_async(timer: *mut u8) -> u64;

    /// `u64 bpf_ktime_get_boot_ns(void)`: the helper answers the boot clock
    /// in nanoseconds, an unknown number.
    ///
    /// The kernel types the call through `bpf_ktime_get_boot_ns_proto`
    /// (`RET_INTEGER`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_ktime_get_boot_ns"
    )]
    safe fn bpf_ktime_get_boot_ns() -> u64;

    /// `int bpf_wq_start(struct bpf_wq *wq, unsigned int flags)`: the kfunc
    /// takes `wq` as the `struct bpf_wq` field of a map value and queues the
    /// workqueue, answering 0 or `-EINVAL`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_wq_start"
    )]
    safe fn bpf_wq_start(wq: *mut u8, flags: u64) -> u64;

    /// `long bpf_rc_keydown(void *ctx, u32 protocol, u64 scancode, u32
    /// toggle)`: the helper of a `lirc_mode2` program takes `ctx` as the
    /// context and reports the key `scancode` of `protocol` as pressed.
    ///
    /// The kernel types the call through `rc_keydown_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_ANYTHING`, `ARG_ANYTHING`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_rc_keydown"
    )]
    safe fn bpf_rc_keydown(
        ctx: *const u8,
        protocol: u64,
        scancode: u64,
        toggle: u64,
    ) -> u64;

    /// `long bpf_rc_pointer_rel(void *ctx, s32 rel_x, s32 rel_y)`: the helper
    /// of a `lirc_mode2` program takes `ctx` as the context and reports a
    /// relative pointer movement.
    ///
    /// The kernel types the call through `rc_pointer_rel_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_rc_pointer_rel"
    )]
    safe fn bpf_rc_pointer_rel(ctx: *const u8, rel_x: u64, rel_y: u64) -> u64;

    /// `long bpf_snprintf_btf(char *str, u32 str_size, struct btf_ptr *ptr,
    /// u32 btf_ptr_size, u64 flags)`: the helper of a tracing program takes
    /// `str` as writable memory of `str_size` bytes and `ptr` as readable
    /// memory of `btf_ptr_size` bytes (`struct btf_ptr`: `ptr` 0, `type_id`
    /// 8, `flags` 12), and prints the object `ptr` points to as the type
    /// `type_id` names.
    ///
    /// The kernel types the call through `bpf_snprintf_btf_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_MEM | MEM_WRITE`, `ARG_MEM_SIZE`,
    /// `ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE`, `ARG_ANYTHING`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_snprintf_btf"
    )]
    safe fn bpf_snprintf_btf(
        str: *mut u8,
        str_size: u64,
        ptr: *const u8,
        btf_ptr_size: u64,
        flags: u64,
    ) -> u64;

    /// `struct bpf_ksock *bpf_ksock_create(const struct bpf_ksock_create_opts
    /// *opts, u32 opts__sz, int *err__uninit)`: the kfunc of a sleepable
    /// context (`KF_SLEEPABLE`) takes `opts` as readable memory of
    /// `opts__sz` bytes and `err` as writable memory of 4 bytes the program
    /// may leave unwritten, and answers null or a referenced kernel socket
    /// the program releases on every path (`KF_ACQUIRE | KF_RET_NULL`).
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL |
    /// KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_ksock_create"
    )]
    safe fn bpf_ksock_create(
        opts: *const u8,
        opts_sz: u64,
        err: *mut i32,
    ) -> Option<Referenced<'static, kernel::BpfKsock>>;

    /// `void bpf_ksock_release(struct bpf_ksock *ks)`: the kfunc releases the
    /// reference `ks` holds (`KF_RELEASE`).
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_ksock_release"
    )]
    safe fn bpf_ksock_release(ks: Referenced<'static, kernel::BpfKsock>);

    /// `int bpf_ksock_connect(struct bpf_ksock *ks, const union
    /// bpf_ksock_addr *addr, u32 addr__sz)`: the kfunc of a sleepable context
    /// (`KF_SLEEPABLE`) takes `ks` as a kernel socket and `addr` as readable
    /// memory of `addr__sz` bytes, and connects the socket.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_ksock_connect"
    )]
    safe fn bpf_ksock_connect(
        ks: &kernel::BpfKsock,
        addr: *const u8,
        addr_sz: u64,
    ) -> u64;

    /// `struct bpf_ksock *bpf_ksock_acquire(struct bpf_ksock *ks)`: the kfunc
    /// takes `ks` as an RCU or trusted kernel socket (`KF_RCU`) and answers
    /// null or a new reference to it (`KF_ACQUIRE | KF_RET_NULL`).
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RCU | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_ksock_acquire"
    )]
    safe fn bpf_ksock_acquire(
        ks: &kernel::BpfKsock,
    ) -> Option<Referenced<'static, kernel::BpfKsock>>;

    /// `int bpf_ksock_send(struct bpf_ksock *ks, const void *data, u32
    /// data__sz)`: the kfunc of a sleepable context (`KF_SLEEPABLE`) takes
    /// `ks` as a kernel socket and `data` as readable memory of `data__sz`
    /// bytes, and sends the bytes.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_ksock_send"
    )]
    safe fn bpf_ksock_send(
        ks: &kernel::BpfKsock,
        data: *const u8,
        data_sz: u64,
    ) -> u64;

    /// `long bpf_getsockopt(void *bpf_socket, int level, int optname, void
    /// *optval, int optlen)`: the kernel takes `optval` as writable memory
    /// of `optlen` bytes (`ARG_PTR_TO_UNINIT_MEM`, `ARG_CONST_SIZE`), a
    /// frame region whose offset the kernel bounds on both sides.
    ///
    /// The kernel types the call through `bpf_sk_getsockopt_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_BTF_ID_SOCK_COMMON`, `ARG_ANYTHING`,
    /// `ARG_ANYTHING`, `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`) and
    /// `bpf_sock_addr_getsockopt_proto` (`RET_INTEGER`, `ARG_PTR_TO_CTX`,
    /// `ARG_ANYTHING`, `ARG_ANYTHING`, `ARG_PTR_TO_UNINIT_MEM`,
    /// `ARG_MEM_SIZE`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_getsockopt"
    )]
    safe fn bpf_getsockopt(
        bpf_socket: *const u8,
        level: u64,
        optname: u64,
        optval: *mut u8,
        optlen: u64,
    ) -> u64;

    /// `s64 bpf_csum_update(struct sk_buff *skb, __wsum csum)`: the kernel
    /// takes `skb` as the unmoved context (`ARG_PTR_TO_CTX`) and `csum` as
    /// any value, and folds `csum` into the checksum of the packet.
    ///
    /// The kernel types the call through `bpf_csum_update_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_csum_update"
    )]
    safe fn bpf_csum_update(skb: *const u8, csum: u64) -> u64;

    /// `u64 bpf_get_socket_cookie(void *ctx)`: the kernel takes `ctx` as the
    /// unmoved context (`ARG_PTR_TO_CTX`) and answers the cookie of its
    /// socket.
    ///
    /// The kernel types the call through `bpf_get_socket_cookie_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`): the answer first, then the arguments
    /// in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_socket_cookie"
    )]
    safe fn bpf_get_socket_cookie(ctx: *const u8) -> u64;

    /// `u64 bpf_get_netns_cookie(void *ctx)`: the kernel takes `ctx` as the
    /// unmoved context or null (`ARG_PTR_TO_CTX_OR_NULL`) and answers the
    /// cookie of the network namespace, of the initial namespace for null.
    ///
    /// The kernel types the call through `bpf_get_netns_cookie_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX_OR_NULL`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_netns_cookie"
    )]
    safe fn bpf_get_netns_cookie(ctx: *const u8) -> u64;

    /// `void bpf_kfunc_call_test_mem_len_pass1(void *mem, int mem__sz)`: the
    /// `bpf_testmod` kfunc takes `mem` as memory of `mem__sz` bytes, a frame,
    /// map value or `syscall` context region the kernel bounds on both sides.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_mem_len_pass1"
    )]
    safe fn bpf_kfunc_call_test_mem_len_pass1(mem: *mut u8, mem_sz: u64);

    /// `long bpf_skb_change_head(struct sk_buff *skb, u32 len, u64 flags)`:
    /// the kernel takes `skb` as the context and grows the headroom of the
    /// packet by `len` bytes, which ends every packet pointer the program
    /// holds.
    ///
    /// The kernel types the call through `bpf_skb_change_head_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_ANYTHING`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_change_head"
    )]
    safe fn bpf_skb_change_head(skb: *const u8, len: u64, flags: u64) -> u64;

    /// `long bpf_lwt_push_encap(struct sk_buff *skb, u32 type, void *hdr, u32
    /// len)`: the kernel takes `skb` as the context and `hdr` as readable
    /// memory of `len` bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_CONST_SIZE`), and pushes the header in front of the packet.
    ///
    /// The kernel types the call through `bpf_lwt_in_push_encap_proto` and
    /// `bpf_lwt_xmit_push_encap_proto` (`RET_INTEGER`, `ARG_PTR_TO_CTX`,
    /// `ARG_ANYTHING`, `ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_lwt_push_encap"
    )]
    safe fn bpf_lwt_push_encap(
        skb: *const u8,
        r#type: u32,
        hdr: *const u8,
        len: u64,
    ) -> u64;

    /// `long bpf_dynptr_write(const struct bpf_dynptr *dst, u32 offset, void
    /// *src, u32 len, u64 flags)`: the kernel takes `dst` as an initialized
    /// dynptr and `src` as readable memory of `len` bytes, and answers an
    /// error for a dynptr over read-only data.
    ///
    /// The kernel types the call through `bpf_dynptr_write_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_DYNPTR`, `ARG_ANYTHING`, `ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_dynptr_write"
    )]
    safe fn bpf_dynptr_write(
        dst: *const u8,
        offset: u64,
        src: *const u8,
        len: u64,
        flags: u64,
    ) -> u64;

    /// `void *bpf_dynptr_slice_rdwr(const struct bpf_dynptr *p, u64 offset,
    /// void *buffer__opt, u64 buffer__szk)`: the kfunc takes the arguments of
    /// [`bpf_dynptr_slice`] and answers null or a pointer to `buffer__szk`
    /// writable bytes, in a program type that writes its packet data.
    ///
    /// The kernel registers the kfunc with `KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_dynptr_slice_rdwr"
    )]
    safe fn bpf_dynptr_slice_rdwr(
        p: *const u8,
        offset: u64,
        buffer: *mut u8,
        buffer_size: u64,
    ) -> *mut u8;

    /// `struct bpf_sock *bpf_sk_fullsock(struct bpf_sock *sk)`: the kernel
    /// takes `sk` as a non-null socket (`ARG_PTR_TO_SOCK_COMMON`, which a
    /// `sock_common_or_null` pointer fails) and answers null or the full
    /// socket (`RET_PTR_TO_SOCKET_OR_NULL`), whose 80 bytes of `struct
    /// bpf_sock` the program reads per field.
    ///
    /// The kernel types the call through `bpf_sk_fullsock_proto`
    /// (`RET_PTR_TO_SOCKET_OR_NULL`, `ARG_PTR_TO_SOCK_COMMON`): the answer
    /// first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sk_fullsock"
    )]
    safe fn bpf_sk_fullsock(sk: *const SockCommon) -> *const Socket;

    /// `struct bpf_tcp_sock *bpf_tcp_sock(struct bpf_sock *sk)`: the kernel
    /// takes `sk` as a non-null socket (`ARG_PTR_TO_SOCK_COMMON`) and
    /// answers null or the TCP socket (`RET_PTR_TO_TCP_SOCK_OR_NULL`), whose
    /// 112 bytes of `struct bpf_tcp_sock` the program reads per field.
    ///
    /// The kernel types the call through `bpf_tcp_sock_proto`
    /// (`RET_PTR_TO_TCP_SOCK_OR_NULL`, `ARG_PTR_TO_SOCK_COMMON`): the answer
    /// first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_tcp_sock"
    )]
    safe fn bpf_tcp_sock(sk: *const SockCommon) -> *const TcpSock;

    /// `long bpf_sk_release(void *sock)`: the kernel takes `sock` as a
    /// socket the program holds a reference to (`ARG_PTR_TO_BTF_ID_SOCK_COMMON
    /// | OBJ_RELEASE`, the answer of a lookup that acquires one), which a
    /// socket of the context or of `bpf_sk_fullsock` and `bpf_tcp_sock` fails
    /// (`release helper bpf_sk_release expects referenced PTR_TO_BTF_ID passed
    /// to R1`), and releases the reference.
    ///
    /// The kernel types the call through `bpf_sk_release_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_BTF_ID_SOCK_COMMON | OBJ_RELEASE`): the answer first, then
    /// the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sk_release"
    )]
    safe fn bpf_sk_release(sock: *const SockCommon) -> u64;

    /// `void *bpf_sk_storage_get(struct bpf_map *map, void *sk, void *value,
    /// u64 flags)`: the kernel takes `map` as a socket storage map, `sk` as a
    /// non-null socket (`ARG_PTR_TO_BTF_ID_SOCK_COMMON`), `value` as null or a
    /// frame or map value region of the value size of the map
    /// (`ARG_PTR_TO_MAP_VALUE_OR_NULL`, which a scalar fails: `R3
    /// type=scalar expected=fp`) and `flags` as any value, and answers null
    /// or the storage of `sk` (`RET_PTR_TO_MAP_VALUE_OR_NULL`).
    ///
    /// The kernel types the call through `bpf_sk_storage_get_proto`
    /// (`RET_PTR_TO_MAP_VALUE_OR_NULL`, `ARG_CONST_MAP_PTR`,
    /// `ARG_PTR_TO_BTF_ID_SOCK_COMMON`, `ARG_PTR_TO_MAP_VALUE_OR_NULL`,
    /// `ARG_ANYTHING`) and `bpf_sk_storage_get_cg_sock_proto`
    /// (`RET_PTR_TO_MAP_VALUE_OR_NULL`, `ARG_CONST_MAP_PTR`, `ARG_PTR_TO_CTX`,
    /// `ARG_PTR_TO_MAP_VALUE_OR_NULL`, `ARG_ANYTHING`): the answer first, then
    /// the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sk_storage_get"
    )]
    safe fn bpf_sk_storage_get(
        map: *const BpfMap,
        sk: *const SockCommon,
        value: *mut u8,
        flags: u64,
    ) -> *mut u8;

    /// `long bpf_sk_select_reuseport(struct sk_reuseport_md *reuse, struct
    /// bpf_map *map, void *key, u64 flags)`: the kernel takes `reuse` as the
    /// unmoved context, `map` as a reuseport array, socket map or
    /// `BPF_MAP_TYPE_SOCKHASH` map and `key` as readable memory of the key size
    /// of the map (`ARG_PTR_TO_MAP_KEY`), and selects the socket at `key`.
    ///
    /// The kernel types the call through `sk_select_reuseport_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_CONST_MAP_PTR`,
    /// `ARG_PTR_TO_MAP_KEY`, `ARG_ANYTHING`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sk_select_reuseport"
    )]
    safe fn bpf_sk_select_reuseport(
        reuse: *const u8,
        map: *const BpfMap,
        key: *mut u8,
        flags: u64,
    ) -> u64;

    /// `struct tcp_sock *bpf_skc_to_tcp_sock(void *sk)`: the kernel takes
    /// `sk` as a non-null socket (`ARG_PTR_TO_BTF_ID_SOCK_COMMON`) and
    /// answers null or the `struct tcp_sock` of `sk`
    /// (`RET_PTR_TO_BTF_ID_OR_NULL`), which the program reads after its
    /// null check alone.
    ///
    /// The kernel types the call through `bpf_skc_to_tcp_sock_proto`
    /// (`RET_PTR_TO_BTF_ID_OR_NULL`, `ARG_PTR_TO_BTF_ID_SOCK_COMMON`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skc_to_tcp_sock"
    )]
    safe fn bpf_skc_to_tcp_sock(sk: *const SockCommon) -> *const u8;

    /// `struct tcp_request_sock *bpf_skc_to_tcp_request_sock(void *sk)`: the
    /// kernel takes `sk` the way [`bpf_skc_to_tcp_sock`] takes it and answers
    /// null or the `struct tcp_request_sock` of `sk`.
    ///
    /// The kernel types the call through `bpf_skc_to_tcp_request_sock_proto`
    /// (`RET_PTR_TO_BTF_ID_OR_NULL`, `ARG_PTR_TO_BTF_ID_SOCK_COMMON`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skc_to_tcp_request_sock"
    )]
    safe fn bpf_skc_to_tcp_request_sock(sk: *const SockCommon) -> *const u8;

    /// `struct tcp_timewait_sock *bpf_skc_to_tcp_timewait_sock(void *sk)`:
    /// the kernel takes `sk` the way [`bpf_skc_to_tcp_sock`] takes it and
    /// answers null or the `struct tcp_timewait_sock` of `sk`.
    ///
    /// The kernel types the call through `bpf_skc_to_tcp_timewait_sock_proto`
    /// (`RET_PTR_TO_BTF_ID_OR_NULL`, `ARG_PTR_TO_BTF_ID_SOCK_COMMON`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skc_to_tcp_timewait_sock"
    )]
    safe fn bpf_skc_to_tcp_timewait_sock(sk: *const SockCommon) -> *const u8;

    /// `struct tcp6_sock *bpf_skc_to_tcp6_sock(void *sk)`: the kernel takes
    /// `sk` the way [`bpf_skc_to_tcp_sock`] takes it and answers null or the
    /// `struct tcp6_sock` of `sk`.
    ///
    /// The kernel types the call through `bpf_skc_to_tcp6_sock_proto`
    /// (`RET_PTR_TO_BTF_ID_OR_NULL`, `ARG_PTR_TO_BTF_ID_SOCK_COMMON`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skc_to_tcp6_sock"
    )]
    safe fn bpf_skc_to_tcp6_sock(sk: *const SockCommon) -> *const u8;

    /// `struct udp6_sock *bpf_skc_to_udp6_sock(void *sk)`: the kernel takes
    /// `sk` the way [`bpf_skc_to_tcp_sock`] takes it and answers null or the
    /// `struct udp6_sock` of `sk`.
    ///
    /// The kernel types the call through `bpf_skc_to_udp6_sock_proto`
    /// (`RET_PTR_TO_BTF_ID_OR_NULL`, `ARG_PTR_TO_BTF_ID_SOCK_COMMON`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skc_to_udp6_sock"
    )]
    safe fn bpf_skc_to_udp6_sock(sk: *const SockCommon) -> *const u8;

    /// `struct socket *bpf_sock_from_file(struct file *file)`: the kernel
    /// takes `file` as a trusted `struct file` and answers null or its
    /// `struct socket` (`RET_PTR_TO_BTF_ID_OR_NULL`).
    ///
    /// The kernel types the call through `bpf_sock_from_file_proto`
    /// (`RET_PTR_TO_BTF_ID_OR_NULL`, `ARG_PTR_TO_BTF_ID`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sock_from_file"
    )]
    safe fn bpf_sock_from_file(file: *const u8) -> *const u8;

    /// `struct mem_cgroup *bpf_get_mem_cgroup(struct cgroup_subsys_state
    /// *css)`: the kfunc (`KF_ACQUIRE | KF_RET_NULL | KF_RCU`) takes `css` as
    /// a trusted or RCU pointer and answers null or a reference to the memory
    /// cgroup of `css` ([`kernel::MemCgroup`]), which the program releases
    /// through [`bpf_put_mem_cgroup`] on every path.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL | KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_get_mem_cgroup"
    )]
    safe fn bpf_get_mem_cgroup(
        css: &kernel::CgroupSubsysState,
    ) -> Option<Referenced<'static, kernel::MemCgroup>>;

    /// `void bpf_put_mem_cgroup(struct mem_cgroup *memcg)`: the kfunc
    /// (`KF_RELEASE`) releases the reference [`bpf_get_mem_cgroup`] answers.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_put_mem_cgroup"
    )]
    safe fn bpf_put_mem_cgroup(memcg: Referenced<'static, kernel::MemCgroup>);

    /// `void bpf_mem_cgroup_flush_stats(struct mem_cgroup *memcg)`: the
    /// kfunc (`KF_TRUSTED_ARGS | KF_SLEEPABLE`) takes `memcg` as a trusted
    /// memory cgroup and flushes its statistics.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_mem_cgroup_flush_stats"
    )]
    safe fn bpf_mem_cgroup_flush_stats(memcg: &kernel::MemCgroup);

    /// `unsigned long bpf_mem_cgroup_page_state(struct mem_cgroup *memcg, int
    /// idx)`: the kfunc takes `memcg` as a trusted memory cgroup and answers
    /// the page state counter `idx` names.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_mem_cgroup_page_state"
    )]
    safe fn bpf_mem_cgroup_page_state(
        memcg: &kernel::MemCgroup,
        idx: u64,
    ) -> u64;

    /// `unsigned long bpf_mem_cgroup_vm_events(struct mem_cgroup *memcg, enum
    /// vm_event_item event)`: the kfunc takes `memcg` as a trusted memory
    /// cgroup and answers the event counter `event` names.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_mem_cgroup_vm_events"
    )]
    safe fn bpf_mem_cgroup_vm_events(
        memcg: &kernel::MemCgroup,
        event: u64,
    ) -> u64;

    /// `int bpf_iter_kmem_cache_new(struct bpf_iter_kmem_cache *it)`: the
    /// kfunc takes `it` as an uninitialized 8-byte iterator slot of the frame
    /// and starts it over the slab caches; the kernel requires
    /// [`bpf_iter_kmem_cache_destroy`] on every path that leaves the slot.
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEW | KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_kmem_cache_new"
    )]
    safe fn bpf_iter_kmem_cache_new(it: *mut u8) -> u64;

    /// `struct kmem_cache *bpf_iter_kmem_cache_next(struct
    /// bpf_iter_kmem_cache *it)`: the kfunc answers null or the next slab
    /// cache as a trusted pointer.
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEXT | KF_RET_NULL |
    /// KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_kmem_cache_next"
    )]
    safe fn bpf_iter_kmem_cache_next(it: *mut u8) -> *const u8;

    /// `void bpf_iter_kmem_cache_destroy(struct bpf_iter_kmem_cache *it)`:
    /// the kfunc ends the iterator `it` holds.
    ///
    /// The kernel registers the kfunc with `KF_ITER_DESTROY | KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_kmem_cache_destroy"
    )]
    safe fn bpf_iter_kmem_cache_destroy(it: *mut u8);

    /// `int bpf_iter_dmabuf_new(struct bpf_iter_dmabuf *it)`: the kfunc
    /// (`KF_SLEEPABLE`) takes `it` as an uninitialized 8-byte iterator slot
    /// of the frame and starts it over the DMA buffers; the kernel requires
    /// [`bpf_iter_dmabuf_destroy`] on every path that leaves the slot.
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEW | KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_dmabuf_new"
    )]
    safe fn bpf_iter_dmabuf_new(it: *mut u8) -> u64;

    /// `struct dma_buf *bpf_iter_dmabuf_next(struct bpf_iter_dmabuf *it)`:
    /// the kfunc answers null or the next DMA buffer as a trusted pointer.
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEXT | KF_RET_NULL |
    /// KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_dmabuf_next"
    )]
    safe fn bpf_iter_dmabuf_next(it: *mut u8) -> *const u8;

    /// `void bpf_iter_dmabuf_destroy(struct bpf_iter_dmabuf *it)`: the kfunc
    /// ends the iterator `it` holds.
    ///
    /// The kernel registers the kfunc with `KF_ITER_DESTROY | KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_dmabuf_destroy"
    )]
    safe fn bpf_iter_dmabuf_destroy(it: *mut u8);

    /// `int bpf_sock_destroy(struct sock_common *sock)`: the kfunc
    /// (`KF_TRUSTED_ARGS`), which the kernel admits for the `iter/tcp` and
    /// `iter/udp` programs alone, takes `sock` as a trusted socket and
    /// aborts it.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_sock_destroy"
    )]
    safe fn bpf_sock_destroy(sock: *const u8) -> u64;

    /// `void *bpf_inode_storage_get(struct bpf_map *map, void *inode, void
    /// *value, u64 flags)`: the kernel takes `map` as an inode storage map
    /// and `inode` as a trusted `struct inode` or null, and answers null or
    /// the storage of the inode, created on `BPF_LOCAL_STORAGE_GET_F_CREATE`
    /// (1).
    ///
    /// The kernel types the call through `bpf_inode_storage_get_proto`
    /// (`RET_PTR_TO_MAP_VALUE_OR_NULL`, `ARG_CONST_MAP_PTR`,
    /// `ARG_PTR_TO_BTF_ID_OR_NULL`, `ARG_PTR_TO_MAP_VALUE_OR_NULL`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_inode_storage_get"
    )]
    safe fn bpf_inode_storage_get(
        map: *const BpfMap,
        inode: *const u8,
        value: *mut u8,
        flags: u64,
    ) -> *mut u8;

    /// `long bpf_inode_storage_delete(struct bpf_map *map, void *inode)`: the
    /// kernel takes `map` as an inode storage map and `inode` as null or a
    /// `struct inode` pointer (`ARG_PTR_TO_BTF_ID_OR_NULL`), and deletes the
    /// storage of the inode, answering 0 or `-ENOENT`.
    ///
    /// The kernel types the call through `bpf_inode_storage_delete_proto`
    /// (`RET_INTEGER`, `ARG_CONST_MAP_PTR`, `ARG_PTR_TO_BTF_ID_OR_NULL`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_inode_storage_delete"
    )]
    safe fn bpf_inode_storage_delete(
        map: *const BpfMap,
        inode: *const u8,
    ) -> u64;

    /// `int bpf_kfunc_call_test_call_rcu_tasks_trace(int *done)`: the
    /// `bpf_testmod` kfunc takes `done` as writable memory of 4 bytes and
    /// queues an RCU tasks trace callback that writes it.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_call_rcu_tasks_trace"
    )]
    safe fn bpf_kfunc_call_test_call_rcu_tasks_trace(done: *mut i32) -> u64;

    /// `long bpf_task_storage_delete(struct bpf_map *map, struct task_struct
    /// *task)`: the kernel takes `map` as a task storage map and `task` as a
    /// trusted task, and deletes the storage of the task, answering 0 or
    /// `-ENOENT`.
    ///
    /// The kernel types the call through `bpf_task_storage_delete_proto`
    /// (`RET_INTEGER`, `ARG_CONST_MAP_PTR`, `ARG_PTR_TO_BTF_ID_OR_NULL`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_task_storage_delete"
    )]
    safe fn bpf_task_storage_delete(
        map: *const BpfMap,
        task: &kernel::TaskStruct,
    ) -> u64;

    /// `int bpf_dynptr_copy(const struct bpf_dynptr *dst_ptr, u64 dst_off,
    /// const struct bpf_dynptr *src_ptr, u64 src_off, u64 size)`: the kfunc
    /// takes two initialized dynptrs of the frame and copies `size` bytes,
    /// answering `-E2BIG` where a range passes its dynptr.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_dynptr_copy"
    )]
    safe fn bpf_dynptr_copy(
        dst_ptr: *const u8,
        dst_off: u64,
        src_ptr: *const u8,
        src_off: u64,
        size: u64,
    ) -> u64;

    /// `int bpf_dynptr_memset(const struct bpf_dynptr *p, u64 offset, u64
    /// size, u8 val)`: the kfunc takes an initialized dynptr of the frame and
    /// fills `size` bytes at `offset` with `val`, answering `-E2BIG` where
    /// the range passes the dynptr and `-EINVAL` for a read-only dynptr.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_dynptr_memset"
    )]
    safe fn bpf_dynptr_memset(
        p: *const u8,
        offset: u64,
        size: u64,
        val: u64,
    ) -> u64;

    /// `int bpf_probe_read_user_dynptr(const struct bpf_dynptr *dptr, u64
    /// off, u64 size, const void __user *unsafe_ptr__ign)`: the kfunc takes
    /// an initialized dynptr of the frame and copies `size` bytes of user
    /// memory at `unsafe_ptr` into it at `off`.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_probe_read_user_dynptr"
    )]
    safe fn bpf_probe_read_user_dynptr(
        dptr: *const u8,
        off: u64,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> u64;

    /// `int bpf_probe_read_user_str_dynptr(const struct bpf_dynptr *dptr,
    /// u64 off, u64 size, const void __user *unsafe_ptr__ign)`: the kfunc
    /// copies the string at `unsafe_ptr` the way
    /// [`bpf_probe_read_user_dynptr`] copies its bytes, answering the length
    /// with the terminating zero.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_probe_read_user_str_dynptr"
    )]
    safe fn bpf_probe_read_user_str_dynptr(
        dptr: *const u8,
        off: u64,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> u64;

    /// `int bpf_probe_read_kernel_str_dynptr(const struct bpf_dynptr *dptr,
    /// u64 off, u64 size, const void *unsafe_ptr__ign)`: the kfunc copies the
    /// kernel string at `unsafe_ptr` the way
    /// [`bpf_probe_read_user_str_dynptr`] copies a user string.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_probe_read_kernel_str_dynptr"
    )]
    safe fn bpf_probe_read_kernel_str_dynptr(
        dptr: *const u8,
        off: u64,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> u64;

    /// `int bpf_copy_from_user_dynptr(const struct bpf_dynptr *dptr, u64 off,
    /// u64 size, const void __user *unsafe_ptr__ign)`: the sleepable kfunc
    /// (`KF_SLEEPABLE`) copies user memory the way
    /// [`bpf_probe_read_user_dynptr`] does.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE | KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_copy_from_user_dynptr"
    )]
    safe fn bpf_copy_from_user_dynptr(
        dptr: *const u8,
        off: u64,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> u64;

    /// `int bpf_copy_from_user_str_dynptr(const struct bpf_dynptr *dptr, u64
    /// off, u64 size, const void __user *unsafe_ptr__ign)`: the sleepable
    /// kfunc copies a user string the way
    /// [`bpf_probe_read_user_str_dynptr`] does.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE | KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_copy_from_user_str_dynptr"
    )]
    safe fn bpf_copy_from_user_str_dynptr(
        dptr: *const u8,
        off: u64,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> u64;

    /// `int bpf_copy_from_user_task_dynptr(const struct bpf_dynptr *dptr, u64
    /// off, u64 size, const void __user *unsafe_ptr__ign, struct task_struct
    /// *tsk)`: the sleepable kfunc copies memory of the trusted task `tsk`
    /// the way [`bpf_copy_from_user_dynptr`] copies the current task's.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE | KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_copy_from_user_task_dynptr"
    )]
    safe fn bpf_copy_from_user_task_dynptr(
        dptr: *const u8,
        off: u64,
        size: u64,
        unsafe_ptr: *const u8,
        tsk: &kernel::TaskStruct,
    ) -> u64;

    /// `int bpf_copy_from_user_task_str_dynptr(const struct bpf_dynptr
    /// *dptr, u64 off, u64 size, const void __user *unsafe_ptr__ign, struct
    /// task_struct *tsk)`: the sleepable kfunc copies a string of the trusted
    /// task `tsk` the way [`bpf_copy_from_user_str_dynptr`] does.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE | KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_copy_from_user_task_str_dynptr"
    )]
    safe fn bpf_copy_from_user_task_str_dynptr(
        dptr: *const u8,
        off: u64,
        size: u64,
        unsafe_ptr: *const u8,
        tsk: &kernel::TaskStruct,
    ) -> u64;

    /// `void bpf_testmod_ops3_call_test_1(void)`: the `bpf_testmod` kfunc
    /// calls the `test_1` member of the attached `struct bpf_testmod_ops3`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_testmod_ops3_call_test_1"
    )]
    safe fn bpf_testmod_ops3_call_test_1();

    /// `void bpf_testmod_ops3_call_test_2(void)`: the `bpf_testmod` kfunc
    /// calls the `test_2` member of the attached `struct bpf_testmod_ops3`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_testmod_ops3_call_test_2"
    )]
    safe fn bpf_testmod_ops3_call_test_2();

    /// `int bpf_testmod_ops3_call_test_arena(u64 *ptr__arena)`: the kernel
    /// takes `ptr` as an arena pointer or a scalar of a program that
    /// addresses an arena, the way [`bpf_kfunc_arena_arg_test`] takes it,
    /// and the `bpf_testmod` kfunc calls the `test_arena` member of the
    /// attached `struct bpf_testmod_ops3` with it, answering its return
    /// value; the member reads its `__arena` argument as the low 32 bits of
    /// the arena address.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_testmod_ops3_call_test_arena"
    )]
    safe fn bpf_testmod_ops3_call_test_arena(ptr: u64) -> u64;

    /// `int bpf_testmod_ops3_call_test_arena_nullable(u64
    /// *ptr__arena__nullable)`: [`bpf_testmod_ops3_call_test_arena`] on the
    /// `test_arena_nullable` member, which takes null as null.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_testmod_ops3_call_test_arena_nullable"
    )]
    safe fn bpf_testmod_ops3_call_test_arena_nullable(ptr: u64) -> u64;

    /// `int bpf_testmod_ops3_call_test_arena_stack(u64 *ptr__arena)`:
    /// [`bpf_testmod_ops3_call_test_arena`] on the `test_arena_stack`
    /// member, called with the leading arguments 1 to 8 and `ptr` ninth.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_testmod_ops3_call_test_arena_stack"
    )]
    safe fn bpf_testmod_ops3_call_test_arena_stack(ptr: u64) -> u64;

    /// `int bpf_testmod_ops3_call_test_arena_multislot(u64 *ptr__arena)`:
    /// [`bpf_testmod_ops3_call_test_arena`] on the `test_arena_multislot`
    /// member, called with `struct bpf_testmod_arena_pair` `{ .a = 11, .b =
    /// 22 }` in the two leading slots and `ptr` third.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_testmod_ops3_call_test_arena_multislot"
    )]
    safe fn bpf_testmod_ops3_call_test_arena_multislot(ptr: u64) -> u64;

    /// `int bpf_kfunc_multi_st_ops_test_1(struct st_ops_args *args, u32 id)`:
    /// the `bpf_testmod` kfunc takes `args` as 8 bytes of readable memory and
    /// calls `test_1` of the `struct bpf_testmod_multi_st_ops` map whose id
    /// `id` names, answering its return value.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_multi_st_ops_test_1"
    )]
    safe fn bpf_kfunc_multi_st_ops_test_1(args: *mut u8, id: u64) -> u64;

    /// `int bpf_kfunc_multi_st_ops_test_1_assoc(struct st_ops_args *args)`:
    /// the `bpf_testmod` kfunc (`KF_IMPLICIT_ARGS`, the kernel passing the
    /// `struct bpf_prog_aux` of the caller) takes `args` as 8 bytes of
    /// readable memory and calls `test_1` of the `struct_ops` map the caller
    /// is associated with, answering its return value or -1.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_multi_st_ops_test_1_assoc"
    )]
    safe fn bpf_kfunc_multi_st_ops_test_1_assoc(args: *mut u8) -> u64;

    /// `int bpf_test_modorder_retx(void)`: the kfunc of the module
    /// `bpf_test_modorder_x` answers `'x'`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_test_modorder_retx"
    )]
    safe fn bpf_test_modorder_retx() -> u64;

    /// `int bpf_test_modorder_rety(void)`: the kfunc of the module
    /// `bpf_test_modorder_y` answers `'y'`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_test_modorder_rety"
    )]
    safe fn bpf_test_modorder_rety() -> u64;

    /// `int bpf_task_work_schedule_signal(struct task_struct *task, struct
    /// bpf_task_work *tw, void *map__map, bpf_task_work_callback_t
    /// callback)`: the kernel takes its arguments the way
    /// [`bpf_task_work_schedule_resume`] takes them, and the kfunc runs
    /// `callback`, which the kernel checks as a sleepable function, through a
    /// signal to `task`.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_task_work_schedule_signal"
    )]
    safe fn bpf_task_work_schedule_signal(
        task: &kernel::TaskStruct,
        tw: *mut u8,
        map: *const BpfMap,
        callback: extern "C" fn(*const BpfMap, *mut u8, *mut u8) -> i32,
    ) -> u64;

    /// `long bpf_skb_pull_data(struct sk_buff *skb, u32 len)`: the kernel
    /// takes `skb` as the context, pulls `len` bytes of the packet into its
    /// linear data and ends every packet pointer the program holds, in the
    /// frame of the call and in each frame of a local function that reaches
    /// it.
    ///
    /// The kernel types the call through `bpf_skb_pull_data_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_pull_data"
    )]
    safe fn bpf_skb_pull_data(skb: *const u8, len: u64) -> u64;

    /// `int bpf_xdp_pull_data(struct xdp_md *x, u32 len)`: the kfunc pulls
    /// `len` bytes of the XDP packet into its linear data, and the kernel
    /// ends every packet pointer the program holds.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_xdp_pull_data"
    )]
    safe fn bpf_xdp_pull_data(x: *const u8, len: u64) -> u64;

    /// `long bpf_map_update_elem(struct bpf_map *map, const void *key, const
    /// void *value, u64 flags)`: the kernel takes `map` as a map pointer,
    /// `key` and `value` as readable memory of the key size and the value
    /// size of the map (`ARG_PTR_TO_MAP_KEY`, `ARG_PTR_TO_MAP_VALUE`, a socket
    /// for a socket map) and `flags` as any value, and writes the value at
    /// `key`; the program types the kernel admits for a socket map are
    /// `iter/sockmap`, `sk_reuseport` and `sk_lookup`.
    ///
    /// The kernel types the call through `bpf_map_update_elem_proto`
    /// (`RET_INTEGER`, `ARG_CONST_MAP_PTR`, `ARG_PTR_TO_MAP_KEY`,
    /// `ARG_PTR_TO_MAP_VALUE`, `ARG_ANYTHING`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_map_update_elem"
    )]
    safe fn bpf_map_update_elem(
        map: *const BpfMap,
        key: *const u8,
        value: *const u8,
        flags: u64,
    ) -> u64;

    /// `long bpf_sock_map_update(struct bpf_sock_ops *skops, struct bpf_map
    /// *map, void *key, u64 flags)`: the kernel takes `skops` as the unmoved
    /// context of a `sockops` program, `map` as a socket map and `key` as
    /// readable memory of its key size, and adds the socket of `skops` at
    /// `key`.
    ///
    /// The kernel types the call through `bpf_sock_map_update_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_CONST_MAP_PTR`,
    /// `ARG_PTR_TO_MAP_KEY`, `ARG_ANYTHING`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sock_map_update"
    )]
    safe fn bpf_sock_map_update(
        skops: *const u8,
        map: *const BpfMap,
        key: *const u8,
        flags: u64,
    ) -> u64;

    /// `long bpf_sock_hash_update(struct bpf_sock_ops *skops, struct bpf_map
    /// *map, void *key, u64 flags)`: the kernel takes the arguments of
    /// [`bpf_sock_map_update`] for a `BPF_MAP_TYPE_SOCKHASH` map.
    ///
    /// The kernel types the call through `bpf_sock_hash_update_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_CONST_MAP_PTR`,
    /// `ARG_PTR_TO_MAP_KEY`, `ARG_ANYTHING`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sock_hash_update"
    )]
    safe fn bpf_sock_hash_update(
        skops: *const u8,
        map: *const BpfMap,
        key: *const u8,
        flags: u64,
    ) -> u64;

    /// `long bpf_xdp_adjust_meta(struct xdp_buff *xdp_md, int delta)`: the
    /// kernel takes `xdp_md` as the unmoved context, moves `data_meta` by
    /// `delta` and ends every packet pointer the program holds; the call
    /// leaves `r1` to `r5` unwritten.
    ///
    /// The kernel types the call through `bpf_xdp_adjust_meta_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_xdp_adjust_meta"
    )]
    safe fn bpf_xdp_adjust_meta(xdp_md: *const u8, delta: u64) -> u64;

    /// `long bpf_xdp_store_bytes(struct xdp_buff *xdp_md, u32 offset, void
    /// *buf, u32 len)`: the kernel takes `xdp_md` as the unmoved context and
    /// `buf` as readable memory of `len` bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE`), a read-only map value among them, and writes the bytes
    /// into the packet at `offset`.
    ///
    /// The kernel types the call through `bpf_xdp_store_bytes_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE`): the answer first, then the arguments in
    /// order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_xdp_store_bytes"
    )]
    safe fn bpf_xdp_store_bytes(
        xdp_md: *const u8,
        offset: u64,
        buf: *const u8,
        len: u64,
    ) -> u64;

    /// `long bpf_skb_vlan_push(struct sk_buff *skb, __be16 vlan_proto, u16
    /// vlan_tci)`: the kernel takes `skb` as the context, pushes a VLAN tag
    /// and ends every packet pointer the program holds.
    ///
    /// The kernel types the call through `bpf_skb_vlan_push_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_ANYTHING`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_vlan_push"
    )]
    safe fn bpf_skb_vlan_push(
        skb: *const u8,
        vlan_proto: u64,
        vlan_tci: u64,
    ) -> u64;

    /// `long bpf_skb_vlan_pop(struct sk_buff *skb)`: the kernel takes `skb`
    /// as the context, pops the VLAN tag and ends every packet pointer the
    /// program holds.
    ///
    /// The kernel types the call through `bpf_skb_vlan_pop_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`): the answer first, then the arguments
    /// in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_vlan_pop"
    )]
    safe fn bpf_skb_vlan_pop(skb: *const u8) -> u64;

    /// `int bpf_set_retval(int retval)`: the kernel takes `retval` as a
    /// scalar whose low 32 bits lie in the return range of the hook,
    /// `[-4095, 0]` (`-MAX_ERRNO` to 0) for `cgroup/dev` and for an
    /// `lsm_cgroup` hook that returns an error number (`At bpf_set_retval the
    /// register R1 has smin=1 smax=1 should have been in [-4095, 0]`), and
    /// sets the value the hook returns.
    ///
    /// The kernel types the call through `bpf_set_retval_proto` (`RET_INTEGER`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_set_retval"
    )]
    safe fn bpf_set_retval(retval: u64) -> u64;

    /// `long bpf_ringbuf_output(void *ringbuf, void *data, u64 size, u64
    /// flags)`: the kernel takes `ringbuf` as a ring buffer map, `data` as
    /// initialized readable memory of `size` bytes (`ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_CONST_SIZE_OR_ZERO`), a frame region the
    /// unprivileged loader writes in full before the call (`invalid read
    /// from stack`), and copies the bytes into the ring buffer.
    ///
    /// The kernel types the call through `bpf_ringbuf_output_proto`
    /// (`RET_INTEGER`, `ARG_CONST_MAP_PTR`, `ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE_OR_ZERO`, `ARG_ANYTHING`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_ringbuf_output"
    )]
    safe fn bpf_ringbuf_output(
        ringbuf: *const BpfMap,
        data: *const u8,
        size: u64,
        flags: u64,
    ) -> u64;

    /// `long bpf_get_stack(void *ctx, void *buf, u32 size, u64 flags)`: the
    /// kernel takes `ctx` as the unmoved context and `buf` as writable memory
    /// of `size` bytes (`ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE_OR_ZERO`), and
    /// answers a negative error or the number of bytes it writes, at most
    /// `size`.
    ///
    /// The kernel bounds the answer past the call (`do_refine_retval_range`,
    /// `kernel/bpf/verifier.c:10468-10475`): `r0` holds a signed value in
    /// `[-MAX_ERRNO, msize_max_value]` on its 64 bits and on its low 32 bits
    /// (`reg_set_srange64`, `reg_set_srange32`, `reg_bounds_sync`),
    /// `MAX_ERRNO` 4095 and `msize_max_value` the unsigned maximum of the
    /// `size` register at the call (`check_mem_size_reg`, `verifier.c:7137`).
    ///
    /// The kernel types the call through `bpf_get_stack_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_CTX`, `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE_OR_ZERO`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_stack"
    )]
    safe fn bpf_get_stack(
        ctx: *const u8,
        buf: *mut u8,
        size: u64,
        flags: u64,
    ) -> u64;

    /// `long bpf_get_task_stack(struct task_struct *task, void *buf, u32
    /// size, u64 flags)`: the kernel takes `task` as a non-null task
    /// (`ARG_PTR_TO_BTF_ID`) and `buf` and `size` the way [`bpf_get_stack`]
    /// takes them, and answers the same way.
    ///
    /// The kernel bounds the answer past the call the way it bounds the
    /// answer of [`bpf_get_stack`] (`do_refine_retval_range`,
    /// `kernel/bpf/verifier.c:10468-10475`): `r0` holds a signed value in
    /// `[-MAX_ERRNO, msize_max_value]` on its 64 bits and on its low 32 bits,
    /// `msize_max_value` the unsigned maximum of the `size` register.
    ///
    /// The kernel types the call through `bpf_get_task_stack_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_BTF_ID`, `ARG_PTR_TO_UNINIT_MEM`,
    /// `ARG_MEM_SIZE_OR_ZERO`, `ARG_ANYTHING`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_task_stack"
    )]
    safe fn bpf_get_task_stack(
        task: *const u8,
        buf: *mut u8,
        size: u64,
        flags: u64,
    ) -> u64;

    /// `long bpf_seq_write(struct seq_file *m, const void *data, u32 len)`:
    /// the kernel takes `m` as the `struct seq_file` of an iterator and
    /// `data` as readable memory of `len` bytes (`ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`), and writes the bytes.
    ///
    /// The kernel types the call through `bpf_seq_write_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_BTF_ID`, `ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE_OR_ZERO`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_seq_write"
    )]
    safe fn bpf_seq_write(m: *const u8, data: *const u8, len: u64) -> u64;

    /// `long bpf_seq_printf(struct seq_file *m, const char *fmt, u32
    /// fmt_size, const void *data, u32 data_len)`: the kernel takes `m` as the
    /// `struct seq_file` of an iterator, `fmt` as a constant string of
    /// read-only map memory of `fmt_size` bytes (`ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_CONST_SIZE`), and `data` as null or readable memory
    /// of `data_len` bytes, a multiple of 8 (`ARG_PTR_TO_MEM_OR_NULL |
    /// MEM_RDONLY`, `ARG_CONST_SIZE_OR_ZERO`), and prints the format with
    /// the 8-byte arguments of `data`.
    ///
    /// The kernel types the call through `bpf_seq_printf_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_BTF_ID`, `ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE`,
    /// `ARG_PTR_TO_MEM | PTR_MAYBE_NULL | MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`):
    /// the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_seq_printf"
    )]
    safe fn bpf_seq_printf(
        m: *const u8,
        fmt: *const u8,
        fmt_size: u64,
        data: *const u8,
        data_len: u64,
    ) -> u64;

    /// `long bpf_seq_printf_btf(struct seq_file *m, struct btf_ptr *ptr, u32
    /// ptr_size, u64 flags)`: the kernel takes `m` as the `struct seq_file`
    /// of an iterator and `ptr` as readable memory of `ptr_size` bytes, the
    /// `struct btf_ptr` naming a kernel object and its BTF type, and prints
    /// the object.
    ///
    /// The kernel types the call through `bpf_seq_printf_btf_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_BTF_ID`, `ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE_OR_ZERO`, `ARG_ANYTHING`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_seq_printf_btf"
    )]
    safe fn bpf_seq_printf_btf(
        m: *const u8,
        ptr: *const u8,
        ptr_size: u64,
        flags: u64,
    ) -> u64;

    /// `long bpf_fib_lookup(void *ctx, struct bpf_fib_lookup *params, int
    /// plen, u32 flags)`: the kernel takes `ctx` as the unmoved context and
    /// `params` as writable memory of `plen` bytes (`ARG_PTR_TO_MEM |
    /// MEM_WRITE`, `ARG_MEM_SIZE`), ring buffer memory among them.
    ///
    /// The kernel types the call through `bpf_xdp_fib_lookup_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_PTR_TO_MEM | MEM_WRITE`,
    /// `ARG_MEM_SIZE`, `ARG_ANYTHING`): the answer first, then the arguments in
    /// order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_fib_lookup"
    )]
    safe fn bpf_fib_lookup(
        ctx: *const u8,
        params: *mut u8,
        plen: u64,
        flags: u64,
    ) -> u64;

    /// `long bpf_strtoul(const char *buf, size_t buf_len, u64 flags,
    /// unsigned long *res)`: the kernel takes `buf` as readable memory of
    /// `buf_len` bytes and `res` as 8 writable bytes on an 8-byte boundary
    /// (`ARG_PTR_TO_FIXED_SIZE_MEM | MEM_UNINIT | MEM_WRITE | MEM_ALIGNED`),
    /// which the frame may hold unwritten.
    ///
    /// The kernel types the call through `bpf_strtoul_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE`, `ARG_ANYTHING`,
    /// `ARG_PTR_TO_FIXED_SIZE_MEM | MEM_UNINIT | MEM_WRITE | MEM_ALIGNED`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_strtoul"
    )]
    safe fn bpf_strtoul(
        buf: *const u8,
        buf_len: u64,
        flags: u64,
        res: *mut u64,
    ) -> u64;

    /// `long bpf_sysctl_get_name(struct bpf_sysctl *ctx, char *buf, size_t
    /// buf_len, u64 flags)`: the kernel takes `ctx` as the unmoved context of
    /// a `cgroup/sysctl` program (`ARG_PTR_TO_CTX`), `buf` as writable memory
    /// of `buf_len` bytes (`ARG_PTR_TO_MEM | MEM_WRITE`) and `buf_len` as its
    /// size, 1 and above (`ARG_MEM_SIZE`), and writes the name of the sysctl
    /// into `buf` with its terminating zero, the base name alone for
    /// `BPF_F_SYSCTL_BASE_NAME`, answering the length of the name or
    /// `-E2BIG` where `buf_len` truncates it.
    ///
    /// The kernel types the call through `bpf_sysctl_get_name_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_PTR_TO_MEM | MEM_WRITE`,
    /// `ARG_MEM_SIZE`, `ARG_ANYTHING`): the answer first, then the arguments in
    /// order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sysctl_get_name"
    )]
    safe fn bpf_sysctl_get_name(
        ctx: *const u8,
        buf: *mut u8,
        buf_len: u64,
        flags: u64,
    ) -> u64;

    /// `long bpf_sysctl_get_current_value(struct bpf_sysctl *ctx, char *buf,
    /// size_t buf_len)`: the kernel takes `ctx` as the unmoved context of a
    /// `cgroup/sysctl` program, `buf` as writable memory of `buf_len` bytes
    /// the frame may hold unwritten (`ARG_PTR_TO_UNINIT_MEM`) and `buf_len`
    /// as its size, 1 and above (`ARG_MEM_SIZE`), writes the `buf_len` bytes
    /// (the value of the sysctl, its terminating zero and zeros past it) and
    /// answers the length of the value, `-E2BIG` where `buf_len` truncates it
    /// or `-EINVAL` where the sysctl holds no readable value.
    ///
    /// The kernel types the call through `bpf_sysctl_get_current_value_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_PTR_TO_UNINIT_MEM`,
    /// `ARG_MEM_SIZE`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sysctl_get_current_value"
    )]
    safe fn bpf_sysctl_get_current_value(
        ctx: *const u8,
        buf: *mut u8,
        buf_len: u64,
    ) -> u64;

    /// `long bpf_sysctl_get_new_value(struct bpf_sysctl *ctx, char *buf,
    /// size_t buf_len)`: the kernel takes `ctx`, `buf` and `buf_len` the way
    /// [`bpf_sysctl_get_current_value`] takes them, writes the `buf_len`
    /// bytes from the value a write to the sysctl carries, and answers its
    /// length, `-E2BIG` where `buf_len` truncates it or `-EINVAL` for a read.
    ///
    /// The kernel types the call through `bpf_sysctl_get_new_value_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_PTR_TO_UNINIT_MEM`,
    /// `ARG_MEM_SIZE`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sysctl_get_new_value"
    )]
    safe fn bpf_sysctl_get_new_value(
        ctx: *const u8,
        buf: *mut u8,
        buf_len: u64,
    ) -> u64;

    /// `long bpf_sysctl_set_new_value(struct bpf_sysctl *ctx, const char
    /// *buf, size_t buf_len)`: the kernel takes `ctx` as the unmoved context
    /// of a `cgroup/sysctl` program, `buf` as readable memory of `buf_len`
    /// bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`) and `buf_len` as its size, 1 and
    /// above (`ARG_MEM_SIZE`), and answers 0 where it replaces the value a
    /// write carries, or `-EINVAL` for a read.
    ///
    /// The kernel types the call through `bpf_sysctl_set_new_value_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sysctl_set_new_value"
    )]
    safe fn bpf_sysctl_set_new_value(
        ctx: *const u8,
        buf: *const u8,
        buf_len: u64,
    ) -> u64;

    /// `u64 bpf_get_current_task(void)`: the kernel answers the address of
    /// the running task, a call the JIT inlines.
    ///
    /// The kernel types the call through `bpf_get_current_task_proto`
    /// (`RET_INTEGER`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_current_task"
    )]
    safe fn bpf_get_current_task() -> u64;

    /// `u64 bpf_get_current_uid_gid(void)`: the kernel answers the group id
    /// of the running task in the high 32 bits and its user id in the low 32
    /// bits.
    ///
    /// The kernel types the call through `bpf_get_current_uid_gid_proto`
    /// (`RET_INTEGER`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_current_uid_gid"
    )]
    safe fn bpf_get_current_uid_gid() -> u64;

    /// `void *bpf_get_local_storage(void *map, u64 flags)`: the kernel takes
    /// `map` as a cgroup storage or per-CPU cgroup storage map
    /// (`ARG_CONST_MAP_PTR`) and `flags` as the known scalar 0
    /// (`get_local_storage() doesn't support non-zero flags`), and answers
    /// the non-null value of the map (`RET_PTR_TO_MAP_VALUE`).
    ///
    /// The kernel types the call through `bpf_get_local_storage_proto`
    /// (`RET_PTR_TO_MAP_VALUE`, `ARG_CONST_MAP_PTR`, `ARG_ANYTHING`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_local_storage"
    )]
    safe fn bpf_get_local_storage(map: *const BpfMap, flags: u64) -> *mut u8;

    /// `long bpf_perf_event_output(void *ctx, struct bpf_map *map, u64
    /// flags, void *data, u64 size)`: the kernel takes `ctx` as the unmoved
    /// context, `map` as a perf event array and `data` as readable memory of
    /// `size` bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`),
    /// and outputs the bytes.
    ///
    /// The kernel types the call through `bpf_perf_event_output_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_CONST_MAP_PTR`, `ARG_ANYTHING`,
    /// `ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`): the answer
    /// first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_perf_event_output"
    )]
    safe fn bpf_perf_event_output(
        ctx: *const u8,
        map: *const BpfMap,
        flags: u64,
        data: *const u8,
        size: u64,
    ) -> u64;

    /// `long bpf_skb_output(void *ctx, struct bpf_map *map, u64 flags, void
    /// *data, u64 size)`: the tracing form of `bpf_skb_event_output`; the
    /// kernel takes `ctx` as a `struct sk_buff` pointer (`ARG_PTR_TO_BTF_ID`
    /// of `bpf_skb_output_btf_ids`), `map` as a perf event array and `data`
    /// as readable memory of `size` bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE_OR_ZERO`), and outputs
    /// the bytes followed by the first `flags >> 32` bytes of the packet.
    ///
    /// The kernel types the call through `bpf_skb_output_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_BTF_ID`, `ARG_CONST_MAP_PTR`, `ARG_ANYTHING`,
    /// `ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`): the answer
    /// first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_output"
    )]
    safe fn bpf_skb_output(
        ctx: *const u8,
        map: *const BpfMap,
        flags: u64,
        data: *const u8,
        size: u64,
    ) -> u64;

    /// `long bpf_ima_inode_hash(struct inode *inode, void *dst, u32 size)`:
    /// the helper of sleepable `lsm` programs alone
    /// (`bpf_ima_inode_hash_allowed`); the kernel takes `inode` as a `struct
    /// inode` pointer (`ARG_PTR_TO_BTF_ID`) and `dst` as writable memory of
    /// `size` bytes (`ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`), and writes the
    /// IMA hash of the inode into it.
    ///
    /// The kernel types the call through `bpf_ima_inode_hash_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_BTF_ID`, `ARG_PTR_TO_UNINIT_MEM`,
    /// `ARG_MEM_SIZE`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_ima_inode_hash"
    )]
    safe fn bpf_ima_inode_hash(
        inode: *const u8,
        dst: *mut u8,
        size: u64,
    ) -> u64;

    /// `long bpf_ima_file_hash(struct file *file, void *dst, u32 size)`: the
    /// helper of sleepable `lsm` programs alone; the kernel takes `file` as a
    /// `struct file` pointer and `dst` and `size` the way
    /// [`bpf_ima_inode_hash`] takes them, and writes the IMA hash of the file
    /// into `dst`.
    ///
    /// The kernel types the call through `bpf_ima_file_hash_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_BTF_ID`, `ARG_PTR_TO_UNINIT_MEM`,
    /// `ARG_MEM_SIZE`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_ima_file_hash"
    )]
    safe fn bpf_ima_file_hash(file: *const u8, dst: *mut u8, size: u64) -> u64;

    /// `long bpf_bprm_opts_set(struct linux_binprm *bprm, u64 flags)`: the
    /// kernel takes `bprm` as a `struct linux_binprm` pointer
    /// (`ARG_PTR_TO_BTF_ID`) and `flags` as any value, and sets the
    /// `secureexec` bit of the exec for `BPF_F_BPRM_SECUREEXEC` (1).
    ///
    /// The kernel types the call through `bpf_bprm_opts_set_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_BTF_ID`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_bprm_opts_set"
    )]
    safe fn bpf_bprm_opts_set(bprm: *const u8, flags: u64) -> u64;

    /// `long bpf_get_numa_node_id(void)`: the kernel answers the NUMA node of
    /// the running processor; a program that calls it in a loop reads each
    /// call through this declaration.
    ///
    /// The kernel types the call through `bpf_get_numa_node_id_proto`
    /// (`RET_INTEGER`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_numa_node_id"
    )]
    safe fn bpf_get_numa_node_id() -> u64;

    /// `int bpf_modify_return_test_tp(int nonce)`: the kfunc of the
    /// `bpf_test_run` tracepoint `bpf_trigger_tp`, which fires the
    /// tracepoint and answers `nonce`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_modify_return_test_tp"
    )]
    safe fn bpf_modify_return_test_tp(nonce: u64) -> u64;

    /// `struct bpf_sock *bpf_sk_lookup_tcp(void *ctx, struct bpf_sock_tuple
    /// *tuple, u32 tuple_size, u64 netns, u64 flags)`: the kernel takes `ctx`
    /// as the unmoved context and `tuple` as readable memory of `tuple_size`
    /// bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_CONST_SIZE`), and answers
    /// null or a full socket the program holds a reference to
    /// (`RET_PTR_TO_SOCKET_OR_NULL`, an acquired reference), which the
    /// program releases through [`bpf_sk_release`] on every path
    /// (`Unreleased reference`).
    ///
    /// The kernel types the call through `bpf_sk_lookup_tcp_proto`
    /// (`RET_PTR_TO_SOCKET_OR_NULL`, `ARG_PTR_TO_CTX`, `ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`, `ARG_ANYTHING`, `ARG_ANYTHING`):
    /// the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sk_lookup_tcp"
    )]
    safe fn bpf_sk_lookup_tcp(
        ctx: *const u8,
        tuple: *const u8,
        tuple_size: u64,
        netns: u64,
        flags: u64,
    ) -> *const Socket;

    /// `u32 bpf_get_hash_recalc(struct sk_buff *skb)`: the kernel takes
    /// `skb` as the unmoved context (`ARG_PTR_TO_CTX`, which a frame pointer
    /// or a scalar fails: `R1 type=fp expected=ctx`) and answers
    /// `skb->hash`, recomputed for the packet.
    ///
    /// The kernel types the call through `bpf_get_hash_recalc_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`): the answer first, then the arguments
    /// in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_hash_recalc"
    )]
    safe fn bpf_get_hash_recalc(skb: *const u8) -> u64;

    /// `long bpf_skb_load_bytes_relative(const void *skb, u32 offset, void
    /// *to, u32 len, u32 start_header)`: the kernel takes `skb` as the
    /// context and `to` as writable memory of `len` bytes
    /// (`ARG_PTR_TO_UNINIT_MEM`, `ARG_CONST_SIZE`), and copies the packet
    /// bytes at `offset` from the header `start_header` names into it.
    ///
    /// The kernel types the call through `bpf_skb_load_bytes_relative_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`,
    /// `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`, `ARG_ANYTHING`): the answer
    /// first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_load_bytes_relative"
    )]
    safe fn bpf_skb_load_bytes_relative(
        skb: *const u8,
        offset: u64,
        to: *mut u8,
        len: u64,
        start_header: u64,
    ) -> u64;

    /// `long bpf_for_each_map_elem(struct bpf_map *map, void *callback_fn,
    /// void *callback_ctx, u64 flags)`: the kernel takes `map` as a map
    /// pointer, `callback_fn` as a local function of the program
    /// (`ARG_PTR_TO_FUNC`), `callback_ctx` as any pointer and `flags` as 0,
    /// and calls `callback_fn(map, key, value, callback_ctx)` for each
    /// element until it returns 1; the callback returns 0 or 1.
    ///
    /// The kernel types the call through `bpf_for_each_map_elem_proto`
    /// (`RET_INTEGER`, `ARG_CONST_MAP_PTR`, `ARG_PTR_TO_FUNC`,
    /// `ARG_PTR_TO_STACK_OR_NULL`, `ARG_ANYTHING`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_for_each_map_elem"
    )]
    safe fn bpf_for_each_map_elem(
        map: *const BpfMap,
        callback_fn: extern "C" fn(
            *const BpfMap,
            *const u8,
            *mut u8,
            *mut u8,
        ) -> i64,
        callback_ctx: *mut u8,
        flags: u64,
    ) -> u64;

    /// `void *bpf_cast_to_kern_ctx(void *obj)`: the kfunc takes `obj` as the
    /// unmoved context and answers it as a trusted pointer to the kernel
    /// struct of the context, a call the kernel rewrites to a move.
    ///
    /// The kernel registers the kfunc with `KF_FASTCALL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cast_to_kern_ctx"
    )]
    safe fn bpf_cast_to_kern_ctx(obj: *const u8) -> *const u8;

    /// `struct prog_test_ref_kfunc *bpf_kfunc_call_test_acquire(unsigned long
    /// *scalar_ptr)`: the kfunc (`KF_ACQUIRE | KF_RET_NULL`) takes
    /// `scalar_ptr` as 8 readable bytes and answers null or a reference to a
    /// `struct prog_test_ref_kfunc` (`a` 0, `b` 4, `memb` 8, `next` 16),
    /// which the program releases through [`bpf_kfunc_call_test_release`]
    /// on every path (`Unreleased reference`); a trusted argument fails the
    /// answer before its null check (`Possibly NULL pointer passed to
    /// trusted R1`).
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_acquire"
    )]
    safe fn bpf_kfunc_call_test_acquire(
        scalar_ptr: *mut u64,
    ) -> Option<Referenced<'static, kernel::ProgTestRefKfunc>>;

    /// `void bpf_kfunc_call_test_release(struct prog_test_ref_kfunc *p)`: the
    /// kfunc (`KF_RELEASE`) takes `p` as the unmoved, non-null reference of
    /// [`bpf_kfunc_call_test_acquire`] (`R1 must have zero offset when
    /// passed to release func or trusted arg to kfunc`) and releases it.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_release"
    )]
    safe fn bpf_kfunc_call_test_release(
        p: Referenced<'static, kernel::ProgTestRefKfunc>,
    );

    /// `struct prog_test_member *bpf_kfunc_call_memb_acquire(void)`: the
    /// kfunc (`KF_ACQUIRE | KF_RET_NULL`) answers null or a reference to a
    /// `struct prog_test_member`.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_memb_acquire"
    )]
    safe fn bpf_kfunc_call_memb_acquire()
    -> Option<Referenced<'static, kernel::ProgTestMember>>;

    /// `void bpf_kfunc_call_memb_release(struct prog_test_member *p)`: the
    /// kfunc (`KF_RELEASE`) takes `p` as an unmoved reference to a `struct
    /// prog_test_member` (`R1 must have zero offset when passed to release
    /// func`) and releases it.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_memb_release"
    )]
    safe fn bpf_kfunc_call_memb_release(
        p: Referenced<'static, kernel::ProgTestMember>,
    );

    /// `void bpf_kfunc_call_memb1_release(struct prog_test_member1 *p)`: the
    /// kfunc (`KF_RELEASE`) takes `p` as a reference to a `struct
    /// prog_test_member1`, which a `struct prog_test_member` fails (`kernel
    /// function bpf_kfunc_call_memb1_release R1 expected pointer to STRUCT
    /// prog_test_member1`).
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_memb1_release"
    )]
    safe fn bpf_kfunc_call_memb1_release(
        p: Referenced<'static, kernel::ProgTestMember1>,
    );

    /// `void bpf_kfunc_call_test_offset(struct prog_test_ref_kfunc *p)`: the
    /// kfunc takes `p` as a `struct prog_test_ref_kfunc` pointer at an offset
    /// of 0 and above (`ptr R1 off=-4 disallowed`).
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_offset"
    )]
    safe fn bpf_kfunc_call_test_offset(p: *mut u8);

    /// `void bpf_kfunc_call_test_ref(struct prog_test_ref_kfunc *p)`: the
    /// kfunc (`KF_RCU`) takes `p` as a referenced or trusted pointer, which a
    /// pointer loaded from a field of the struct (`next`) fails (`R1 must be
    /// referenced or trusted`).
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_ref"
    )]
    safe fn bpf_kfunc_call_test_ref(p: &kernel::ProgTestRefKfunc);

    /// `void bpf_kfunc_call_test_fail1(struct prog_test_fail1 *p)`,
    /// `bpf_kfunc_call_test_fail2` and `bpf_kfunc_call_test_fail3`: the
    /// kfuncs take `p` as a struct that holds a pointer, nests past depth 4
    /// or ends in a flexible array, a type whose every argument the kernel
    /// ends (`R1 is fp expected STRUCT prog_test_fail1`).
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_fail1"
    )]
    safe fn bpf_kfunc_call_test_fail1(p: *mut u8);

    /// See [`bpf_kfunc_call_test_fail1`].
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_fail2"
    )]
    safe fn bpf_kfunc_call_test_fail2(p: *mut u8);

    /// See [`bpf_kfunc_call_test_fail1`].
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_fail3"
    )]
    safe fn bpf_kfunc_call_test_fail3(p: *mut u8);

    /// `void bpf_kfunc_call_test_pass_ctx(struct __sk_buff *skb)`: the kfunc
    /// takes `skb` as the unmoved context (`R1 expected pointer to ctx, but
    /// got fp`).
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_pass_ctx"
    )]
    safe fn bpf_kfunc_call_test_pass_ctx(skb: *const u8);

    /// `void bpf_kfunc_call_test_mem_len_fail1(void *mem, int len)`: the
    /// kfunc takes `mem` as `void *` followed by a plain `int`, a sizeless
    /// memory parameter whose every argument the kernel ends (`R1 pointer
    /// type UNKNOWN  must point to scalar`).
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_mem_len_fail1"
    )]
    safe fn bpf_kfunc_call_test_mem_len_fail1(mem: *mut u8, len: u64);

    /// `long bpf_xdp_adjust_head(struct xdp_buff *xdp_md, int delta)`: the
    /// kernel takes `xdp_md` as the unmoved context, moves `data` by `delta`
    /// and ends every packet pointer the program holds, in the frame of the
    /// call and in each frame of the chain that reaches it.
    ///
    /// The kernel types the call through `bpf_xdp_adjust_head_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_xdp_adjust_head"
    )]
    safe fn bpf_xdp_adjust_head(xdp_md: *const u8, delta: u64) -> u64;

    /// `struct task_struct *bpf_get_current_task_btf(void)`: the kernel
    /// answers the running task as a trusted, non-null pointer
    /// (`RET_PTR_TO_BTF_ID_TRUSTED`).
    ///
    /// The kernel types the call through `bpf_get_current_task_btf_proto`
    /// (`RET_PTR_TO_BTF_ID_TRUSTED`): the answer first, then the arguments in
    /// order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_current_task_btf"
    )]
    safe fn bpf_get_current_task_btf() -> &'static kernel::TaskStruct;

    /// `struct task_struct *bpf_task_acquire(struct task_struct *p)`: the
    /// kfunc (`KF_ACQUIRE | KF_RCU | KF_RET_NULL`) takes `p` as a trusted
    /// task and answers null or a reference to it, which the program
    /// releases through [`bpf_task_release`] on every path.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RCU | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_task_acquire"
    )]
    safe fn bpf_task_acquire(
        p: &kernel::TaskStruct,
    ) -> Option<Referenced<'static, kernel::TaskStruct>>;

    /// `void bpf_task_release(struct task_struct *p)`: the kfunc
    /// (`KF_RELEASE`) takes `p` as a reference the program acquires, which
    /// a trusted task the program receives fails (`release kfunc
    /// bpf_task_release expects referenced PTR_TO_BTF_ID passed to R1`),
    /// and releases it.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_task_release"
    )]
    safe fn bpf_task_release(p: Referenced<'static, kernel::TaskStruct>);

    /// `long bpf_copy_from_user_task(void *dst, u32 size, const void
    /// *user_ptr, struct task_struct *tsk, u64 flags)`: the kernel takes
    /// `dst` as writable memory of `size` bytes (`ARG_PTR_TO_UNINIT_MEM`,
    /// `ARG_CONST_SIZE_OR_ZERO`) and `tsk` as a trusted task, and admits the
    /// call in a sleepable program alone.
    ///
    /// The kernel types the call through `bpf_copy_from_user_task_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE_OR_ZERO`,
    /// `ARG_ANYTHING`, `ARG_PTR_TO_BTF_ID`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_copy_from_user_task"
    )]
    safe fn bpf_copy_from_user_task(
        dst: *mut u8,
        size: u64,
        user_ptr: *const u8,
        tsk: &kernel::TaskStruct,
        flags: u64,
    ) -> u64;

    /// `int bpf_dynptr_from_xdp(struct xdp_md *x, u64 flags, struct
    /// bpf_dynptr *ptr__uninit)`: the kfunc initializes the 16-byte frame
    /// slot `ptr__uninit` as a dynptr over the packet of `x`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_dynptr_from_xdp"
    )]
    safe fn bpf_dynptr_from_xdp(x: *const u8, flags: u64, ptr: *mut u8) -> u64;

    /// `long bpf_user_ringbuf_drain(struct bpf_map *map, void *callback_fn,
    /// void *ctx, u64 flags)`: the kernel takes `map` as a user ring buffer
    /// map and `callback_fn` as a local function of the program
    /// (`ARG_PTR_TO_FUNC`), and calls `callback_fn(dynptr, ctx)` for each
    /// sample until it returns 1, any number of times.
    ///
    /// The kernel types the call through `bpf_user_ringbuf_drain_proto`
    /// (`RET_INTEGER`, `ARG_CONST_MAP_PTR`, `ARG_PTR_TO_FUNC`,
    /// `ARG_PTR_TO_STACK_OR_NULL`, `ARG_ANYTHING`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_user_ringbuf_drain"
    )]
    safe fn bpf_user_ringbuf_drain(
        map: *const BpfMap,
        callback_fn: extern "C" fn(*const u8, *mut u8) -> i64,
        ctx: *mut u8,
        flags: u64,
    ) -> u64;

    /// `long bpf_find_vma(struct task_struct *task, u64 addr, void
    /// *callback_fn, void *callback_ctx, u64 flags)`: the kernel takes `task`
    /// as a trusted task and `callback_fn` as a local function of the
    /// program, and calls `callback_fn(task, vma, callback_ctx)` at most once,
    /// for the memory area that holds `addr`.
    ///
    /// The kernel types the call through `bpf_find_vma_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_BTF_ID`, `ARG_ANYTHING`, `ARG_PTR_TO_FUNC`,
    /// `ARG_PTR_TO_STACK_OR_NULL`, `ARG_ANYTHING`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_find_vma"
    )]
    safe fn bpf_find_vma(
        task: &kernel::TaskStruct,
        addr: u64,
        callback_fn: extern "C" fn(*const u8, *const u8, *mut u8) -> i64,
        callback_ctx: *mut u8,
        flags: u64,
    ) -> u64;

    /// `u64 bpf_jiffies64(void)`: the kernel answers the jiffies counter.
    ///
    /// The kernel types the call through `bpf_jiffies64_proto` (`RET_INTEGER`):
    /// the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_jiffies64"
    )]
    safe fn bpf_jiffies64() -> u64;

    /// `struct bpf_sock *bpf_skc_lookup_tcp(void *ctx, struct bpf_sock_tuple
    /// *tuple, u32 tuple_size, u64 netns, u64 flags)`: the kernel takes the
    /// arguments of [`bpf_sk_lookup_tcp`] and answers null or a `sock_common`
    /// the program holds a reference to (`RET_PTR_TO_SOCK_COMMON_OR_NULL`),
    /// which it releases through [`bpf_sk_release`] on every path.
    ///
    /// The kernel types the call through `bpf_skc_lookup_tcp_proto`
    /// (`RET_PTR_TO_SOCK_COMMON_OR_NULL`, `ARG_PTR_TO_CTX`, `ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`, `ARG_ANYTHING`, `ARG_ANYTHING`):
    /// the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skc_lookup_tcp"
    )]
    safe fn bpf_skc_lookup_tcp(
        ctx: *const u8,
        tuple: *const u8,
        tuple_size: u64,
        netns: u64,
        flags: u64,
    ) -> *const SockCommon;

    /// `struct bpf_sock *bpf_get_listener_sock(struct bpf_sock *sk)`: the
    /// kernel takes `sk` as a non-null socket (`ARG_PTR_TO_SOCK_COMMON`) and
    /// answers null or its listening socket (`RET_PTR_TO_SOCKET_OR_NULL`), a
    /// pointer it holds apart from any reference, which [`bpf_sk_release`]
    /// fails.
    ///
    /// The kernel types the call through `bpf_get_listener_sock_proto`
    /// (`RET_PTR_TO_SOCKET_OR_NULL`, `ARG_PTR_TO_SOCK_COMMON`): the answer
    /// first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_listener_sock"
    )]
    safe fn bpf_get_listener_sock(sk: *const SockCommon) -> *const Socket;

    /// `struct bpf_key *bpf_lookup_user_key(s32 serial, u64 flags)`: the
    /// kfunc (`KF_ACQUIRE | KF_RET_NULL | KF_SLEEPABLE`) answers null or a
    /// reference to the key `serial` names, which the program releases
    /// through [`bpf_key_put`] on every path.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL |
    /// KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_lookup_user_key"
    )]
    safe fn bpf_lookup_user_key(
        serial: u64,
        flags: u64,
    ) -> Option<Referenced<'static, kernel::BpfKey>>;

    /// `struct bpf_key *bpf_lookup_system_key(u64 id)`: the kfunc
    /// (`KF_ACQUIRE | KF_RET_NULL`) answers null or a reference to the
    /// system keyring `id` names, released the way [`bpf_lookup_user_key`]
    /// answers are.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_lookup_system_key"
    )]
    safe fn bpf_lookup_system_key(
        id: u64,
    ) -> Option<Referenced<'static, kernel::BpfKey>>;

    /// `void bpf_key_put(struct bpf_key *bkey)`: the kfunc (`KF_RELEASE`)
    /// takes `bkey` as a non-null key reference (`Possibly NULL pointer
    /// passed to trusted R1`) and releases it.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_key_put"
    )]
    safe fn bpf_key_put(bkey: Referenced<'static, kernel::BpfKey>);

    /// `struct sk_buff *bpf_kfunc_nested_acquire_nonzero_offset_test(struct
    /// sk_buff_head *ptr)`: the `bpf_testmod` kfunc (`KF_ACQUIRE`) takes
    /// `ptr` as a trusted pointer into a kernel object, at any offset of it,
    /// and answers a non-null reference the program releases through
    /// [`bpf_kfunc_nested_release_test`].
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_nested_acquire_nonzero_offset_test"
    )]
    safe fn bpf_kfunc_nested_acquire_nonzero_offset_test(
        ptr: *mut u8,
    ) -> Referenced<'static, kernel::SkBuff>;

    /// `struct sk_buff *bpf_kfunc_nested_acquire_zero_offset_test(struct
    /// sock_common *ptr)`: the `bpf_testmod` kfunc (`KF_ACQUIRE`) takes `ptr`
    /// as a trusted pointer and answers a non-null reference the program
    /// releases through [`bpf_kfunc_nested_release_test`].
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_nested_acquire_zero_offset_test"
    )]
    safe fn bpf_kfunc_nested_acquire_zero_offset_test(
        ptr: *mut u8,
    ) -> Referenced<'static, kernel::SkBuff>;

    /// `void bpf_kfunc_nested_release_test(struct sk_buff *ptr)`: the
    /// `bpf_testmod` kfunc (`KF_RELEASE`) releases the reference `ptr` holds.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_nested_release_test"
    )]
    safe fn bpf_kfunc_nested_release_test(
        ptr: Referenced<'static, kernel::SkBuff>,
    );

    /// `void bpf_kfunc_dynptr_test(struct bpf_dynptr *ptr, struct bpf_dynptr
    /// *ptr__nullable)`: the `bpf_testmod` kfunc takes `ptr` as an initialized
    /// dynptr of the frame, which null fails (`Possibly NULL pointer passed to
    /// trusted R1`), and `ptr__nullable` as null or such a dynptr.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_dynptr_test"
    )]
    safe fn bpf_kfunc_dynptr_test(ptr: *mut u8, ptr_nullable: *mut u8);

    /// `long bpf_spin_lock(struct bpf_spin_lock *lock)`: the kernel takes
    /// `lock` as the `struct bpf_spin_lock` field of a map value or an
    /// allocated object at its constant offset (`ARG_PTR_TO_SPIN_LOCK`), and
    /// opens a region the program closes through [`bpf_spin_unlock`] of the
    /// same lock on every path before `exit`, holding one lock at a time and
    /// making no call, legacy packet load or access to the lock field inside
    /// it.
    ///
    /// The kernel types the call through `bpf_spin_lock_proto` (`RET_VOID`,
    /// `ARG_PTR_TO_SPIN_LOCK`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_spin_lock"
    )]
    safe fn bpf_spin_lock(lock: *mut u8);

    /// `long bpf_spin_unlock(struct bpf_spin_lock *lock)`: the kernel takes
    /// `lock` as the lock the region [`bpf_spin_lock`] opens (`unlock of
    /// different lock`, `without taking a lock`) and closes it.
    ///
    /// The kernel types the call through `bpf_spin_unlock_proto` (`RET_VOID`,
    /// `ARG_PTR_TO_SPIN_LOCK`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_spin_unlock"
    )]
    safe fn bpf_spin_unlock(lock: *mut u8);

    /// `int bpf_res_spin_lock(struct bpf_res_spin_lock *lock)`: the kfunc
    /// takes `lock` as a `struct bpf_res_spin_lock` of a map value or an
    /// allocated object at its constant offset (`point to map value or
    /// allocated object`), and answers 0 where it opens a region the program
    /// closes through [`bpf_res_spin_unlock`], in the reverse order of
    /// opening, and an error where it times out; a lock the program holds
    /// fails (`AA deadlock detected`).
    ///
    /// The kernel walks the call as two paths (`check_kfunc_call`). The path
    /// it walks first opens the region with `r0` at the constant 0
    /// (`__mark_reg_const_zero`, `kernel/bpf/verifier.c:14059-14061`). The
    /// path it pushes for the failed acquisition (`push_stack` at the next
    /// instruction, `verifier.c:13828-13850`) leaves the region closed,
    /// leaves `r1` to `r5` unwritten (`bpf_mark_reg_not_init` of the
    /// caller-saved registers), and holds in `r0` a signed value in
    /// `[-MAX_ERRNO, -1]` on its 64 bits and on its low 32 bits
    /// (`__mark_reg_s32_range` over the unknown `r0`, `verifier.c:2217-2235`),
    /// the failure the program tests with `if (bpf_res_spin_lock(lock))`.
    ///
    /// The kernel registers the kfunc with `KF_RET_NULL | KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_res_spin_lock"
    )]
    safe fn bpf_res_spin_lock(lock: *mut u8) -> u64;

    /// `void bpf_res_spin_unlock(struct bpf_res_spin_lock *lock)`: the kfunc
    /// closes the region the last [`bpf_res_spin_lock`] of `lock` opens.
    ///
    /// The kernel registers the kfunc with `KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_res_spin_unlock"
    )]
    safe fn bpf_res_spin_unlock(lock: *mut u8);

    /// `int bpf_res_spin_lock_irqsave(struct bpf_res_spin_lock *lock,
    /// unsigned long *flags__irq_flag)`: the kfunc takes the arguments of
    /// [`bpf_res_spin_lock`] and a flag slot of the frame, and opens a region
    /// the program closes through [`bpf_res_spin_unlock_irqrestore`] of the
    /// same lock and slot.
    ///
    /// The kernel walks the call as the two paths of [`bpf_res_spin_lock`]
    /// (`kernel/bpf/verifier.c:13828-13850` and `14059-14061`): `r0` at the
    /// constant 0 with the region open and the flag slot written on the path
    /// it walks first, and on the pushed path of the failed acquisition the
    /// region closed, the flag slot as the program left it, `r1` to `r5`
    /// unwritten and `r0` a signed value in `[-MAX_ERRNO, -1]` on its 64 bits
    /// and on its low 32 bits.
    ///
    /// The kernel registers the kfunc with `KF_RET_NULL | KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_res_spin_lock_irqsave"
    )]
    safe fn bpf_res_spin_lock_irqsave(lock: *mut u8, flags: *mut u64) -> u64;

    /// `void bpf_res_spin_unlock_irqrestore(struct bpf_res_spin_lock *lock,
    /// unsigned long *flags__irq_flag)`: the kfunc closes the region
    /// [`bpf_res_spin_lock_irqsave`] opens on `lock` and `flags`.
    ///
    /// The kernel registers the kfunc with `KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_res_spin_unlock_irqrestore"
    )]
    safe fn bpf_res_spin_unlock_irqrestore(lock: *mut u8, flags: *mut u64);

    /// `void bpf_local_irq_save(unsigned long *flags__irq_flag)`: the kfunc
    /// takes `flags` as an unwritten flag slot of the frame (`doesn't point
    /// to an irq flag on stack`, `expected uninitialized`) and opens a region
    /// the program closes through [`bpf_local_irq_restore`] of the slot on
    /// every path before `exit`, in the reverse order of opening, with no
    /// sleepable call inside it.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_local_irq_save"
    )]
    safe fn bpf_local_irq_save(flags: *mut u64);

    /// `void bpf_local_irq_restore(unsigned long *flags__irq_flag)`: the
    /// kfunc takes `flags` as the slot of the last open save, untouched since
    /// (`expected an initialized`, `cannot restore irq state out of order`),
    /// and closes its region.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_local_irq_restore"
    )]
    safe fn bpf_local_irq_restore(flags: *mut u64);

    /// `void bpf_preempt_disable(void)`: the kfunc opens a region the program
    /// closes through [`bpf_preempt_enable`] on every path before `exit`,
    /// with no sleepable call inside it.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_preempt_disable"
    )]
    safe fn bpf_preempt_disable();

    /// `void bpf_preempt_enable(void)`: the kfunc closes the region of the
    /// last open [`bpf_preempt_disable`].
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_preempt_enable"
    )]
    safe fn bpf_preempt_enable();

    /// `int bpf_copy_from_user_str(void *dst, u32 dst__sz, const void
    /// *unsafe_ptr__ign, u64 flags)`: the sleepable kfunc takes `dst` as
    /// writable memory of `dst__sz` bytes and copies a string of user memory
    /// into it.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE | KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_copy_from_user_str"
    )]
    safe fn bpf_copy_from_user_str(
        dst: *mut u8,
        dst_sz: u64,
        unsafe_ptr: *const u8,
        flags: u64,
    ) -> u64;

    /// `void *bpf_obj_new_impl(u64 local_type_id__k, void *meta__ign)`: the
    /// kfunc (`KF_ACQUIRE | KF_RET_NULL`) answers null or a new object of the
    /// program type `local_type_id__k` names, which the program releases
    /// through [`bpf_obj_drop_impl`] or hands on.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_obj_new_impl"
    )]
    safe fn bpf_obj_new_impl(
        local_type_id: u64,
        meta: *mut u8,
    ) -> Option<Referenced<'static, u8>>;

    /// `void bpf_obj_drop_impl(void *p__alloc, void *meta__ign)`: the kfunc
    /// (`KF_RELEASE`) frees the object [`bpf_obj_new_impl`] answers.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_obj_drop_impl"
    )]
    safe fn bpf_obj_drop_impl(p: Referenced<'static, u8>, meta: *mut u8);

    /// `u64 bpf_kfunc_call_stack_arg_mem(u64 a, u64 b, u64 c, u64 d, u64 e,
    /// void *mem, int mem__sz)`: the `bpf_testmod` kfunc takes its sixth and
    /// seventh arguments in the outgoing slots, `mem` as readable memory of
    /// `mem__sz` bytes, a size the kernel tracks exactly, and answers the sum
    /// of `a` to `e` and of the bytes of `mem`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_stack_arg_mem"
    )]
    safe fn bpf_kfunc_call_stack_arg_mem(
        a: u64,
        b: u64,
        c: u64,
        d: u64,
        e: u64,
        mem: *mut u8,
        mem_sz: u64,
    ) -> u64;

    /// `u64 bpf_kfunc_call_stack_arg(u64 a, ..., u64 j)`: the `bpf_testmod`
    /// kfunc takes its sixth to tenth arguments in the outgoing slots and
    /// answers the sum of its ten arguments.
    #[allow(clippy::too_many_arguments)]
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_stack_arg"
    )]
    safe fn bpf_kfunc_call_stack_arg(
        a: u64,
        b: u64,
        c: u64,
        d: u64,
        e: u64,
        f: u64,
        g: u64,
        h: u64,
        i: u64,
        j: u64,
    ) -> u64;

    /// `u64 bpf_kfunc_call_stack_arg_ptr(u64 a, ..., u64 i, struct
    /// prog_test_pass1 *p)`: the `bpf_testmod` kfunc takes `p` as readable
    /// memory of the 16 bytes of `struct prog_test_pass1` (`x0` 0, `x1` 4) in
    /// its tenth slot and answers the sum of `a` to `i`, `p->x0` and
    /// `p->x1`.
    #[allow(clippy::too_many_arguments)]
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_stack_arg_ptr"
    )]
    safe fn bpf_kfunc_call_stack_arg_ptr(
        a: u64,
        b: u64,
        c: u64,
        d: u64,
        e: u64,
        f: u64,
        g: u64,
        h: u64,
        i: u64,
        p: *mut u8,
    ) -> u64;

    /// `u64 bpf_kfunc_call_stack_arg_mix(u64 a, ..., u64 g, struct
    /// prog_test_pass1 *p, u64 h, struct prog_test_pass1 *q)`: the
    /// `bpf_testmod` kfunc takes `p` and `q` as readable memory of `struct
    /// prog_test_pass1` and answers the sum of `a` to `h`, `p->x0` and
    /// `q->x1`.
    #[allow(clippy::too_many_arguments)]
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_stack_arg_mix"
    )]
    safe fn bpf_kfunc_call_stack_arg_mix(
        a: u64,
        b: u64,
        c: u64,
        d: u64,
        e: u64,
        f: u64,
        g: u64,
        p: *mut u8,
        h: u64,
        q: *mut u8,
    ) -> u64;

    /// `u64 bpf_kfunc_call_stack_arg_dynptr(u64 a, ..., u64 i, struct
    /// bpf_dynptr *ptr)`: the `bpf_testmod` kfunc takes `ptr` as an
    /// initialized dynptr of the frame in its tenth slot and answers the sum
    /// of `a` to `i` and the size of the dynptr.
    #[allow(clippy::too_many_arguments)]
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_stack_arg_dynptr"
    )]
    safe fn bpf_kfunc_call_stack_arg_dynptr(
        a: u64,
        b: u64,
        c: u64,
        d: u64,
        e: u64,
        f: u64,
        g: u64,
        h: u64,
        i: u64,
        ptr: *const u8,
    ) -> u64;

    /// `u64 bpf_kfunc_call_stack_arg_iter(u64 a, ..., u64 i, struct
    /// bpf_iter_testmod_seq *it__iter)`: the `bpf_testmod` kfunc takes `it`
    /// as an initialized `bpf_iter_testmod_seq` iterator of the frame in its
    /// tenth slot and answers the sum of `a` to `i` and the value of the
    /// iterator.
    #[allow(clippy::too_many_arguments)]
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_stack_arg_iter"
    )]
    safe fn bpf_kfunc_call_stack_arg_iter(
        a: u64,
        b: u64,
        c: u64,
        d: u64,
        e: u64,
        f: u64,
        g: u64,
        h: u64,
        i: u64,
        it: *mut u8,
    ) -> u64;

    /// `u64 bpf_kfunc_call_stack_arg_const_str(u64 a, ..., u64 i, const char
    /// *str__str)`: the `bpf_testmod` kfunc takes `str` as a constant string
    /// of a read-only map in its tenth slot and answers the sum of `a` to
    /// `i`.
    #[allow(clippy::too_many_arguments)]
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_stack_arg_const_str"
    )]
    safe fn bpf_kfunc_call_stack_arg_const_str(
        a: u64,
        b: u64,
        c: u64,
        d: u64,
        e: u64,
        f: u64,
        g: u64,
        h: u64,
        i: u64,
        str: *const u8,
    ) -> u64;

    /// `u64 bpf_kfunc_call_stack_arg_timer(u64 a, ..., u64 i, struct
    /// bpf_timer *timer)`: the `bpf_testmod` kfunc takes `timer` as the
    /// `struct bpf_timer` field of a map value in its tenth slot and answers
    /// the sum of `a` to `i`.
    #[allow(clippy::too_many_arguments)]
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_stack_arg_timer"
    )]
    safe fn bpf_kfunc_call_stack_arg_timer(
        a: u64,
        b: u64,
        c: u64,
        d: u64,
        e: u64,
        f: u64,
        g: u64,
        h: u64,
        i: u64,
        timer: *mut u8,
    ) -> u64;

    /// `void *bpf_this_cpu_ptr(const void *percpu_ptr)`: the kernel takes
    /// `percpu_ptr` as a per-CPU pointer (`ARG_PTR_TO_PERCPU_BTF_ID`, a
    /// `percpu_ptr_`, `percpu_rcu_ptr_` or `percpu_trusted_ptr_`) and
    /// answers the copy of the current CPU.
    ///
    /// The kernel types the call through `bpf_this_cpu_ptr_proto`
    /// (`RET_PTR_TO_MEM_OR_BTF_ID | MEM_RDONLY`, `ARG_PTR_TO_PERCPU_BTF_ID`):
    /// the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_this_cpu_ptr"
    )]
    safe fn bpf_this_cpu_ptr(percpu_ptr: *const u8) -> *mut u8;

    /// `long bpf_get_current_comm(void *buf, u32 size_of_buf)`: the kernel
    /// takes `buf` as writable memory of `size_of_buf` bytes
    /// (`ARG_PTR_TO_UNINIT_MEM`, `ARG_CONST_SIZE`) and writes the name of
    /// the current task into it.
    ///
    /// The kernel types the call through `bpf_get_current_comm_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`): the answer
    /// first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_current_comm"
    )]
    safe fn bpf_get_current_comm(buf: *mut u8, size_of_buf: u64) -> u64;

    /// `void *bpf_task_storage_get(struct bpf_map *map, struct task_struct
    /// *task, void *value, u64 flags)`: the kernel takes `map` as a task
    /// storage map and `task` as a trusted task, and answers null or the
    /// storage of the task, created on `BPF_LOCAL_STORAGE_GET_F_CREATE`
    /// (1).
    ///
    /// The kernel types the call through `bpf_task_storage_get_proto`
    /// (`RET_PTR_TO_MAP_VALUE_OR_NULL`, `ARG_CONST_MAP_PTR`,
    /// `ARG_PTR_TO_BTF_ID_OR_NULL`, `ARG_PTR_TO_MAP_VALUE_OR_NULL`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_task_storage_get"
    )]
    safe fn bpf_task_storage_get(
        map: *const BpfMap,
        task: &kernel::TaskStruct,
        value: *mut u8,
        flags: u64,
    ) -> *mut u8;

    /// `void *bpf_map_lookup_percpu_elem(struct bpf_map *map, const void
    /// *key, u32 cpu)`: the kernel takes `map` and `key` the way
    /// [`bpf_map_lookup_elem`] takes them and answers null or the value of
    /// the CPU `cpu`.
    ///
    /// The kernel types the call through `bpf_map_lookup_percpu_elem_proto`
    /// (`RET_PTR_TO_MAP_VALUE_OR_NULL`, `ARG_CONST_MAP_PTR`,
    /// `ARG_PTR_TO_MAP_KEY`, `ARG_ANYTHING`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_map_lookup_percpu_elem"
    )]
    safe fn bpf_map_lookup_percpu_elem(
        map: *const BpfMap,
        key: *const u8,
        cpu: u64,
    ) -> *mut u8;

    /// `struct task_struct *bpf_task_from_pid(s32 pid)`: the kfunc
    /// (`KF_ACQUIRE | KF_RET_NULL`) answers null or a reference to the task
    /// of `pid`, which the program releases through [`bpf_task_release`].
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_task_from_pid"
    )]
    safe fn bpf_task_from_pid(
        pid: u64,
    ) -> Option<Referenced<'static, kernel::TaskStruct>>;

    /// `void *bpf_obj_new(u64 local_type_id__k)`: the kfunc (`KF_ACQUIRE |
    /// KF_RET_NULL`) takes the constant local BTF id of a program struct and
    /// answers null or a new object of it, an owning reference the program
    /// releases through [`bpf_obj_drop`] or hands to a graph or a kptr field
    /// on every path.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL |
    /// KF_IMPLICIT_ARGS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_obj_new"
    )]
    safe fn bpf_obj_new(local_type_id: u64) -> Option<Referenced<'static, u8>>;

    /// `void bpf_obj_drop(void *p__alloc)`: the kfunc (`KF_RELEASE`) takes
    /// the unmoved owning reference [`bpf_obj_new`] or
    /// [`bpf_refcount_acquire`] answers (`R1 expected for bpf_obj_drop()`)
    /// and frees the object once its last reference drops.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE | KF_IMPLICIT_ARGS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_obj_drop"
    )]
    safe fn bpf_obj_drop(p: Referenced<'static, u8>);

    /// `void *bpf_percpu_obj_new(u64 local_type_id__k)`: the kfunc
    /// (`KF_ACQUIRE | KF_RET_NULL`) takes the constant local BTF id of a
    /// program struct of scalars of at most 512 bytes and answers null or a
    /// new per-CPU object of it, which the program releases through
    /// [`bpf_percpu_obj_drop`] or hands to a `__percpu_kptr` field.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL |
    /// KF_IMPLICIT_ARGS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_percpu_obj_new"
    )]
    safe fn bpf_percpu_obj_new(
        local_type_id: u64,
    ) -> Option<Referenced<'static, u8>>;

    /// `void bpf_percpu_obj_drop(void *p__alloc)`: the kfunc (`KF_RELEASE`)
    /// takes the unmoved reference [`bpf_percpu_obj_new`] answers (`R1
    /// expected for bpf_percpu_obj_drop()`) and frees the object.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE | KF_IMPLICIT_ARGS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_percpu_obj_drop"
    )]
    safe fn bpf_percpu_obj_drop(p: Referenced<'static, u8>);

    /// `void *bpf_refcount_acquire(void *p__refcounted_kptr)`: the kfunc
    /// (`KF_ACQUIRE | KF_RET_NULL`) takes a non-null owning or non-owning
    /// reference to an object with a `struct bpf_refcount` field (`R1 is
    /// neither owning or non-owning ref`) and answers null or one more owning
    /// reference to it.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL | KF_RCU |
    /// KF_IMPLICIT_ARGS | KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_refcount_acquire"
    )]
    safe fn bpf_refcount_acquire(p: *mut u8)
    -> Option<Referenced<'static, u8>>;

    /// `void bpf_rcu_read_lock(void)`: the kfunc opens an RCU read region,
    /// inside which the kernel holds the RCU pointers the program loads.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_rcu_read_lock"
    )]
    safe fn bpf_rcu_read_lock();

    /// `void bpf_rcu_read_unlock(void)`: the kfunc closes the RCU read region
    /// [`bpf_rcu_read_lock`] opens and ends every RCU pointer the region
    /// holds.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_rcu_read_unlock"
    )]
    safe fn bpf_rcu_read_unlock();

    /// `struct bpf_rb_node *bpf_rbtree_root(struct bpf_rb_root *root)`:
    /// under the lock of `root`, the kfunc answers null or the root node, a
    /// non-owning reference (`rcu_ptr_or_null_ ... non_own_ref`).
    ///
    /// The kernel registers the kfunc with `KF_RET_NULL | KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_rbtree_root"
    )]
    safe fn bpf_rbtree_root(root: *mut u8) -> *mut u8;

    /// `struct bpf_rb_node *bpf_rbtree_left(struct bpf_rb_root *root, struct
    /// bpf_rb_node *node)`: under the lock of `root`, the kfunc answers null
    /// or the left child of `node`, a non-owning reference.
    ///
    /// The kernel registers the kfunc with `KF_RET_NULL | KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_rbtree_left"
    )]
    safe fn bpf_rbtree_left(root: *mut u8, node: *mut u8) -> *mut u8;

    /// `struct bpf_rb_node *bpf_rbtree_right(struct bpf_rb_root *root,
    /// struct bpf_rb_node *node)`: under the lock of `root`, the kfunc
    /// answers null or the right child of `node`, a non-owning reference.
    ///
    /// The kernel registers the kfunc with `KF_RET_NULL | KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_rbtree_right"
    )]
    safe fn bpf_rbtree_right(root: *mut u8, node: *mut u8) -> *mut u8;

    /// `int bpf_list_add(struct bpf_list_head *head, struct bpf_list_node
    /// *new, struct bpf_list_node *prev__nonown_allowed)`: under the lock of
    /// `head`, the kfunc links the owning `new` past `prev`, an owning or
    /// non-owning node of the list, and turns `new` into a non-owning
    /// reference; it answers 0 or `-EINVAL`.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS |
    /// KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_list_add"
    )]
    safe fn bpf_list_add(head: *mut u8, new: *mut u8, prev: *mut u8) -> u64;

    /// `bool bpf_list_is_first(struct bpf_list_head *head, struct
    /// bpf_list_node *node)`: under the lock of `head`, the kfunc answers
    /// whether the owning or non-owning `node` stands first.
    ///
    /// The kernel registers the kfunc with `KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_list_is_first"
    )]
    safe fn bpf_list_is_first(head: *mut u8, node: *mut u8) -> u64;

    /// `bool bpf_list_is_last(struct bpf_list_head *head, struct
    /// bpf_list_node *node)`: [`bpf_list_is_first`] on the last place.
    ///
    /// The kernel registers the kfunc with `KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_list_is_last"
    )]
    safe fn bpf_list_is_last(head: *mut u8, node: *mut u8) -> u64;

    /// `bool bpf_list_empty(struct bpf_list_head *head)`: under the lock of
    /// `head`, the kfunc answers whether the list stands empty.
    ///
    /// The kernel registers the kfunc with `KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_list_empty"
    )]
    safe fn bpf_list_empty(head: *mut u8) -> u64;

    /// `void bpf_ringbuf_discard_dynptr(struct bpf_dynptr *ptr, u64 flags)`:
    /// the kernel takes `ptr` as the initialized ring buffer dynptr of the
    /// frame [`bpf_ringbuf_reserve_dynptr`] answers (`ARG_PTR_TO_DYNPTR |
    /// DYNPTR_TYPE_RINGBUF | OBJ_RELEASE`, `Expected an initialized dynptr`,
    /// `CONST_PTR_TO_DYNPTR cannot be released`), releases its reference and
    /// ends the dynptr, every clone of it and every slice of them.
    ///
    /// The kernel types the call through `bpf_ringbuf_discard_dynptr_proto`
    /// (`RET_VOID`, `ARG_PTR_TO_DYNPTR | DYNPTR_TYPE_RINGBUF | OBJ_RELEASE`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_ringbuf_discard_dynptr"
    )]
    safe fn bpf_ringbuf_discard_dynptr(ptr: *mut u8, flags: u64);

    /// `long bpf_dynptr_read(void *dst, u32 len, const struct bpf_dynptr
    /// *src, u32 offset, u64 flags)`: the kernel takes `dst` as writable
    /// memory of `len` bytes (`ARG_PTR_TO_UNINIT_MEM`,
    /// `ARG_CONST_SIZE_OR_ZERO`) and `src` as an initialized dynptr at the
    /// start of its object, and copies `len` bytes of the dynptr at `offset`
    /// into `dst`.
    ///
    /// The kernel types the call through `bpf_dynptr_read_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE_OR_ZERO`,
    /// `ARG_PTR_TO_DYNPTR`, `ARG_ANYTHING`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_dynptr_read"
    )]
    safe fn bpf_dynptr_read(
        dst: *mut u8,
        len: u64,
        src: *const u8,
        offset: u64,
        flags: u64,
    ) -> u64;

    /// `int bpf_dynptr_from_skb_meta(struct __sk_buff *skb, u64 flags, struct
    /// bpf_dynptr *meta__uninit)`: the kfunc of the `tc` programs initializes
    /// the uninitialized 16-byte dynptr slot `meta` over the metadata of
    /// `skb`, whose slices every write to the packet or the metadata ends.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_dynptr_from_skb_meta"
    )]
    safe fn bpf_dynptr_from_skb_meta(
        skb: *const u8,
        flags: u64,
        meta: *mut u8,
    ) -> u64;

    /// `int bpf_dynptr_adjust(const struct bpf_dynptr *p, u64 start, u64
    /// end)`: the kfunc narrows the initialized dynptr `p` to its bytes
    /// `start` to `end`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_dynptr_adjust"
    )]
    safe fn bpf_dynptr_adjust(p: *mut u8, start: u64, end: u64) -> u64;

    /// `bool bpf_dynptr_is_null(const struct bpf_dynptr *p)`: the kfunc
    /// answers whether the initialized dynptr `p` is the null dynptr.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_dynptr_is_null"
    )]
    safe fn bpf_dynptr_is_null(p: *const u8) -> u64;

    /// `bool bpf_dynptr_is_rdonly(const struct bpf_dynptr *p)`: the kfunc
    /// answers whether the initialized dynptr `p` is read-only.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_dynptr_is_rdonly"
    )]
    safe fn bpf_dynptr_is_rdonly(p: *const u8) -> u64;

    /// `u64 bpf_dynptr_size(const struct bpf_dynptr *p)`: the kfunc answers
    /// the size of the initialized dynptr `p`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_dynptr_size"
    )]
    safe fn bpf_dynptr_size(p: *const u8) -> u64;

    /// `int bpf_dynptr_clone(const struct bpf_dynptr *p, struct bpf_dynptr
    /// *clone__uninit)`: the kfunc copies the initialized dynptr `p` into the
    /// uninitialized slot `clone`, which shares the reference of `p`; the
    /// kernel ends the clones and their slices with the dynptr.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_dynptr_clone"
    )]
    safe fn bpf_dynptr_clone(p: *const u8, clone: *mut u8) -> u64;

    /// `int bpf_verify_pkcs7_signature(struct bpf_dynptr *data_p, struct
    /// bpf_dynptr *sig_p, struct bpf_key *trusted_keyring)`: the sleepable
    /// kfunc takes `data_p` and `sig_p` as initialized dynptrs (a frame slot
    /// or a `CONST_PTR_TO_DYNPTR`) and `trusted_keyring` as a key reference.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_verify_pkcs7_signature"
    )]
    safe fn bpf_verify_pkcs7_signature(
        data_p: *const u8,
        sig_p: *const u8,
        trusted_keyring: &kernel::BpfKey,
    ) -> u64;

    /// `struct file *bpf_get_task_exe_file(struct task_struct *task)`: the
    /// kfunc (`KF_ACQUIRE | KF_RET_NULL`) answers null or a reference to the
    /// executable file of `task`, which the program releases through
    /// [`bpf_put_file`].
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_get_task_exe_file"
    )]
    safe fn bpf_get_task_exe_file(
        task: &kernel::TaskStruct,
    ) -> Option<Referenced<'static, kernel::File>>;

    /// `void bpf_put_file(struct file *file)`: the kfunc (`KF_RELEASE`)
    /// releases the file reference, which the kernel ends while a file
    /// dynptr over it stands (`Leaking reference`).
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_put_file"
    )]
    safe fn bpf_put_file(file: Referenced<'static, kernel::File>);

    /// `int bpf_dynptr_from_file(struct file *file, u32 flags, struct
    /// bpf_dynptr *ptr__uninit)`: the kfunc initializes the uninitialized
    /// slot `ptr` as a file dynptr over `file`, a reference the program
    /// releases through [`bpf_dynptr_file_discard`].
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_dynptr_from_file"
    )]
    safe fn bpf_dynptr_from_file(
        file: &kernel::File,
        flags: u64,
        ptr: *mut u8,
    ) -> u64;

    /// `int bpf_dynptr_file_discard(struct bpf_dynptr *dynptr)`: the kfunc
    /// takes `dynptr` as an initialized file dynptr (`Expected a dynptr of
    /// type file`) and releases it.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_dynptr_file_discard"
    )]
    safe fn bpf_dynptr_file_discard(dynptr: *mut u8) -> u64;

    /// `void bpf_qdisc_skb_drop(struct sk_buff *skb, struct bpf_sk_buff_ptr
    /// *to_free)`: the kfunc (`KF_RELEASE`) of the qdisc `struct_ops`
    /// programs releases the referenced `skb`, and the kernel ends every
    /// dynptr and slice over it.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_qdisc_skb_drop"
    )]
    safe fn bpf_qdisc_skb_drop(
        skb: Referenced<'static, kernel::SkBuff>,
        to_free: &kernel::BpfSkBuffPtr,
    );

    /// `void bpf_kfree_skb(struct sk_buff *skb)`: the kfunc (`KF_RELEASE`)
    /// frees the referenced `skb`.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfree_skb"
    )]
    safe fn bpf_kfree_skb(skb: Referenced<'static, kernel::SkBuff>);

    /// `int bpf_iter_bits_new(struct bpf_iter_bits *it, const u64
    /// *unsafe_ptr__ign, u32 nr_words)`: the kfunc takes `it` as an
    /// uninitialized 16-byte iterator slot of the frame and starts it over
    /// the set bits of the `nr_words` words it copies from `unsafe_ptr`
    /// (`-EINVAL` for a null pointer, `-EFAULT` where the copy faults, `-E2BIG`
    /// past 511 words, which it walks through the pointer); the kernel
    /// requires [`bpf_iter_bits_destroy`] on every path that leaves the slot.
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEW | KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_bits_new"
    )]
    safe fn bpf_iter_bits_new(
        it: *mut u8,
        unsafe_ptr: *const u8,
        nr_words: u64,
    ) -> u64;

    /// `int *bpf_iter_bits_next(struct bpf_iter_bits *it)`: the kfunc takes
    /// `it` as an initialized bits iterator (`expected an initialized
    /// iter_bits`) and answers a pointer to the index of the next set bit, or
    /// null past the last.
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEXT | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_bits_next"
    )]
    safe fn bpf_iter_bits_next(it: *mut u8) -> *const u8;

    /// `void bpf_iter_bits_destroy(struct bpf_iter_bits *it)`: the kfunc
    /// ends the initialized bits iterator `it`.
    ///
    /// The kernel registers the kfunc with `KF_ITER_DESTROY`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_bits_destroy"
    )]
    safe fn bpf_iter_bits_destroy(it: *mut u8);

    /// `int bpf_iter_task_vma_new(struct bpf_iter_task_vma *it, struct
    /// task_struct *task, u64 addr)`: the kfunc starts the uninitialized
    /// 8-byte slot `it` over the memory areas of the trusted `task` from
    /// `addr`.
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEW | KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_task_vma_new"
    )]
    safe fn bpf_iter_task_vma_new(
        it: *mut u8,
        task: &kernel::TaskStruct,
        addr: u64,
    ) -> u64;

    /// `struct vm_area_struct *bpf_iter_task_vma_next(struct
    /// bpf_iter_task_vma *it)`: the kfunc answers null or the next memory
    /// area, a trusted pointer while the iterator stands.
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEXT | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_task_vma_next"
    )]
    safe fn bpf_iter_task_vma_next(it: *mut u8) -> *mut u8;

    /// `void bpf_iter_task_vma_destroy(struct bpf_iter_task_vma *it)`: the
    /// kfunc ends the task memory area iterator `it`.
    ///
    /// The kernel registers the kfunc with `KF_ITER_DESTROY`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_task_vma_destroy"
    )]
    safe fn bpf_iter_task_vma_destroy(it: *mut u8);

    /// `int bpf_iter_task_new(struct bpf_iter_task *it, struct task_struct
    /// *task__nullable, unsigned int flags)`: inside an RCU read region
    /// (`kernel func bpf_iter_task_new requires RCU critical section
    /// protection`), the kfunc starts the uninitialized 24-byte slot `it`
    /// over the tasks `flags` selects (`BPF_TASK_ITER_ALL_PROCS` 0).
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEW | KF_RCU_PROTECTED`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_task_new"
    )]
    safe fn bpf_iter_task_new(
        it: *mut u8,
        task: *const kernel::TaskStruct,
        flags: u64,
    ) -> u64;

    /// `struct task_struct *bpf_iter_task_next(struct bpf_iter_task *it)`:
    /// inside the RCU read region the iterator started in (`expected an RCU
    /// CS when using bpf_iter_task_next`), the kfunc answers null or the next
    /// task, an RCU pointer.
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEXT | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_task_next"
    )]
    safe fn bpf_iter_task_next(it: *mut u8) -> *mut u8;

    /// `void bpf_iter_task_destroy(struct bpf_iter_task *it)`: the kfunc ends
    /// the task iterator `it`.
    ///
    /// The kernel registers the kfunc with `KF_ITER_DESTROY`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_task_destroy"
    )]
    safe fn bpf_iter_task_destroy(it: *mut u8);

    /// `int bpf_iter_css_new(struct bpf_iter_css *it, struct
    /// cgroup_subsys_state *start, unsigned int flags)`: inside an RCU read
    /// region, the kfunc starts the uninitialized 24-byte slot `it` over the
    /// cgroup states under `start` in the order `flags` names
    /// (`BPF_CGROUP_ITER_DESCENDANTS_POST` 3).
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEW | KF_RCU_PROTECTED`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_css_new"
    )]
    safe fn bpf_iter_css_new(it: *mut u8, start: *mut u8, flags: u64) -> u64;

    /// `struct cgroup_subsys_state *bpf_iter_css_next(struct bpf_iter_css
    /// *it)`: inside the RCU read region the iterator started in, the kfunc
    /// answers null or the next cgroup state.
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEXT | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_css_next"
    )]
    safe fn bpf_iter_css_next(it: *mut u8) -> *mut u8;

    /// `void bpf_iter_css_destroy(struct bpf_iter_css *it)`: the kfunc ends
    /// the cgroup state iterator `it`.
    ///
    /// The kernel registers the kfunc with `KF_ITER_DESTROY`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_css_destroy"
    )]
    safe fn bpf_iter_css_destroy(it: *mut u8);

    /// `int bpf_iter_css_task_new(struct bpf_iter_css_task *it, struct
    /// cgroup_subsys_state *css, unsigned int flags)`: in a `bpf_lsm`,
    /// `bpf_iter` or sleepable program alone, the kfunc starts the
    /// uninitialized 8-byte slot `it` over the tasks of `css`
    /// (`CSS_TASK_ITER_PROCS` 1).
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEW`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_css_task_new"
    )]
    safe fn bpf_iter_css_task_new(it: *mut u8, css: *mut u8, flags: u64)
    -> u64;

    /// `struct task_struct *bpf_iter_css_task_next(struct bpf_iter_css_task
    /// *it)`: the kfunc answers null or the next task of the cgroup state.
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEXT | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_css_task_next"
    )]
    safe fn bpf_iter_css_task_next(it: *mut u8) -> *mut u8;

    /// `void bpf_iter_css_task_destroy(struct bpf_iter_css_task *it)`: the
    /// kfunc ends the cgroup task iterator `it`.
    ///
    /// The kernel registers the kfunc with `KF_ITER_DESTROY`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_css_task_destroy"
    )]
    safe fn bpf_iter_css_task_destroy(it: *mut u8);

    /// `struct cgroup *bpf_cgroup_from_id(u64 cgid)`: the kfunc
    /// (`KF_ACQUIRE | KF_RET_NULL`) answers null or a reference to the
    /// cgroup of `cgid`, which the program releases through
    /// [`bpf_cgroup_release`].
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cgroup_from_id"
    )]
    safe fn bpf_cgroup_from_id(
        cgid: u64,
    ) -> Option<Referenced<'static, kernel::Cgroup>>;

    /// `void bpf_cgroup_release(struct cgroup *cgrp)`: the kfunc
    /// (`KF_RELEASE`) releases the cgroup reference.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cgroup_release"
    )]
    safe fn bpf_cgroup_release(cgrp: Referenced<'static, kernel::Cgroup>);

    /// `void bpf_kfunc_trusted_vma_test(struct vm_area_struct *ptr)`: the
    /// `bpf_testmod` kfunc takes `ptr` as a non-null trusted memory area
    /// (`KF_TRUSTED_ARGS`, `Possibly NULL pointer passed to trusted R1`).
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_trusted_vma_test"
    )]
    safe fn bpf_kfunc_trusted_vma_test(ptr: *mut u8);

    /// `void bpf_kfunc_rcu_task_test(struct task_struct *ptr)`: the
    /// `bpf_testmod` kfunc takes `ptr` as a non-null RCU task (`KF_RCU`).
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_rcu_task_test"
    )]
    safe fn bpf_kfunc_rcu_task_test(ptr: *mut u8);

    /// `struct task_struct *bpf_kfunc_ret_rcu_test(void)`: inside an RCU read
    /// region (`requires RCU critical section protection`), the
    /// `bpf_testmod` kfunc answers null or an RCU task (`rcu_ptr_or_null_`).
    ///
    /// The kernel registers the kfunc with `KF_RET_NULL | KF_RCU_PROTECTED`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_ret_rcu_test"
    )]
    safe fn bpf_kfunc_ret_rcu_test() -> *const kernel::TaskStruct;

    /// `int *bpf_kfunc_ret_rcu_test_nostruct(int rdonly_buf_size)`: inside an
    /// RCU read region, the `bpf_testmod` kfunc answers null or
    /// `rdonly_buf_size` bytes of read-only RCU memory
    /// (`rdonly_rcu_mem_or_null`).
    ///
    /// The kernel registers the kfunc with `KF_RET_NULL | KF_RCU_PROTECTED`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_ret_rcu_test_nostruct"
    )]
    safe fn bpf_kfunc_ret_rcu_test_nostruct(rdonly_buf_size: u64) -> *const u8;

    /// `int bpf_iter_testmod_seq_new(struct bpf_iter_testmod_seq *it, s64
    /// value, int cnt)`: the `bpf_testmod` kfunc starts the uninitialized
    /// 16-byte slot `it` over `cnt` copies of `value`.
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEW`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_testmod_seq_new"
    )]
    safe fn bpf_iter_testmod_seq_new(it: *mut u8, value: u64, cnt: u64) -> u64;

    /// `s64 *bpf_iter_testmod_seq_next(struct bpf_iter_testmod_seq *it)`:
    /// the kfunc answers null or a pointer to the next copy.
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEXT | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_testmod_seq_next"
    )]
    safe fn bpf_iter_testmod_seq_next(it: *mut u8) -> *const u8;

    /// `s64 bpf_iter_testmod_seq_value(int blah, struct bpf_iter_testmod_seq
    /// *it)`: the kfunc takes `it` as an initialized iterator (`expected an
    /// initialized iter_testmod_seq as R2`) and answers its value.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_testmod_seq_value"
    )]
    safe fn bpf_iter_testmod_seq_value(blah: u64, it: *mut u8) -> u64;

    /// `void bpf_iter_testmod_seq_destroy(struct bpf_iter_testmod_seq *it)`:
    /// the kfunc ends the iterator `it`.
    ///
    /// The kernel registers the kfunc with `KF_ITER_DESTROY`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_testmod_seq_destroy"
    )]
    safe fn bpf_iter_testmod_seq_destroy(it: *mut u8);

    /// A load of `size` bytes through an arena pointer: the probe load
    /// (`BPF_PROBE_MEM32`) the JIT turns it into, at the kernel mapping of
    /// the arena plus the low 32 bits of `address`, which answers the bytes
    /// zero-extended into the register, or zero where the arena holds no
    /// page there.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_arena_load"
    )]
    safe fn polyasm_assert_ebpf_arena_load(address: u64, size: u32) -> u64;

    /// A store of the low `size` bytes of `value` through an arena pointer:
    /// the probe store the JIT turns it into, at the kernel mapping of the
    /// arena plus the low 32 bits of `address`, which the arena drops where
    /// it holds no page there.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_arena_store"
    )]
    safe fn polyasm_assert_ebpf_arena_store(
        address: u64,
        size: u32,
        value: u64,
    );

    /// An exchange of `size` bytes through an arena pointer
    /// (`BPF_PROBE_ATOMIC`): the bytes at the kernel mapping of the arena
    /// plus the low 32 bits of `address` take the low `size` bytes of
    /// `value`, and the call answers the bytes it found, zero-extended, or
    /// zero where the arena holds no page there.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_arena_xchg"
    )]
    safe fn polyasm_assert_ebpf_arena_xchg(
        address: u64,
        size: u32,
        value: u64,
    ) -> u64;

    /// A compare-and-exchange of `size` bytes through an arena pointer
    /// (`BPF_PROBE_ATOMIC`): the bytes at the kernel mapping of the arena
    /// plus the low 32 bits of `address` take `new` where they hold
    /// `expected`, and the call answers the bytes it found, zero-extended,
    /// or zero where the arena holds no page there.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_arena_cmpxchg"
    )]
    safe fn polyasm_assert_ebpf_arena_cmpxchg(
        address: u64,
        size: u32,
        expected: u64,
        new: u64,
    ) -> u64;

    /// A fetching add of `size` bytes through an arena pointer
    /// (`BPF_PROBE_ATOMIC` of `BPF_ADD | BPF_FETCH`, which
    /// `__sync_fetch_and_add` and, with the negated operand,
    /// `__sync_fetch_and_sub` emit): the bytes at the kernel mapping of the
    /// arena plus the low 32 bits of `address` take their sum with the low
    /// `size` bytes of `value`, and the call answers the bytes it found,
    /// zero-extended, or zero where the arena holds no page there.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_arena_fetch_add"
    )]
    safe fn polyasm_assert_ebpf_arena_fetch_add(
        address: u64,
        size: u32,
        value: u64,
    ) -> u64;

    /// [`polyasm_assert_ebpf_arena_fetch_add`] of `BPF_AND`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_arena_fetch_and"
    )]
    safe fn polyasm_assert_ebpf_arena_fetch_and(
        address: u64,
        size: u32,
        value: u64,
    ) -> u64;

    /// [`polyasm_assert_ebpf_arena_fetch_add`] of `BPF_OR`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_arena_fetch_or"
    )]
    safe fn polyasm_assert_ebpf_arena_fetch_or(
        address: u64,
        size: u32,
        value: u64,
    ) -> u64;

    /// [`polyasm_assert_ebpf_arena_fetch_add`] of `BPF_XOR`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_arena_fetch_xor"
    )]
    safe fn polyasm_assert_ebpf_arena_fetch_xor(
        address: u64,
        size: u32,
        value: u64,
    ) -> u64;

    /// `void __arena *bpf_arena_alloc_pages(void *p__map, void __arena
    /// *addr__ign, u32 page_cnt, int node_id, u64 flags)`: the kernel takes
    /// `map` as a map the program addresses or a trusted `struct bpf_map`
    /// pointer (`expected pointer to STRUCT bpf_map`, `R1
    /// type=untrusted_ptr_bpf_map`), `addr` as an arena pointer or a scalar,
    /// and admits the call under a spin lock (`KF_SPINLOCK_SAFE`); the kfunc
    /// answers the arena address of `page_cnt` fresh pages of an arena map,
    /// placed at `addr` where `addr` is nonzero, or 0 where `map` holds no
    /// arena, `flags` is nonzero, `page_cnt` is 0 or the arena holds no such
    /// free range.
    ///
    /// The kernel registers the kfunc with `KF_ARENA_RET | KF_ARENA_ARG2 |
    /// KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_arena_alloc_pages"
    )]
    safe fn bpf_arena_alloc_pages(
        map: *const BpfMap,
        addr: u64,
        page_cnt: u64,
        node_id: u64,
        flags: u64,
    ) -> u64;

    /// `void bpf_arena_free_pages(void *p__map, void __arena *ptr__ign, u32
    /// page_cnt)`: the kernel takes `map` and `ptr` the way
    /// [`bpf_arena_alloc_pages`] takes them, and the kfunc frees or
    /// unreserves the `page_cnt` pages at `ptr`.
    ///
    /// The kernel registers the kfunc with `KF_ARENA_ARG2 | KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_arena_free_pages"
    )]
    safe fn bpf_arena_free_pages(map: *const BpfMap, ptr: u64, page_cnt: u64);

    /// `int bpf_arena_reserve_pages(void *p__map, void __arena *ptr__ign, u32
    /// page_cnt)`: the kernel takes `map` and `ptr` the way
    /// [`bpf_arena_alloc_pages`] takes them, and the kfunc reserves the
    /// `page_cnt` pages at `ptr`, answering 0, `-EBUSY` where a page of them
    /// stands allocated or reserved, and `-EINVAL` where they reach outside
    /// the arena or `map` holds no arena.
    ///
    /// The kernel registers the kfunc with `KF_ARENA_ARG2 | KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_arena_reserve_pages"
    )]
    safe fn bpf_arena_reserve_pages(
        map: *const BpfMap,
        ptr: u64,
        page_cnt: u64,
    ) -> u64;

    /// `u64 bpf_kfunc_arena_arg_test(u64 *val__arena)`: the kernel takes
    /// `val` as an arena pointer or a scalar (`is not a pointer to arena or
    /// scalar`) in a register (`arena pointer cannot be a stack argument`)
    /// of a program that addresses an arena (`arena pointer requires a
    /// program with an associated arena`), and hands the kfunc the kernel
    /// mapping of the arena plus the low 32 bits of `val`; the `bpf_testmod`
    /// kfunc answers the 8 bytes there and adds 1 to them.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_arena_arg_test"
    )]
    safe fn bpf_kfunc_arena_arg_test(val: u64) -> u64;

    /// `u64 bpf_kfunc_arena_cap_test(u64 *val__arena)`: the kernel takes
    /// `val` the way [`bpf_kfunc_arena_arg_test`] takes it, and the
    /// `bpf_testmod` kfunc answers the kernel address it receives.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_arena_cap_test"
    )]
    safe fn bpf_kfunc_arena_cap_test(val: u64) -> u64;

    /// `u64 bpf_kfunc_arena_cap_nullable_test(u64 *val__arena__nullable)`:
    /// the kernel takes `val` the way [`bpf_kfunc_arena_arg_test`] takes it
    /// and hands the kfunc null where the low 32 bits of `val` are zero; the
    /// `bpf_testmod` kfunc answers the kernel address it receives.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_arena_cap_nullable_test"
    )]
    safe fn bpf_kfunc_arena_cap_nullable_test(val: u64) -> u64;

    /// `u64 bpf_kfunc_arena_args5_test(u64 *a__arena, u64 *b__arena, u64
    /// *c__arena, u64 *d__arena, u64 *e__arena__nullable)`: the kernel takes
    /// each argument the way [`bpf_kfunc_arena_arg_test`] takes it, and the
    /// `bpf_testmod` kfunc answers the sum of the 8 bytes at each nonnull
    /// one.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_arena_args5_test"
    )]
    safe fn bpf_kfunc_arena_args5_test(
        a: u64,
        b: u64,
        c: u64,
        d: u64,
        e: u64,
    ) -> u64;

    /// `u64 bpf_kfunc_arena_mixed_test(u64 *a__arena, u64
    /// *b__arena__nullable)`: the kernel takes each argument the way
    /// [`bpf_kfunc_arena_arg_test`] takes it, and the `bpf_testmod` kfunc
    /// answers the sum of the 8 bytes at each nonnull one.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_arena_mixed_test"
    )]
    safe fn bpf_kfunc_arena_mixed_test(a: u64, b: u64) -> u64;

    /// `struct cgroup *bpf_cgroup_acquire(struct cgroup *cgrp)`: the kernel
    /// takes `cgrp` as a trusted or RCU cgroup pointer, nonnull (`Possibly
    /// NULL pointer passed to trusted R1`) and of the type the parameter
    /// names (`R1 is fp expected STRUCT cgroup`), in a program type that
    /// admits the kfunc (`calling kernel function bpf_cgroup_acquire is not
    /// allowed`), and the kfunc answers null or a reference the program
    /// releases through [`bpf_cgroup_release`] on every path (`Unreleased
    /// reference`).
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RCU | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cgroup_acquire"
    )]
    safe fn bpf_cgroup_acquire(
        cgrp: &kernel::Cgroup,
    ) -> Option<Referenced<'static, kernel::Cgroup>>;

    /// `struct cgroup *bpf_cgroup_ancestor(struct cgroup *cgrp, int
    /// level)`: the kernel takes `cgrp` the way [`bpf_cgroup_acquire`] takes
    /// it, and the kfunc answers null or a reference to the ancestor of
    /// `cgrp` at `level`, which the program releases.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RCU | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cgroup_ancestor"
    )]
    safe fn bpf_cgroup_ancestor(
        cgrp: &kernel::Cgroup,
        level: u64,
    ) -> Option<Referenced<'static, kernel::Cgroup>>;

    /// `int bpf_cgroup_read_xattr(struct cgroup *cgroup, const char
    /// *name__str, struct bpf_dynptr *value_p)`: the kernel takes `cgroup`
    /// as a trusted or RCU cgroup pointer, `name` as a constant string and
    /// `value_p` as an initialized dynptr, and the kfunc reads the extended
    /// attribute `name` of the cgroup into the dynptr.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cgroup_read_xattr"
    )]
    safe fn bpf_cgroup_read_xattr(
        cgroup: &kernel::Cgroup,
        name: *const u8,
        value_p: *mut u8,
    ) -> u64;

    /// `int bpf_sock_read_xattr(struct socket *sock, const char *name__str,
    /// struct bpf_dynptr *value_p)`: the kernel takes `sock` as a trusted
    /// socket pointer, `name` as a constant string and `value_p` as an
    /// initialized dynptr, and the kfunc reads the extended attribute `name`
    /// of the socket inode into the dynptr.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_sock_read_xattr"
    )]
    safe fn bpf_sock_read_xattr(
        sock: *mut u8,
        name: *const u8,
        value_p: *mut u8,
    ) -> u64;

    /// `struct task_struct *bpf_task_from_vpid(s32 vpid)`: the kfunc answers
    /// null or a reference to the task of `vpid` in the pid namespace of the
    /// current task, which the program releases through
    /// [`bpf_task_release`].
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_task_from_vpid"
    )]
    safe fn bpf_task_from_vpid(
        vpid: u64,
    ) -> Option<Referenced<'static, kernel::TaskStruct>>;

    /// `struct bpf_cpumask *bpf_cpumask_create(void)`: the kfunc answers
    /// null or a reference to a fresh empty cpumask, which the program
    /// releases through [`bpf_cpumask_release`] on every path or hands to a
    /// kptr field (`Unreleased reference`).
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_create"
    )]
    safe fn bpf_cpumask_create()
    -> Option<Referenced<'static, kernel::BpfCpumask>>;

    /// `void bpf_cpumask_release(struct bpf_cpumask *cpumask)`: the kernel
    /// takes `cpumask` as a nonnull (`NULL pointer passed to trusted R1`)
    /// reference the program holds, and the kfunc releases it.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_release"
    )]
    safe fn bpf_cpumask_release(
        cpumask: Referenced<'static, kernel::BpfCpumask>,
    );

    /// `struct bpf_cpumask *bpf_cpumask_acquire(struct bpf_cpumask
    /// *cpumask)`: the kernel takes `cpumask` as a nonnull referenced or
    /// trusted `struct bpf_cpumask` (`must be referenced`), and the kfunc
    /// answers a new reference to it.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_acquire"
    )]
    safe fn bpf_cpumask_acquire(
        cpumask: &kernel::BpfCpumask,
    ) -> Referenced<'static, kernel::BpfCpumask>;

    /// `void bpf_cpumask_set_cpu(u32 cpu, struct bpf_cpumask *cpumask)`: the
    /// kernel takes `cpumask` as a nonnull trusted `struct bpf_cpumask`
    /// (`R2 expected pointer to STRUCT bpf_cpumask`), and the kfunc sets the
    /// bit `cpu`.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_set_cpu"
    )]
    safe fn bpf_cpumask_set_cpu(cpu: u64, cpumask: &kernel::BpfCpumask);

    /// `bool bpf_cpumask_test_cpu(u32 cpu, const struct cpumask
    /// *cpumask)`: the kernel takes `cpumask` as a nonnull trusted or RCU
    /// cpumask (`NULL pointer passed to trusted R2`, `R2 must be a rcu
    /// pointer`), and the kfunc answers the bit `cpu`.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_test_cpu"
    )]
    safe fn bpf_cpumask_test_cpu(cpu: u64, cpumask: &kernel::Cpumask) -> u64;

    /// `bool bpf_cpumask_empty(const struct cpumask *cpumask)`: the kernel
    /// takes `cpumask` as a nonnull trusted cpumask (`NULL pointer passed to
    /// trusted R1`), and the kfunc answers whether no bit stands set.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_empty"
    )]
    safe fn bpf_cpumask_empty(cpumask: &kernel::Cpumask) -> u64;

    /// `int bpf_cpumask_populate(struct bpf_cpumask *cpumask, void *src,
    /// size_t src__sz)`: the kernel takes `cpumask` as a nonnull referenced
    /// `struct bpf_cpumask` held in a register (`type=scalar expected=fp`,
    /// `expected pointer to STRUCT bpf_cpumask but R1 has a pointer to
    /// STRUCT cpumask`) and `src` as `src__sz` bytes of readable memory
    /// (`leads to invalid memory access`), and the kfunc copies them into
    /// the mask.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_populate"
    )]
    safe fn bpf_cpumask_populate(
        cpumask: &kernel::BpfCpumask,
        src: *mut u8,
        src_sz: u64,
    ) -> u64;

    /// `int bpf_probe_read_kernel_dynptr(const struct bpf_dynptr *dptr, u64
    /// off, u64 size, const void *unsafe_ptr__ign)`: a kfunc of the loader
    /// that holds `CAP_PERFMON` (`is allowed only to CAP_PERFMON and
    /// CAP_SYS_ADMIN`), which probes `size` bytes of kernel memory into the
    /// dynptr at `off`.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_probe_read_kernel_dynptr"
    )]
    safe fn bpf_probe_read_kernel_dynptr(
        dptr: *const u8,
        off: u64,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> u64;

    /// `struct kmem_cache *bpf_get_kmem_cache(u64 addr)`: a kfunc of the
    /// loader that holds `CAP_PERFMON`, which answers null or the slab cache
    /// of the object at `addr`.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_get_kmem_cache"
    )]
    safe fn bpf_get_kmem_cache(addr: u64) -> *mut u8;

    /// `int bpf_stream_vprintk(int stream_id, const char *fmt__str, const
    /// void *args, u32 len__sz)`: a kfunc of the loader that holds
    /// `CAP_PERFMON`, which takes `fmt` as a constant string (`R2 doesn't
    /// point to a const string`) and `args` as nonnull (`Possibly NULL
    /// pointer passed`) memory of `len` bytes (`R3 type=scalar expected=`),
    /// and prints the format to the stream `stream_id` (`BPF_STDOUT` 1,
    /// `BPF_STDERR` 2), answering `-ENOSPC` where the stream is full.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS | KF_SPINLOCK_SAFE
    /// | KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_stream_vprintk"
    )]
    safe fn bpf_stream_vprintk(
        stream_id: u64,
        fmt: *const u8,
        args: *const u8,
        len: u64,
    ) -> u64;

    /// `int bpf_stream_print_stack(int stream_id)`: the kfunc prints the
    /// stack of the program to the stream `stream_id`, answering `-ENOENT`
    /// for a stream the kernel lacks.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS | KF_SPINLOCK_SAFE
    /// | KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_stream_print_stack"
    )]
    safe fn bpf_stream_print_stack(stream_id: u64) -> u64;

    /// `struct bpf_crypto_ctx *bpf_crypto_ctx_create(const struct
    /// bpf_crypto_params *params, u32 params__sz, int *err)`: the kfunc
    /// answers null, with the error in `err`, or a reference to a crypto
    /// context the program releases through [`bpf_crypto_ctx_release`] on
    /// every path (`Unreleased reference`).
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL |
    /// KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_crypto_ctx_create"
    )]
    safe fn bpf_crypto_ctx_create(
        params: *const u8,
        params_sz: u64,
        err: *mut i32,
    ) -> Option<Referenced<'static, kernel::BpfCryptoCtx>>;

    /// `struct bpf_crypto_ctx *bpf_crypto_ctx_acquire(struct bpf_crypto_ctx
    /// *ctx)`: the kfunc answers null or a new reference to the context,
    /// which the program releases.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RCU | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_crypto_ctx_acquire"
    )]
    safe fn bpf_crypto_ctx_acquire(
        ctx: &kernel::BpfCryptoCtx,
    ) -> Option<Referenced<'static, kernel::BpfCryptoCtx>>;

    /// `void bpf_crypto_ctx_release(struct bpf_crypto_ctx *ctx)`: the kfunc
    /// releases the reference `ctx`.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_crypto_ctx_release"
    )]
    safe fn bpf_crypto_ctx_release(
        ctx: Referenced<'static, kernel::BpfCryptoCtx>,
    );

    /// `int bpf_kfunc_implicit_arg(int a)`: the `bpf_testmod` kfunc, whose
    /// `struct bpf_prog_aux *aux` the kernel fills, answers `a`.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_implicit_arg"
    )]
    safe fn bpf_kfunc_implicit_arg(a: u64) -> u64;

    /// `int bpf_kfunc_implicit_arg_legacy(int a, int b)`: the `bpf_testmod`
    /// kfunc, whose `aux` the kernel fills, answers `a + b`.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_implicit_arg_legacy"
    )]
    safe fn bpf_kfunc_implicit_arg_legacy(a: u64, b: u64) -> u64;

    /// `int bpf_kfunc_implicit_arg_legacy_impl(int a, int b, struct
    /// bpf_prog_aux *aux)`: the `_impl` form the program spells with `NULL`
    /// for `aux`, which the kernel fills; the `bpf_testmod` kfunc answers `a
    /// + b`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_implicit_arg_legacy_impl"
    )]
    safe fn bpf_kfunc_implicit_arg_legacy_impl(
        a: u64,
        b: u64,
        aux: *mut u8,
    ) -> u64;

    /// `struct nf_conn *bpf_skb_ct_alloc(struct __sk_buff *skb_ctx, struct
    /// bpf_sock_tuple *bpf_tuple, u32 tuple__sz, struct bpf_ct_opts *opts,
    /// u32 opts__sz)`: the kernel takes `bpf_tuple` and `opts` as nonnull
    /// memory (`Possibly NULL pointer passed to trusted R2`), and the kfunc
    /// answers null or a reference to an allocated `struct nf_conn___init`,
    /// which the program inserts or releases.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_skb_ct_alloc"
    )]
    safe fn bpf_skb_ct_alloc(
        skb_ctx: *const u8,
        bpf_tuple: *mut u8,
        tuple_sz: u64,
        opts: *mut u8,
        opts_sz: u64,
    ) -> Option<Referenced<'static, kernel::NfConnInit>>;

    /// `struct nf_conn *bpf_skb_ct_lookup(struct __sk_buff *skb_ctx, struct
    /// bpf_sock_tuple *bpf_tuple, u32 tuple__sz, struct bpf_ct_opts *opts,
    /// u32 opts__sz)`: the kernel takes `bpf_tuple` and `opts` as nonnull
    /// memory (`Possibly NULL pointer passed to trusted R2`, `R4`), and the
    /// kfunc answers null or a reference to a `struct nf_conn` of the
    /// conntrack table, which the program releases through
    /// [`bpf_ct_release`].
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_skb_ct_lookup"
    )]
    safe fn bpf_skb_ct_lookup(
        skb_ctx: *const u8,
        bpf_tuple: *mut u8,
        tuple_sz: u64,
        opts: *mut u8,
        opts_sz: u64,
    ) -> Option<Referenced<'static, kernel::NfConn>>;

    /// `struct nf_conn *bpf_ct_insert_entry(struct nf_conn___init
    /// *nfct_i)`: the kernel takes `nfct_i` as a reference to an allocated
    /// `struct nf_conn___init` (`R1 expected pointer to STRUCT
    /// nf_conn___init`), which the kfunc inserts and releases, answering
    /// null or a reference to the inserted `struct nf_conn`.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL |
    /// KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_ct_insert_entry"
    )]
    safe fn bpf_ct_insert_entry(
        nfct_i: Referenced<'static, kernel::NfConnInit>,
    ) -> Option<Referenced<'static, kernel::NfConn>>;

    /// `struct nf_conn *bpf_xdp_ct_lookup(struct xdp_md *xdp_ctx, struct
    /// bpf_sock_tuple *bpf_tuple, u32 tuple__sz, struct bpf_ct_opts *opts,
    /// u32 opts__sz)`: the XDP form of [`bpf_skb_ct_lookup`], with the same
    /// terms.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_xdp_ct_lookup"
    )]
    safe fn bpf_xdp_ct_lookup(
        xdp_ctx: *const u8,
        bpf_tuple: *mut u8,
        tuple_sz: u64,
        opts: *mut u8,
        opts_sz: u64,
    ) -> Option<Referenced<'static, kernel::NfConn>>;

    /// `void bpf_ct_release(struct nf_conn *nfct)`: the kernel takes `nfct`
    /// as a reference to a `struct nf_conn` (`R1 expected pointer to STRUCT
    /// nf_conn`), which the kfunc releases.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_ct_release"
    )]
    safe fn bpf_ct_release(nfct: Referenced<'static, kernel::NfConn>);

    /// `int bpf_strcmp(const char *s1__ign, const char *s2__ign)`: the
    /// kfunc compares the two strings through probe loads, answering 0, 1
    /// or -1, or a negative error where a load faults or a string reaches
    /// past `XATTR_SIZE_MAX` bytes.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_strcmp"
    )]
    safe fn bpf_strcmp(s1: *const u8, s2: *const u8) -> u64;

    /// `int bpf_strcasecmp(const char *s1__ign, const char *s2__ign)`: the
    /// form of [`bpf_strcmp`] that compares letters regardless of case.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_strcasecmp"
    )]
    safe fn bpf_strcasecmp(s1: *const u8, s2: *const u8) -> u64;

    /// `int bpf_strncasecmp(const char *s1__ign, const char *s2__ign,
    /// size_t len)`: the form of [`bpf_strcasecmp`] that compares the first
    /// `len` bytes alone.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_strncasecmp"
    )]
    safe fn bpf_strncasecmp(s1: *const u8, s2: *const u8, len: u64) -> u64;

    /// `int bpf_strchr(const char *s__ign, char c)`: the index of the first
    /// `c` in `s`, `-ENOENT` where `s` holds none.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_strchr"
    )]
    safe fn bpf_strchr(s: *const u8, c: u64) -> u64;

    /// `int bpf_strchrnul(const char *s__ign, char c)`: the index of the
    /// first `c` in `s`, or of its terminating zero.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_strchrnul"
    )]
    safe fn bpf_strchrnul(s: *const u8, c: u64) -> u64;

    /// `int bpf_strnchr(const char *s__ign, size_t count, char c)`: the
    /// index of the first `c` in the first `count` bytes of `s`, `-ENOENT`
    /// where they hold none.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_strnchr"
    )]
    safe fn bpf_strnchr(s: *const u8, count: u64, c: u64) -> u64;

    /// `int bpf_strrchr(const char *s__ign, int c)`: the index of the last
    /// `c` in `s`, `-ENOENT` where `s` holds none.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_strrchr"
    )]
    safe fn bpf_strrchr(s: *const u8, c: u64) -> u64;

    /// `int bpf_strlen(const char *s__ign)`: the length of `s`.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_strlen"
    )]
    safe fn bpf_strlen(s: *const u8) -> u64;

    /// `int bpf_strnlen(const char *s__ign, size_t count)`: the length of
    /// `s`, at most `count`.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_strnlen"
    )]
    safe fn bpf_strnlen(s: *const u8, count: u64) -> u64;

    /// `int bpf_strspn(const char *s__ign, const char *accept__ign)`: the
    /// length of the prefix of `s` made of bytes of `accept`.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_strspn"
    )]
    safe fn bpf_strspn(s: *const u8, accept: *const u8) -> u64;

    /// `int bpf_strcspn(const char *s__ign, const char *reject__ign)`: the
    /// length of the prefix of `s` made of bytes outside `reject`.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_strcspn"
    )]
    safe fn bpf_strcspn(s: *const u8, reject: *const u8) -> u64;

    /// `int bpf_strstr(const char *s1__ign, const char *s2__ign)`: the index
    /// of the first `s2` in `s1`, `-ENOENT` where `s1` holds none.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_strstr"
    )]
    safe fn bpf_strstr(s1: *const u8, s2: *const u8) -> u64;

    /// `int bpf_strcasestr(const char *s1__ign, const char *s2__ign)`: the
    /// form of [`bpf_strstr`] that compares letters regardless of case.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_strcasestr"
    )]
    safe fn bpf_strcasestr(s1: *const u8, s2: *const u8) -> u64;

    /// `int bpf_strnstr(const char *s1__ign, const char *s2__ign, size_t
    /// len)`: the index of the first `s2` in the first `len` bytes of `s1`,
    /// `-ENOENT` where they hold none.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_strnstr"
    )]
    safe fn bpf_strnstr(s1: *const u8, s2: *const u8, len: u64) -> u64;

    /// `int bpf_strncasestr(const char *s1__ign, const char *s2__ign, size_t
    /// len)`: the form of [`bpf_strnstr`] that compares letters regardless
    /// of case.
    ///
    /// The kernel registers the kfunc with `KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_strncasestr"
    )]
    safe fn bpf_strncasestr(s1: *const u8, s2: *const u8, len: u64) -> u64;

    /// `struct bpf_ws_lock *bpf_wakeup_sources_read_lock(void)`: the kfunc
    /// answers a reference to the read lock of the wakeup sources (the SRCU
    /// index plus 1, `drivers/base/power/wakeup.c:1187`, which the kernel
    /// holds non-null without `KF_RET_NULL`), the opaque
    /// [`kernel::BpfWsLock`] the program loads nothing from (`access beyond
    /// struct`) and releases through [`bpf_wakeup_sources_read_unlock`] on
    /// every path (`BPF_EXIT instruction in main prog would lead to
    /// reference leak`).
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_wakeup_sources_read_lock"
    )]
    safe fn bpf_wakeup_sources_read_lock()
    -> Referenced<'static, kernel::BpfWsLock>;

    /// `void bpf_wakeup_sources_read_unlock(struct bpf_ws_lock *lock)`: the
    /// kernel takes `lock` as a nonnull reference from
    /// [`bpf_wakeup_sources_read_lock`] (`Possibly NULL pointer passed to
    /// trusted`, `expects referenced PTR_TO_BTF_ID passed to R1`).
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_wakeup_sources_read_unlock"
    )]
    safe fn bpf_wakeup_sources_read_unlock(
        lock: Referenced<'static, kernel::BpfWsLock>,
    );

    /// `void *bpf_wakeup_sources_get_head(void)`: the kfunc answers the
    /// address of the list head of the wakeup sources as a scalar the
    /// program reads through probe loads alone (`R0 invalid mem access
    /// 'scalar'`).
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_wakeup_sources_get_head"
    )]
    safe fn bpf_wakeup_sources_get_head() -> u64;

    /// `u32 bpf_cpumask_first_zero(const struct cpumask *cpumask)`: the
    /// kernel takes `cpumask` as a nonnull trusted cpumask, and the kfunc
    /// answers the index of its first clear bit.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_first_zero"
    )]
    safe fn bpf_cpumask_first_zero(cpumask: &kernel::Cpumask) -> u64;

    /// `u32 bpf_cpumask_first(const struct cpumask *cpumask)`: the kernel
    /// takes `cpumask` as a nonnull trusted cpumask, and the kfunc answers
    /// the index of its first set bit, or a number at or past `nr_cpu_ids`.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_first"
    )]
    safe fn bpf_cpumask_first(cpumask: &kernel::Cpumask) -> u64;

    /// `u32 bpf_cpumask_first_and(const struct cpumask *src1, const struct
    /// cpumask *src2)`: the kernel takes both as nonnull trusted cpumasks,
    /// and the kfunc answers the first bit set in both.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_first_and"
    )]
    safe fn bpf_cpumask_first_and(
        src1: &kernel::Cpumask,
        src2: &kernel::Cpumask,
    ) -> u64;

    /// `void bpf_cpumask_clear_cpu(u32 cpu, struct bpf_cpumask *cpumask)`:
    /// the kernel takes `cpumask` the way [`bpf_cpumask_set_cpu`] takes it,
    /// and the kfunc clears the bit `cpu`.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_clear_cpu"
    )]
    safe fn bpf_cpumask_clear_cpu(cpu: u64, cpumask: &kernel::BpfCpumask);

    /// `bool bpf_cpumask_test_and_set_cpu(u32 cpu, struct bpf_cpumask
    /// *cpumask)`: the kfunc sets the bit `cpu` of the trusted mask and
    /// answers its previous value.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_test_and_set_cpu"
    )]
    safe fn bpf_cpumask_test_and_set_cpu(
        cpu: u64,
        cpumask: &kernel::BpfCpumask,
    ) -> u64;

    /// `bool bpf_cpumask_test_and_clear_cpu(u32 cpu, struct bpf_cpumask
    /// *cpumask)`: the kfunc clears the bit `cpu` of the trusted mask and
    /// answers its previous value.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_test_and_clear_cpu"
    )]
    safe fn bpf_cpumask_test_and_clear_cpu(
        cpu: u64,
        cpumask: &kernel::BpfCpumask,
    ) -> u64;

    /// `void bpf_cpumask_setall(struct bpf_cpumask *cpumask)`: the kfunc
    /// sets every bit of the trusted mask.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_setall"
    )]
    safe fn bpf_cpumask_setall(cpumask: &kernel::BpfCpumask);

    /// `void bpf_cpumask_clear(struct bpf_cpumask *cpumask)`: the kfunc
    /// clears every bit of the trusted mask.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_clear"
    )]
    safe fn bpf_cpumask_clear(cpumask: &kernel::BpfCpumask);

    /// `bool bpf_cpumask_and(struct bpf_cpumask *cpumask, const struct
    /// cpumask *src1, const struct cpumask *src2)`: the kfunc stores the
    /// intersection of the trusted masks into `cpumask` and answers whether
    /// it holds a bit.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_and"
    )]
    safe fn bpf_cpumask_and(
        cpumask: &kernel::BpfCpumask,
        src1: &kernel::Cpumask,
        src2: &kernel::Cpumask,
    ) -> u64;

    /// `void bpf_cpumask_or(struct bpf_cpumask *cpumask, const struct cpumask
    /// *src1, const struct cpumask *src2)`: the kfunc stores the union of the
    /// trusted masks into `cpumask`.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_or"
    )]
    safe fn bpf_cpumask_or(
        cpumask: &kernel::BpfCpumask,
        src1: &kernel::Cpumask,
        src2: &kernel::Cpumask,
    );

    /// `void bpf_cpumask_xor(struct bpf_cpumask *cpumask, const struct
    /// cpumask *src1, const struct cpumask *src2)`: the kfunc stores the
    /// symmetric difference of the trusted masks into `cpumask`.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_xor"
    )]
    safe fn bpf_cpumask_xor(
        cpumask: &kernel::BpfCpumask,
        src1: &kernel::Cpumask,
        src2: &kernel::Cpumask,
    );

    /// `bool bpf_cpumask_equal(const struct cpumask *src1, const struct
    /// cpumask *src2)`: the kfunc answers whether the trusted masks match.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_equal"
    )]
    safe fn bpf_cpumask_equal(
        src1: &kernel::Cpumask,
        src2: &kernel::Cpumask,
    ) -> u64;

    /// `bool bpf_cpumask_intersects(const struct cpumask *src1, const struct
    /// cpumask *src2)`: the kfunc answers whether the trusted masks share a
    /// bit.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_intersects"
    )]
    safe fn bpf_cpumask_intersects(
        src1: &kernel::Cpumask,
        src2: &kernel::Cpumask,
    ) -> u64;

    /// `bool bpf_cpumask_subset(const struct cpumask *src1, const struct
    /// cpumask *src2)`: the kfunc answers whether every bit of `src1` stands
    /// set in `src2`.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_subset"
    )]
    safe fn bpf_cpumask_subset(
        src1: &kernel::Cpumask,
        src2: &kernel::Cpumask,
    ) -> u64;

    /// `bool bpf_cpumask_full(const struct cpumask *cpumask)`: the kfunc
    /// answers whether every bit of the trusted mask stands set.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_full"
    )]
    safe fn bpf_cpumask_full(cpumask: &kernel::Cpumask) -> u64;

    /// `void bpf_cpumask_copy(struct bpf_cpumask *dst, const struct cpumask
    /// *src)`: the kfunc copies the trusted mask `src` into `dst`.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_copy"
    )]
    safe fn bpf_cpumask_copy(dst: &kernel::BpfCpumask, src: &kernel::Cpumask);

    /// `u32 bpf_cpumask_any_distribute(const struct cpumask *src)`: the kfunc
    /// answers a set bit of the trusted mask, or a number at or past
    /// `nr_cpu_ids`.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_any_distribute"
    )]
    safe fn bpf_cpumask_any_distribute(src: &kernel::Cpumask) -> u64;

    /// `u32 bpf_cpumask_any_and_distribute(const struct cpumask *src1, const
    /// struct cpumask *src2)`: the kfunc answers a bit set in both trusted
    /// masks, or a number at or past `nr_cpu_ids`.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_any_and_distribute"
    )]
    safe fn bpf_cpumask_any_and_distribute(
        src1: &kernel::Cpumask,
        src2: &kernel::Cpumask,
    ) -> u64;

    /// `u32 bpf_cpumask_weight(const struct cpumask *cpumask)`: the kfunc
    /// answers the count of set bits of the trusted mask.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_cpumask_weight"
    )]
    safe fn bpf_cpumask_weight(cpumask: &kernel::Cpumask) -> u64;

    /// `struct prog_test_member *bpf_kfunc_get_default_trusted_ptr_test(void)`:
    /// the `bpf_testmod` kfunc answers a trusted pointer (`PTR_TO_BTF_ID |
    /// PTR_TRUSTED`) to a static object.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_get_default_trusted_ptr_test"
    )]
    safe fn bpf_kfunc_get_default_trusted_ptr_test() -> *mut u8;

    /// `void bpf_kfunc_put_default_trusted_ptr_test(struct prog_test_member
    /// *trusted_ptr)`: the `bpf_testmod` kfunc takes `trusted_ptr` as a
    /// trusted pointer.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_put_default_trusted_ptr_test"
    )]
    safe fn bpf_kfunc_put_default_trusted_ptr_test(trusted_ptr: *mut u8);

    /// `int bpf_path_d_path(const struct path *path, char *buf, size_t
    /// buf__sz)`: a kfunc of the `lsm` programs (`calling kernel function
    /// bpf_path_d_path is not allowed`), which takes `path` as a nonnull
    /// trusted `struct path` (`Possibly NULL pointer passed to trusted R1`,
    /// `dereference of modified untrusted_ptr_`, `R1 expected pointer to
    /// STRUCT path`) and `buf` as `buf__sz` bytes of writable memory
    /// (`invalid access to map value, value_size=4096 off=0 size=8192`), and
    /// writes the path into `buf`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_path_d_path"
    )]
    safe fn bpf_path_d_path(path: *const u8, buf: *mut u8, buf_sz: u64) -> u64;

    /// `long bpf_d_path(const struct path *path, char *buf, u32 sz)`: a
    /// helper of the tracing programs attached to the functions of its
    /// allowlist (`helper call is not allowed in probe`), which takes `path`
    /// as a trusted `struct path` and `buf` as `sz` bytes of writable
    /// memory, and writes the path into `buf`.
    ///
    /// The kernel types the call through `bpf_d_path_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_BTF_ID`, `ARG_PTR_TO_MEM | MEM_WRITE`,
    /// `ARG_MEM_SIZE_OR_ZERO`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_d_path"
    )]
    safe fn bpf_d_path(path: *const u8, buf: *mut u8, sz: u64) -> u64;

    /// `long bpf_sys_bpf(u32 cmd, union bpf_attr *attr, u32 attr_size)`: a
    /// sleepable helper of the `syscall` programs (`sleepable helper
    /// bpf_sys_bpf in non-sleepable prog`), which runs the `bpf` command
    /// `cmd` (`BPF_MAP_FREEZE` 22) on `attr_size` bytes at `attr`.
    ///
    /// The kernel types the call through `bpf_sys_bpf_proto` (`RET_INTEGER`,
    /// `ARG_ANYTHING`, `ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sys_bpf"
    )]
    safe fn bpf_sys_bpf(cmd: u64, attr: *mut u8, attr_size: u64) -> u64;

    /// `long bpf_sys_close(u32 fd)`: a sleepable helper of the `syscall`
    /// programs, which closes `fd`.
    ///
    /// The kernel types the call through `bpf_sys_close_proto` (`RET_INTEGER`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sys_close"
    )]
    safe fn bpf_sys_close(fd: u64) -> u64;

    /// `long bpf_btf_find_by_name_kind(char *name, int name_sz, u32 kind,
    /// int flags)`: a sleepable helper of the `syscall` programs, which
    /// answers the BTF id of the type `name` of kind `kind`
    /// (`BTF_KIND_STRUCT` 4).
    ///
    /// The kernel types the call through `bpf_btf_find_by_name_kind_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE`,
    /// `ARG_ANYTHING`, `ARG_ANYTHING`): the answer first, then the arguments in
    /// order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_btf_find_by_name_kind"
    )]
    safe fn bpf_btf_find_by_name_kind(
        name: *const u8,
        name_sz: u64,
        kind: u64,
        flags: u64,
    ) -> u64;

    /// `int bpf_wq_init(struct bpf_wq *wq, void *p__map, unsigned int
    /// flags)`: the kernel takes `wq` as the `struct bpf_wq` field of a map
    /// value at a constant offset (`R1 doesn't have constant offset. bpf_wq
    /// has to be at the constant offset`) and `map` as the map that holds
    /// that value (`pointer in R2 isn't map pointer`, `workqueue pointer in
    /// R1 map_uid=0 doesn't match map pointer in R2 map_uid=0`), and the
    /// kfunc initializes the workqueue.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_wq_init"
    )]
    safe fn bpf_wq_init(wq: *mut u8, map: *const BpfMap, flags: u64) -> u64;

    /// `int bpf_wq_set_callback(struct bpf_wq *wq, int (callback_fn)(void
    /// *map, int *key, void *value), unsigned int flags)`: the kernel takes
    /// `wq` as the start of a `struct bpf_wq` field of a map value (`R1
    /// doesn't point to a map value`, `off 1 doesn't point to 'struct
    /// bpf_wq' that is at 0`), and the kfunc arms `callback_fn`, which the
    /// kernel checks as a sleepable function.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_wq_set_callback"
    )]
    safe fn bpf_wq_set_callback(
        wq: *mut u8,
        callback_fn: extern "C" fn(*const BpfMap, *mut i32, *mut u8) -> i32,
        flags: u64,
    ) -> u64;

    /// `int bpf_task_work_schedule_resume(struct task_struct *task, struct
    /// bpf_task_work *tw, void *map__map, bpf_task_work_callback_t
    /// callback)`: the kernel takes `tw` as the nonnull `struct
    /// bpf_task_work` field of a map value (`R2 doesn't point to a map
    /// value`, `Possibly NULL pointer passed to trusted R2`) and `map` as
    /// the nonnull map that holds it (`doesn't match map pointer in R3`,
    /// `Possibly NULL pointer passed to trusted R3`), and the kfunc runs
    /// `callback`, which the kernel checks as a sleepable function, when
    /// `task` returns to user space.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_task_work_schedule_resume"
    )]
    safe fn bpf_task_work_schedule_resume(
        task: &kernel::TaskStruct,
        tw: *mut u8,
        map: *const BpfMap,
        callback: extern "C" fn(*const BpfMap, *mut u8, *mut u8) -> i32,
    ) -> u64;

    /// `void bpf_kfunc_common_test(void)`: the `bpf_testmod` kfunc of every
    /// program type, which does nothing.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_common_test"
    )]
    safe fn bpf_kfunc_common_test();

    /// `void bpf_kfunc_call_test_sleepable(void)`: the sleepable
    /// `bpf_testmod` kfunc, which does nothing.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_sleepable"
    )]
    safe fn bpf_kfunc_call_test_sleepable();

    /// `void bpf_kfunc_st_ops_inc10(struct st_ops_args *args)`: the
    /// `bpf_testmod` kfunc adds 10 to `a`, the 8 bytes at 0 of `args`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_st_ops_inc10"
    )]
    safe fn bpf_kfunc_st_ops_inc10(args: *mut u8);

    /// `int bpf_kfunc_st_ops_test_prologue(struct st_ops_args *args)`: the
    /// `bpf_testmod` kfunc runs the `test_prologue` operator of the attached
    /// `struct bpf_testmod_st_ops` on `args` and answers its return value.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_st_ops_test_prologue"
    )]
    safe fn bpf_kfunc_st_ops_test_prologue(args: *mut u8) -> u64;

    /// `int bpf_kfunc_st_ops_test_epilogue(struct st_ops_args *args)`: the
    /// `bpf_testmod` kfunc runs the `test_epilogue` operator on `args` and
    /// answers its return value.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_st_ops_test_epilogue"
    )]
    safe fn bpf_kfunc_st_ops_test_epilogue(args: *mut u8) -> u64;

    /// `int bpf_kfunc_st_ops_test_pro_epilogue(struct st_ops_args *args)`:
    /// the `bpf_testmod` kfunc runs the `test_pro_epilogue` operator on
    /// `args` and answers its return value.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_st_ops_test_pro_epilogue"
    )]
    safe fn bpf_kfunc_st_ops_test_pro_epilogue(args: *mut u8) -> u64;

    /// `u64 bpf_ktime_get_ns(void)`: the helper answers the monotonic clock
    /// in nanoseconds, an unknown number.
    ///
    /// The kernel types the call through `bpf_ktime_get_ns_proto`
    /// (`RET_INTEGER`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_ktime_get_ns"
    )]
    safe fn bpf_ktime_get_ns() -> u64;

    /// `long bpf_probe_read_kernel_str(void *dst, u32 size, const void
    /// *unsafe_ptr)`: the kernel takes `dst` as `size` bytes of writable
    /// memory, and the helper copies the string at `unsafe_ptr` into it,
    /// answering its length or a negative error.
    ///
    /// The kernel bounds the answer past the call (`do_refine_retval_range`,
    /// `kernel/bpf/verifier.c:10468-10475`): `r0` holds a signed value in
    /// `[-MAX_ERRNO, msize_max_value]` on its 64 bits and on its low 32 bits,
    /// `MAX_ERRNO` 4095 and `msize_max_value` the unsigned maximum of the
    /// `size` register at the call (`check_mem_size_reg`, `verifier.c:7137`).
    ///
    /// The kernel types the call through `bpf_probe_read_kernel_str_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE_OR_ZERO`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_probe_read_kernel_str"
    )]
    safe fn bpf_probe_read_kernel_str(
        dst: *mut u8,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> u64;

    /// `void *bpf_per_cpu_ptr(const void *percpu_ptr, u32 cpu)`: the kernel
    /// takes `percpu_ptr` as a per-CPU pointer (`ARG_PTR_TO_PERCPU_BTF_ID`,
    /// a `__percpu` field or a `.percpu` global) and answers null or the
    /// copy of `cpu` (`RET_PTR_TO_MEM_OR_BTF_ID | PTR_MAYBE_NULL`), which the
    /// program reads after its null check.
    ///
    /// The kernel types the call through `bpf_per_cpu_ptr_proto`
    /// (`RET_PTR_TO_MEM_OR_BTF_ID | PTR_MAYBE_NULL | MEM_RDONLY`,
    /// `ARG_PTR_TO_PERCPU_BTF_ID`, `ARG_ANYTHING`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_per_cpu_ptr"
    )]
    safe fn bpf_per_cpu_ptr(percpu_ptr: *const u8, cpu: u64) -> *mut u8;

    /// `void bpf_kfunc_trigger_ctx_check(void)`: the `bpf_testmod` kfunc,
    /// registered without `KF_SPINLOCK_SAFE`, which the kernel ends inside a
    /// region of `bpf_spin_lock` (`function calls are not allowed while
    /// holding a lock`).
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_trigger_ctx_check"
    )]
    safe fn bpf_kfunc_trigger_ctx_check();

    /// `void bpf_testmod_test_mod_kfunc(int i)`: the `bpf_testmod` kfunc
    /// registered with `KF_SPINLOCK_SAFE`, which the kernel admits inside a
    /// region of `bpf_spin_lock`.
    ///
    /// The kernel registers the kfunc with `KF_SPINLOCK_SAFE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_testmod_test_mod_kfunc"
    )]
    safe fn bpf_testmod_test_mod_kfunc(i: u64);

    /// `int *bpf_kfunc_call_test_get_rdwr_mem(struct prog_test_ref_kfunc *p,
    /// const int rdwr_buf_size)`: the kfunc (`KF_RET_NULL`) takes `p` as the
    /// reference [`bpf_kfunc_call_test_acquire`] answers and `rdwr_buf_size`
    /// as a known constant (`is not a const`) of at most `U32_MAX`
    /// (`allocation size exceeds u32 max`), and answers null or writable
    /// memory of `rdwr_buf_size` bytes inside the object, which the release
    /// of `p` ends.
    ///
    /// The kernel registers the kfunc with `KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_get_rdwr_mem"
    )]
    safe fn bpf_kfunc_call_test_get_rdwr_mem(
        p: &kernel::ProgTestRefKfunc,
        rdwr_buf_size: u64,
    ) -> *mut i32;

    /// `int *bpf_kfunc_call_test_get_rdonly_mem(struct prog_test_ref_kfunc
    /// *p, const int rdonly_buf_size)`: [`bpf_kfunc_call_test_get_rdwr_mem`]
    /// answering read-only memory (`R0 cannot write into rdonly_mem`).
    ///
    /// The kernel registers the kfunc with `KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_get_rdonly_mem"
    )]
    safe fn bpf_kfunc_call_test_get_rdonly_mem(
        p: &kernel::ProgTestRefKfunc,
        rdonly_buf_size: u64,
    ) -> *mut i32;

    /// `int *bpf_kfunc_call_test_acq_rdonly_mem(struct prog_test_ref_kfunc
    /// *p, const int rdonly_buf_size)`: an acquiring kfunc (`KF_ACQUIRE |
    /// KF_RET_NULL`) whose answer is memory, which the kernel ends at the
    /// call (`acquire kernel function does not return PTR_TO_BTF_ID`).
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_acq_rdonly_mem"
    )]
    safe fn bpf_kfunc_call_test_acq_rdonly_mem(
        p: &kernel::ProgTestRefKfunc,
        rdonly_buf_size: u64,
    ) -> Option<Referenced<'static, i32>>;

    /// `__u64 bpf_kfunc_call_test1(struct sock *sk, __u32 a, __u64 b, __u32
    /// c, __u64 d)`: the `bpf_testmod` kfunc takes `sk` as a socket and
    /// answers `a + b + c + d`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test1"
    )]
    safe fn bpf_kfunc_call_test1(
        sk: *const u8,
        a: u64,
        b: u64,
        c: u64,
        d: u64,
    ) -> u64;

    /// `int bpf_kfunc_call_test2(struct sock *sk, __u32 a, __u32 b)`: the
    /// `bpf_testmod` kfunc takes `sk` as a socket and answers `a + b`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test2"
    )]
    safe fn bpf_kfunc_call_test2(sk: *const u8, a: u64, b: u64) -> u64;

    /// `struct sock *bpf_kfunc_call_test3(struct sock *sk)`: the
    /// `bpf_testmod` kfunc takes `sk` as a socket and answers it as a
    /// non-null pointer to `struct sock`, whose loads the kernel translates
    /// to probe loads.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test3"
    )]
    safe fn bpf_kfunc_call_test3(sk: *const u8) -> *const u8;

    /// `int bpf_kfunc_call_test5(__u8 a, __u16 b, __u32 c)`: the
    /// `bpf_testmod` kfunc reads each argument per its BTF type and answers
    /// 0 where `a`, `b` and `c` match the bits the caller zero-extends.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test5"
    )]
    safe fn bpf_kfunc_call_test5(a: u64, b: u64, c: u64) -> u64;

    /// `void bpf_kfunc_call_test_pass1(struct prog_test_pass1 *p)`: the
    /// `bpf_testmod` kfunc takes `p` as the 16 bytes of `struct
    /// prog_test_pass1`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_pass1"
    )]
    safe fn bpf_kfunc_call_test_pass1(p: *mut u8);

    /// `void bpf_kfunc_call_test_pass2(struct prog_test_pass2 *p)`: the
    /// `bpf_testmod` kfunc takes `p` as the 88 bytes of `struct
    /// prog_test_pass2`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_pass2"
    )]
    safe fn bpf_kfunc_call_test_pass2(p: *mut u8);

    /// `void bpf_kfunc_call_test_mem_len_fail2(__u64 *mem, int len)`: the
    /// `bpf_testmod` kfunc takes `mem` as 8 bytes and `len` as a scalar, the
    /// parameter name carrying no `__sz`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_mem_len_fail2"
    )]
    safe fn bpf_kfunc_call_test_mem_len_fail2(mem: *mut u64, len: u64);

    /// `u32 bpf_kfunc_call_test_static_unused_arg(u32 arg, u32 unused)`: the
    /// `bpf_testmod` kfunc answers `arg`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_static_unused_arg"
    )]
    safe fn bpf_kfunc_call_test_static_unused_arg(arg: u64, unused: u64)
    -> u64;

    /// `struct bpf_testmod_ctx *bpf_testmod_ctx_create(int *err)`: the
    /// kfunc (`KF_ACQUIRE | KF_RET_NULL`) writes 0 or an error number
    /// through `err` and answers null or a reference to a new `struct
    /// bpf_testmod_ctx`, which the program releases or moves into a kptr
    /// field.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_testmod_ctx_create"
    )]
    safe fn bpf_testmod_ctx_create(
        err: *mut i32,
    ) -> Option<Referenced<'static, kernel::BpfTestmodCtx>>;

    /// `void bpf_testmod_ctx_release(struct bpf_testmod_ctx *ctx)`: the
    /// releasing kfunc (`KF_RELEASE`) of [`bpf_testmod_ctx_create`].
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_testmod_ctx_release"
    )]
    safe fn bpf_testmod_ctx_release(
        ctx: Referenced<'static, kernel::BpfTestmodCtx>,
    );

    /// `void bpf_kfunc_call_test_destructive(void)`: the `bpf_testmod` kfunc
    /// registered with `KF_DESTRUCTIVE`, which the kernel admits for a
    /// loader holding `CAP_SYS_BOOT` alone (`destructive kfunc calls require
    /// CAP_SYS_BOOT capability`).
    ///
    /// The kernel registers the kfunc with `KF_DESTRUCTIVE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_test_destructive"
    )]
    safe fn bpf_kfunc_call_test_destructive();

    /// `void *bpf_cgrp_storage_get(struct bpf_map *map, struct cgroup
    /// *cgroup, void *value, u64 flags)`: the kernel takes `map` as a
    /// `BPF_MAP_TYPE_CGRP_STORAGE` map, `cgroup` as null or a `struct cgroup`
    /// pointer of the kinds `btf_ptr_types` lists (`ARG_PTR_TO_BTF_ID_OR_NULL`:
    /// `PTR_TO_BTF_ID`, `PTR_TRUSTED`, `MEM_RCU`, each with or without
    /// `PTR_MAYBE_NULL`, `kernel/bpf/verifier.c:8189` and `:8382`; an
    /// untrusted pointer ends the load, `R2 type=untrusted_ptr_
    /// expected=ptr_, trusted_ptr_, rcu_ptr_`) and `value` as null or the
    /// initial value, and answers null or the storage of the cgroup, created
    /// where `flags` holds `BPF_LOCAL_STORAGE_GET_F_CREATE` (1). `cgroup`
    /// reads as `Option<&kernel::Cgroup>`: `Some` of the object lent through
    /// [`Trusted::get`], [`Rcu::get`] or the deref of a [`Referenced`], and
    /// [`nullable_object`] of a pointer the program loads, `None` for null.
    ///
    /// The kernel types the call through `bpf_cgrp_storage_get_proto`
    /// (`RET_PTR_TO_MAP_VALUE_OR_NULL`, `ARG_CONST_MAP_PTR`,
    /// `ARG_PTR_TO_BTF_ID_OR_NULL`, `ARG_PTR_TO_MAP_VALUE_OR_NULL`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_cgrp_storage_get"
    )]
    safe fn bpf_cgrp_storage_get(
        map: *const BpfMap,
        cgroup: Option<&kernel::Cgroup>,
        value: *mut u8,
        flags: u64,
    ) -> *mut u8;

    /// `long bpf_cgrp_storage_delete(struct bpf_map *map, struct cgroup
    /// *cgroup)`: the kernel takes `map` as a cgroup storage map and `cgroup`
    /// as null or a `struct cgroup` pointer (`ARG_PTR_TO_BTF_ID_OR_NULL`,
    /// read as `Option<&kernel::Cgroup>` the way [`bpf_cgrp_storage_get`]
    /// reads it), and deletes the storage of the cgroup, answering 0 or
    /// `-ENOENT`.
    ///
    /// The kernel types the call through `bpf_cgrp_storage_delete_proto`
    /// (`RET_INTEGER`, `ARG_CONST_MAP_PTR`, `ARG_PTR_TO_BTF_ID_OR_NULL`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_cgrp_storage_delete"
    )]
    safe fn bpf_cgrp_storage_delete(
        map: *const BpfMap,
        cgroup: Option<&kernel::Cgroup>,
    ) -> u64;

    /// `struct cgroup *bpf_task_get_cgroup1(struct task_struct *task, int
    /// hierarchy_id)`: the kfunc (`KF_ACQUIRE | KF_RET_NULL | KF_RCU`)
    /// answers null or a reference to the cgroup of `task` in the cgroup v1
    /// hierarchy `hierarchy_id`, which the program releases through
    /// [`bpf_cgroup_release`].
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RCU | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_task_get_cgroup1"
    )]
    safe fn bpf_task_get_cgroup1(
        task: &kernel::TaskStruct,
        hierarchy_id: u64,
    ) -> Option<Referenced<'static, kernel::Cgroup>>;

    /// `long bpf_clone_redirect(struct sk_buff *skb, u32 ifindex, u64
    /// flags)`: the kernel takes `skb` as the context (`ARG_PTR_TO_CTX`),
    /// redirects a clone of the packet to `ifindex` (ingress for
    /// `BPF_F_INGRESS`) and ends every packet pointer of the program
    /// (`bpf_helper_changes_pkt_data`).
    ///
    /// The kernel types the call through `bpf_clone_redirect_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_ANYTHING`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_clone_redirect"
    )]
    safe fn bpf_clone_redirect(skb: *const u8, ifindex: u64, flags: u64)
    -> u64;

    /// `long bpf_skb_adjust_room(struct sk_buff *skb, s32 len_diff, u32 mode,
    /// u64 flags)`: the kernel takes `skb` as the context, grows or shrinks
    /// the room at the layer `mode` names by `len_diff` bytes and ends every
    /// packet pointer of the program.
    ///
    /// The kernel types the call through `bpf_skb_adjust_room_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_ANYTHING`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_adjust_room"
    )]
    safe fn bpf_skb_adjust_room(
        skb: *const u8,
        len_diff: u64,
        mode: u64,
        flags: u64,
    ) -> u64;

    /// `u64 bpf_get_func_arg_cnt(void *ctx)`: the kernel takes `ctx` as the
    /// context of a tracing program and answers the count of arguments of
    /// the traced function, an inline load of the trampoline frame.
    ///
    /// The kernel types the call through `bpf_get_func_arg_cnt_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`): the answer first, then the arguments
    /// in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_func_arg_cnt"
    )]
    safe fn bpf_get_func_arg_cnt(ctx: *const u8) -> u64;

    /// `long bpf_get_func_arg(void *ctx, u32 n, u64 *value)`: the kernel
    /// takes `ctx` as the context of a tracing program and `value` as 8
    /// writable aligned bytes (`ARG_PTR_TO_FIXED_SIZE_MEM | MEM_UNINIT |
    /// MEM_WRITE | MEM_ALIGNED`), writes the argument `n` into it and answers
    /// 0, or `-EINVAL` for `n` at or past the count of arguments.
    ///
    /// The kernel types the call through `bpf_get_func_arg_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`,
    /// `ARG_PTR_TO_FIXED_SIZE_MEM | MEM_UNINIT | MEM_WRITE | MEM_ALIGNED`) and
    /// `bpf_get_func_arg_cnt_proto` (`RET_INTEGER`, `ARG_PTR_TO_CTX`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_func_arg"
    )]
    safe fn bpf_get_func_arg(ctx: *const u8, n: u64, value: *mut u64) -> u64;

    /// `long bpf_get_func_ret(void *ctx, u64 *value)`: the kernel takes
    /// `ctx` and `value` the way [`bpf_get_func_arg`] takes them, writes the
    /// return value of the traced function into `value` and answers 0, or
    /// `-EOPNOTSUPP` (-95) in an `fentry` program.
    ///
    /// The kernel types the call through `bpf_get_func_ret_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_PTR_TO_FIXED_SIZE_MEM |
    /// MEM_UNINIT | MEM_WRITE | MEM_ALIGNED`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_func_ret"
    )]
    safe fn bpf_get_func_ret(ctx: *const u8, value: *mut u64) -> u64;

    /// `u64 bpf_get_func_ip(void *ctx)`: the kernel takes `ctx` as the
    /// context of a tracing, `kprobe` or `uprobe` program and answers the
    /// address of the traced function.
    ///
    /// The kernel types the call through `bpf_get_func_ip_proto_tracing`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`): the answer first, then the arguments
    /// in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_func_ip"
    )]
    safe fn bpf_get_func_ip(ctx: *const u8) -> u64;

    /// `u64 bpf_get_current_cgroup_id(void)`: the kernel answers the id of
    /// the cgroup v2 of the running task.
    ///
    /// The kernel types the call through `bpf_get_current_cgroup_id_proto`
    /// (`RET_INTEGER`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_current_cgroup_id"
    )]
    safe fn bpf_get_current_cgroup_id() -> u64;

    /// `u64 bpf_ktime_get_tai_ns(void)`: the kernel answers the TAI clock in
    /// nanoseconds.
    ///
    /// The kernel types the call through `bpf_ktime_get_tai_ns_proto`
    /// (`RET_INTEGER`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_ktime_get_tai_ns"
    )]
    safe fn bpf_ktime_get_tai_ns() -> u64;

    /// `long bpf_redirect_map(struct bpf_map *map, u64 key, u64 flags)`: the
    /// kernel takes `map` as a device, CPU, socket or redirect map
    /// (`ARG_CONST_MAP_PTR`) and answers the action of the redirect,
    /// `XDP_REDIRECT` or the action the low bits of `flags` name.
    ///
    /// The kernel types the call through `bpf_xdp_redirect_map_proto`
    /// (`RET_INTEGER`, `ARG_CONST_MAP_PTR`, `ARG_ANYTHING`, `ARG_ANYTHING`) and
    /// `bpf_sk_redirect_map_proto` (`RET_INTEGER`, `ARG_PTR_TO_CTX`,
    /// `ARG_CONST_MAP_PTR`, `ARG_ANYTHING`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_redirect_map"
    )]
    safe fn bpf_redirect_map(map: *const BpfMap, key: u64, flags: u64) -> u64;

    /// `long bpf_override_return(struct pt_regs *regs, u64 rc)`: the kernel
    /// takes `regs` as the context of a `kprobe` program on a function that
    /// admits error injection and makes the probed function return `rc`.
    ///
    /// The kernel types the call through `bpf_override_return_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_override_return"
    )]
    safe fn bpf_override_return(regs: *const u8, rc: u64) -> u64;

    /// `u64 bpf_get_attach_cookie(void *ctx)`: the kernel takes `ctx` as the
    /// context of a tracing, `kprobe`, `uprobe`, tracepoint, `perf_event` or
    /// `lsm` program and answers the cookie its link carries.
    ///
    /// The kernel types the call through `bpf_get_attach_cookie_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`): the answer first, then the arguments
    /// in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_attach_cookie"
    )]
    safe fn bpf_get_attach_cookie(ctx: *const u8) -> u64;

    /// `__u64 *bpf_session_cookie(void *ctx)`: the kfunc answers the non-null
    /// address of the 8-byte cookie the entry and the return of one
    /// `fsession` or session `kprobe` call share.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_session_cookie"
    )]
    safe fn bpf_session_cookie(ctx: *const u8) -> *mut u64;

    /// `bool bpf_session_is_return(void *ctx)`: the kfunc answers whether an
    /// `fsession` or session `kprobe` program runs at the return of the
    /// traced function.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_session_is_return"
    )]
    safe fn bpf_session_is_return(ctx: *const u8) -> u64;

    /// `u64 bpf_xdp_get_buff_len(struct xdp_buff *xdp_md)`: the kernel takes
    /// `xdp_md` as the context and answers the length of the packet with
    /// its fragments.
    ///
    /// The kernel types the call through `bpf_xdp_get_buff_len_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`) and `bpf_xdp_get_buff_len_trace_proto`
    /// (`?`, `ARG_PTR_TO_BTF_ID`): the answer first, then the arguments in
    /// order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_xdp_get_buff_len"
    )]
    safe fn bpf_xdp_get_buff_len(xdp_md: *const u8) -> u64;

    /// `long bpf_xdp_adjust_tail(struct xdp_buff *xdp_md, int delta)`: the
    /// kernel takes `xdp_md` as the unmoved context, moves `data_end` by
    /// `delta` and ends every packet pointer the program holds.
    ///
    /// The kernel types the call through `bpf_xdp_adjust_tail_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_xdp_adjust_tail"
    )]
    safe fn bpf_xdp_adjust_tail(xdp_md: *const u8, delta: u64) -> u64;

    /// `long bpf_xdp_load_bytes(struct xdp_buff *xdp_md, u32 offset, void
    /// *buf, u32 len)`: the kernel takes `xdp_md` as the unmoved context and
    /// `buf` as writable memory of `len` bytes (`ARG_PTR_TO_UNINIT_MEM`,
    /// `ARG_CONST_SIZE`), and copies the packet bytes at `offset` into it.
    ///
    /// The kernel types the call through `bpf_xdp_load_bytes_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`,
    /// `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_xdp_load_bytes"
    )]
    safe fn bpf_xdp_load_bytes(
        xdp_md: *const u8,
        offset: u64,
        buf: *mut u8,
        len: u64,
    ) -> u64;

    /// `long bpf_map_push_elem(struct bpf_map *map, const void *value, u64
    /// flags)`: the kernel takes `map` as a queue, stack or bloom filter map
    /// (`ARG_CONST_MAP_PTR`), `value` as readable memory of the value size of
    /// the map (`ARG_PTR_TO_MAP_VALUE`) and `flags` as any value, and pushes
    /// the value.
    ///
    /// The kernel types the call through `bpf_map_push_elem_proto`
    /// (`RET_INTEGER`, `ARG_CONST_MAP_PTR`, `ARG_PTR_TO_MAP_VALUE`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_map_push_elem"
    )]
    safe fn bpf_map_push_elem(
        map: *const BpfMap,
        value: *const u8,
        flags: u64,
    ) -> u64;

    /// `long bpf_map_pop_elem(struct bpf_map *map, void *value)`: the kernel
    /// takes `map` as a queue or stack map and `value` as writable memory of
    /// the value size of the map (`ARG_PTR_TO_MAP_VALUE | MEM_UNINIT |
    /// MEM_WRITE`), and moves the head element into it.
    ///
    /// The kernel types the call through `bpf_map_pop_elem_proto`
    /// (`RET_INTEGER`, `ARG_CONST_MAP_PTR`, `ARG_PTR_TO_MAP_VALUE | MEM_UNINIT
    /// | MEM_WRITE`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_map_pop_elem"
    )]
    safe fn bpf_map_pop_elem(map: *const BpfMap, value: *mut u8) -> u64;

    /// `long bpf_map_peek_elem(struct bpf_map *map, void *value)`: the kernel
    /// takes `map` and `value` the way [`bpf_map_pop_elem`] takes them, and
    /// copies the head element into `value`, or for a bloom filter map
    /// answers 0 where the filter may hold the value `value` points to.
    ///
    /// The kernel types the call through `bpf_map_peek_elem_proto`
    /// (`RET_INTEGER`, `ARG_CONST_MAP_PTR`, `ARG_PTR_TO_MAP_VALUE | MEM_UNINIT
    /// | MEM_WRITE`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_map_peek_elem"
    )]
    safe fn bpf_map_peek_elem(map: *const BpfMap, value: *mut u8) -> u64;

    /// `long bpf_perf_event_read_value(struct bpf_map *map, u64 flags, struct
    /// bpf_perf_event_value *buf, u32 buf_size)`: the kernel takes `map` as a
    /// perf event array map, `flags` as any value, `buf` as writable memory
    /// of `buf_size` bytes (`ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`), and
    /// writes the 24 bytes of the counter at the index `flags` names.
    ///
    /// The kernel types the call through `bpf_perf_event_read_value_proto`
    /// (`RET_INTEGER`, `ARG_CONST_MAP_PTR`, `ARG_ANYTHING`,
    /// `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_perf_event_read_value"
    )]
    safe fn bpf_perf_event_read_value(
        map: *const BpfMap,
        flags: u64,
        buf: *mut u8,
        buf_size: u64,
    ) -> u64;

    /// `s64 bpf_map_sum_elem_count(const struct bpf_map *map)`: the kfunc of
    /// every program type takes `map` as a pointer to a map (a map pointer
    /// or the trusted `map` of an `iter/bpf_map` context) and answers the
    /// sum of its per-CPU element counters, 0 for a map that keeps none.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_map_sum_elem_count"
    )]
    safe fn bpf_map_sum_elem_count(map: *const BpfMap) -> u64;

    /// `long bpf_trace_vprintk(const char *fmt, u32 fmt_size, const void
    /// *data, u32 data_len)`: the kernel takes `fmt` as readable memory of
    /// `fmt_size` bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE`) and
    /// `data` as null or readable memory of `data_len` bytes, 0 and above,
    /// and prints the format over the `u64` arguments of `data` to the trace
    /// pipe, answering an error where the format and the arguments disagree.
    ///
    /// The kernel types the call through `bpf_trace_vprintk_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE`,
    /// `ARG_PTR_TO_MEM | PTR_MAYBE_NULL | MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`):
    /// the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_trace_vprintk"
    )]
    safe fn bpf_trace_vprintk(
        fmt: *const u8,
        fmt_size: u64,
        data: *const u64,
        data_len: u64,
    ) -> u64;

    /// `long bpf_get_stackid(void *ctx, struct bpf_map *map, u64 flags)`:
    /// the kernel takes `ctx` as the unmoved context (`ARG_PTR_TO_CTX`),
    /// `map` as a stack trace map and `flags` as any value, and answers the
    /// index of the stack the map stores, or an error.
    ///
    /// The kernel types the call through `bpf_get_stackid_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_CONST_MAP_PTR`, `ARG_ANYTHING`):
    /// the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_stackid"
    )]
    safe fn bpf_get_stackid(
        ctx: *const u8,
        map: *const BpfMap,
        flags: u64,
    ) -> u64;

    /// `long bpf_probe_read_user_str(void *dst, u32 size, const void
    /// *unsafe_ptr)`: the kernel takes `dst` as writable memory of `size`
    /// bytes (`ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE_OR_ZERO`) and
    /// `unsafe_ptr` as any value, copies the user string at `unsafe_ptr`
    /// into `dst` and answers its length with the zero byte, at most `size`,
    /// or an error.
    ///
    /// The kernel bounds the answer past the call (`do_refine_retval_range`,
    /// `kernel/bpf/verifier.c:10468-10475`): `r0` holds a signed value in
    /// `[-MAX_ERRNO, msize_max_value]` on its 64 bits and on its low 32 bits,
    /// `MAX_ERRNO` 4095 and `msize_max_value` the unsigned maximum of the
    /// `size` register at the call (`check_mem_size_reg`, `verifier.c:7137`).
    ///
    /// The kernel types the call through `bpf_probe_read_user_str_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE_OR_ZERO`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_probe_read_user_str"
    )]
    safe fn bpf_probe_read_user_str(
        dst: *mut u8,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> u64;

    /// `long bpf_probe_write_user(void *dst, const void *src, u32 len)`: the
    /// kernel takes `dst` as any value, `src` as readable memory of `len`
    /// bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE`), and copies
    /// `src` to the user address `dst`.
    ///
    /// The kernel types the call through `bpf_probe_write_user_proto`
    /// (`RET_INTEGER`, `ARG_ANYTHING`, `ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_probe_write_user"
    )]
    safe fn bpf_probe_write_user(dst: *mut u8, src: *const u8, len: u64)
    -> u64;

    /// `long bpf_read_branch_records(struct bpf_perf_event_data *ctx, void
    /// *buf, u32 size, u64 flags)`: the kernel takes `ctx` as the unmoved
    /// context of a `perf_event` program, `buf` as null or writable memory of
    /// `size` bytes (`ARG_PTR_TO_MEM_OR_NULL | MEM_WRITE`,
    /// `ARG_MEM_SIZE_OR_ZERO`) and `flags` as any value, and copies the
    /// branch records of the event into `buf`, or answers their size under
    /// `BPF_F_GET_BRANCH_RECORDS_SIZE`.
    ///
    /// The kernel types the call through `bpf_read_branch_records_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_PTR_TO_MEM_OR_NULL | MEM_WRITE`,
    /// `ARG_MEM_SIZE_OR_ZERO`, `ARG_ANYTHING`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_read_branch_records"
    )]
    safe fn bpf_read_branch_records(
        ctx: *const u8,
        buf: *mut u8,
        size: u64,
        flags: u64,
    ) -> u64;

    /// `long bpf_get_branch_snapshot(void *entries, u32 size, u64 flags)`:
    /// the kernel takes `entries` as writable memory of `size` bytes
    /// (`ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE_OR_ZERO`) and copies the last
    /// branch records of the CPU into it, answering the bytes it writes.
    ///
    /// The kernel types the call through `bpf_get_branch_snapshot_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE_OR_ZERO`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_branch_snapshot"
    )]
    safe fn bpf_get_branch_snapshot(
        entries: *mut u8,
        size: u64,
        flags: u64,
    ) -> u64;

    /// `long bpf_get_ns_current_pid_tgid(u64 dev, u64 ino, struct
    /// bpf_pidns_info *nsdata, u32 size)`: the kernel takes `dev` and `ino`
    /// as any values and `nsdata` as writable memory of `size` bytes
    /// (`ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`), and writes the `pid` and
    /// `tgid` of the current task in the namespace `dev` and `ino` name.
    ///
    /// The kernel types the call through `bpf_get_ns_current_pid_tgid_proto`
    /// (`RET_INTEGER`, `ARG_ANYTHING`, `ARG_ANYTHING`, `ARG_PTR_TO_UNINIT_MEM`,
    /// `ARG_MEM_SIZE`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_ns_current_pid_tgid"
    )]
    safe fn bpf_get_ns_current_pid_tgid(
        dev: u64,
        ino: u64,
        nsdata: *mut u8,
        size: u64,
    ) -> u64;

    /// `long bpf_task_pt_regs(struct task_struct *task)`: the kernel takes
    /// `task` as a pointer to a task (`ARG_PTR_TO_BTF_ID`) and answers its
    /// `struct pt_regs` as a BTF pointer, whose loads the kernel translates
    /// to probe loads.
    ///
    /// The kernel types the call through `bpf_task_pt_regs_proto`
    /// (`RET_PTR_TO_BTF_ID`, `ARG_PTR_TO_BTF_ID`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_task_pt_regs"
    )]
    safe fn bpf_task_pt_regs(task: &kernel::TaskStruct) -> *const u8;

    /// `long bpf_send_signal(u32 sig)`: the kernel takes `sig` as any value
    /// and sends the signal to the process of the current task.
    ///
    /// The kernel types the call through `bpf_send_signal_proto`
    /// (`RET_INTEGER`, `ARG_ANYTHING`): the answer first, then the arguments in
    /// order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_send_signal"
    )]
    safe fn bpf_send_signal(sig: u64) -> u64;

    /// `long bpf_send_signal_thread(u32 sig)`: the kernel takes `sig` as any
    /// value and sends the signal to the current thread.
    ///
    /// The kernel types the call through `bpf_send_signal_thread_proto`
    /// (`RET_INTEGER`, `ARG_ANYTHING`): the answer first, then the arguments in
    /// order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_send_signal_thread"
    )]
    safe fn bpf_send_signal_thread(sig: u64) -> u64;

    /// `int bpf_send_signal_task(struct task_struct *task, int sig, enum
    /// pid_type type, u64 value)`: the kfunc takes `task` as a trusted,
    /// non-null task (`&kernel::TaskStruct`, every kfunc pointer argument
    /// trusted, `kernel/bpf/verifier.c:12745` and `:13094`) and sends the
    /// signal with `value` to the thread or the process of `task` that `type`
    /// names.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_send_signal_task"
    )]
    safe fn bpf_send_signal_task(
        task: &kernel::TaskStruct,
        sig: u64,
        r#type: u32,
        value: u64,
    ) -> u64;

    /// `long bpf_probe_read(void *dst, u32 size, const void *unsafe_ptr)`:
    /// the helper the x86-64 kernel keeps for tracing programs, taking `dst`,
    /// `size` and `unsafe_ptr` the way [`bpf_probe_read_kernel`] takes them
    /// and copying user or kernel memory at `unsafe_ptr` into `dst`.
    ///
    /// The kernel types the call through `bpf_probe_read_user_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE_OR_ZERO`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_probe_read"
    )]
    safe fn bpf_probe_read(
        dst: *mut u8,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> u64;

    /// `long bpf_probe_read_str(void *dst, u32 size, const void
    /// *unsafe_ptr)`: the string form of [`bpf_probe_read`], taking its
    /// arguments the way [`bpf_probe_read_user_str`] takes them.
    ///
    /// The kernel bounds the answer past the call (`do_refine_retval_range`,
    /// `kernel/bpf/verifier.c:10468-10475`): `r0` holds a signed value in
    /// `[-MAX_ERRNO, msize_max_value]` on its 64 bits and on its low 32 bits,
    /// `MAX_ERRNO` 4095 and `msize_max_value` the unsigned maximum of the
    /// `size` register at the call (`check_mem_size_reg`, `verifier.c:7137`).
    ///
    /// The kernel types the call through `bpf_probe_read_compat_str_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE_OR_ZERO`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_probe_read_str"
    )]
    safe fn bpf_probe_read_str(
        dst: *mut u8,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> u64;

    /// `int bpf_copy_from_user_task_str(void *dst, u32 dst__sz, const void
    /// __user *unsafe_ptr__ign, struct task_struct *tsk, u64 flags)`: the
    /// kfunc (`KF_SLEEPABLE`) takes `dst` as writable memory of `dst__sz`
    /// bytes and `tsk` as a trusted task, and copies the user string of
    /// `tsk` at `unsafe_ptr` into `dst`.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE | KF_PERFMON`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_copy_from_user_task_str"
    )]
    safe fn bpf_copy_from_user_task_str(
        dst: *mut u8,
        dst_sz: u64,
        unsafe_ptr: *const u8,
        tsk: &kernel::TaskStruct,
        flags: u64,
    ) -> u64;

    /// `u64 bpf_ringbuf_query(void *ringbuf, u64 flags)`: the kernel takes
    /// `ringbuf` as a ring buffer map and `flags` as any value, and answers
    /// the property `flags` names (`BPF_RB_AVAIL_DATA` 0, `BPF_RB_RING_SIZE`
    /// 1, `BPF_RB_CONS_POS` 2, `BPF_RB_PROD_POS` 3, `BPF_RB_OVERWRITE_POS`
    /// 4).
    ///
    /// The kernel types the call through `bpf_ringbuf_query_proto`
    /// (`RET_INTEGER`, `ARG_CONST_MAP_PTR`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_ringbuf_query"
    )]
    safe fn bpf_ringbuf_query(ringbuf: *const BpfMap, flags: u64) -> u64;

    /// `long bpf_redirect(u32 ifindex, u64 flags)`: the kernel takes
    /// `ifindex` and `flags` as any values and answers the action that
    /// redirects the packet to the device `ifindex` names (`TC_ACT_REDIRECT`
    /// or `XDP_REDIRECT`), or the action that drops it for flags it leaves
    /// out.
    ///
    /// The kernel types the call through `bpf_redirect_proto` (`RET_INTEGER`,
    /// `ARG_ANYTHING`, `ARG_ANYTHING`): the answer first, then the arguments in
    /// order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_redirect"
    )]
    safe fn bpf_redirect(ifindex: u64, flags: u64) -> u64;

    /// `long bpf_sk_redirect_map(struct sk_buff *skb, struct bpf_map *map,
    /// u32 key, u64 flags)`: the kernel takes `skb` as the unmoved context of
    /// an `sk_skb` program, `map` as a socket map and `key` and `flags` as
    /// any values, and answers `SK_PASS` where it redirects the packet to the
    /// socket at `key`, `SK_DROP` otherwise.
    ///
    /// The kernel types the call through `bpf_sk_redirect_map_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_CONST_MAP_PTR`, `ARG_ANYTHING`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sk_redirect_map"
    )]
    safe fn bpf_sk_redirect_map(
        skb: *const u8,
        map: *const BpfMap,
        key: u64,
        flags: u64,
    ) -> u64;

    /// `long bpf_sk_redirect_hash(struct sk_buff *skb, struct bpf_map *map,
    /// void *key, u64 flags)`: the form of [`bpf_sk_redirect_map`] on a
    /// socket hash, taking `key` as readable memory of the key size of the
    /// map (`ARG_PTR_TO_MAP_KEY`).
    ///
    /// The kernel types the call through `bpf_sk_redirect_hash_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_CONST_MAP_PTR`,
    /// `ARG_PTR_TO_MAP_KEY`, `ARG_ANYTHING`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sk_redirect_hash"
    )]
    safe fn bpf_sk_redirect_hash(
        skb: *const u8,
        map: *const BpfMap,
        key: *const u8,
        flags: u64,
    ) -> u64;

    /// `long bpf_msg_redirect_map(struct sk_msg_buff *msg, struct bpf_map
    /// *map, u32 key, u64 flags)`: the form of [`bpf_sk_redirect_map`] on
    /// the unmoved context of an `sk_msg` program.
    ///
    /// The kernel types the call through `bpf_msg_redirect_map_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_CONST_MAP_PTR`, `ARG_ANYTHING`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_msg_redirect_map"
    )]
    safe fn bpf_msg_redirect_map(
        msg: *const u8,
        map: *const BpfMap,
        key: u64,
        flags: u64,
    ) -> u64;

    /// `long bpf_msg_redirect_hash(struct sk_msg_buff *msg, struct bpf_map
    /// *map, void *key, u64 flags)`: the form of [`bpf_sk_redirect_hash`] on
    /// the unmoved context of an `sk_msg` program.
    ///
    /// The kernel types the call through `bpf_msg_redirect_hash_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_CONST_MAP_PTR`,
    /// `ARG_PTR_TO_MAP_KEY`, `ARG_ANYTHING`): the answer first, then the
    /// arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_msg_redirect_hash"
    )]
    safe fn bpf_msg_redirect_hash(
        msg: *const u8,
        map: *const BpfMap,
        key: *const u8,
        flags: u64,
    ) -> u64;

    /// `long bpf_msg_apply_bytes(struct sk_msg_buff *msg, u32 bytes)`: the
    /// kernel takes `msg` as the unmoved context of an `sk_msg` program and
    /// `bytes` as any value, and applies the verdict to the next `bytes`.
    ///
    /// The kernel types the call through `bpf_msg_apply_bytes_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_msg_apply_bytes"
    )]
    safe fn bpf_msg_apply_bytes(msg: *const u8, bytes: u64) -> u64;

    /// `long bpf_msg_cork_bytes(struct sk_msg_buff *msg, u32 bytes)`: the
    /// kernel takes `msg` and `bytes` the way [`bpf_msg_apply_bytes`] takes
    /// them, and holds the verdict until `bytes` arrive.
    ///
    /// The kernel types the call through `bpf_msg_cork_bytes_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_msg_cork_bytes"
    )]
    safe fn bpf_msg_cork_bytes(msg: *const u8, bytes: u64) -> u64;

    /// `long bpf_msg_pull_data(struct sk_msg_buff *msg, u32 start, u32 end,
    /// u64 flags)`: the kernel takes `msg` as the unmoved context of an
    /// `sk_msg` program and the rest as any values, makes the bytes from
    /// `start` to `end` linear and ends every packet pointer the program
    /// holds.
    ///
    /// The kernel types the call through `bpf_msg_pull_data_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_ANYTHING`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_msg_pull_data"
    )]
    safe fn bpf_msg_pull_data(
        msg: *const u8,
        start: u64,
        end: u64,
        flags: u64,
    ) -> u64;

    /// `long bpf_msg_push_data(struct sk_msg_buff *msg, u32 start, u32 len,
    /// u64 flags)`: the kernel takes its arguments the way
    /// [`bpf_msg_pull_data`] takes them, inserts `len` bytes at `start` and
    /// ends every packet pointer the program holds.
    ///
    /// The kernel types the call through `bpf_msg_push_data_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_ANYTHING`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_msg_push_data"
    )]
    safe fn bpf_msg_push_data(
        msg: *const u8,
        start: u64,
        len: u64,
        flags: u64,
    ) -> u64;

    /// `long bpf_msg_pop_data(struct sk_msg_buff *msg, u32 start, u32 len,
    /// u64 flags)`: the kernel takes its arguments the way
    /// [`bpf_msg_pull_data`] takes them, removes `len` bytes at `start` and
    /// ends every packet pointer the program holds.
    ///
    /// The kernel types the call through `bpf_msg_pop_data_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_ANYTHING`,
    /// `ARG_ANYTHING`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_msg_pop_data"
    )]
    safe fn bpf_msg_pop_data(
        msg: *const u8,
        start: u64,
        len: u64,
        flags: u64,
    ) -> u64;

    /// `long bpf_skb_change_tail(struct sk_buff *skb, u32 len, u64 flags)`:
    /// the kernel takes `skb` as the unmoved context and `len` and `flags`
    /// as any values, trims or grows the packet to `len` bytes and ends
    /// every packet pointer the program holds.
    ///
    /// The kernel types the call through `bpf_skb_change_tail_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_ANYTHING`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_change_tail"
    )]
    safe fn bpf_skb_change_tail(skb: *const u8, len: u64, flags: u64) -> u64;

    /// `long bpf_sk_storage_delete(struct bpf_map *map, void *sk)`: the
    /// kernel takes `map` as a socket storage map and `sk` as a socket
    /// (`ARG_PTR_TO_BTF_ID_SOCK_COMMON`), and deletes the storage of `sk`.
    ///
    /// The kernel types the call through `bpf_sk_storage_delete_proto`
    /// (`RET_INTEGER`, `ARG_CONST_MAP_PTR`, `ARG_PTR_TO_BTF_ID_SOCK_COMMON`):
    /// the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sk_storage_delete"
    )]
    safe fn bpf_sk_storage_delete(
        map: *const BpfMap,
        sk: *const SockCommon,
    ) -> u64;

    /// `long bpf_setsockopt(void *bpf_socket, int level, int optname, void
    /// *optval, int optlen)`: the kernel takes `bpf_socket` as the unmoved
    /// context (`ARG_PTR_TO_CTX`) of a program type and attach type that
    /// admit the helper, `optval` as readable memory of `optlen` bytes
    /// (`ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_CONST_SIZE`), and sets the
    /// option on the socket of the context.
    ///
    /// The kernel types the call through `bpf_sk_setsockopt_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_BTF_ID_SOCK_COMMON`, `ARG_ANYTHING`,
    /// `ARG_ANYTHING`, `ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE`) and
    /// `bpf_sock_addr_setsockopt_proto` (`RET_INTEGER`, `ARG_PTR_TO_CTX`,
    /// `ARG_ANYTHING`, `ARG_ANYTHING`, `ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_setsockopt"
    )]
    safe fn bpf_setsockopt(
        bpf_socket: *const u8,
        level: u64,
        optname: u64,
        optval: *const u8,
        optlen: u64,
    ) -> u64;

    /// `long bpf_bind(struct bpf_sock_addr *ctx, struct sockaddr *addr, int
    /// addr_len)`: the helper of the `cgroup/connect4` and `cgroup/connect6`
    /// programs alone; the kernel takes `ctx` as the unmoved context and
    /// `addr` as readable memory of `addr_len` bytes (`ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_CONST_SIZE`), and binds the socket to `addr`.
    ///
    /// The kernel types the call through `bpf_bind_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_CTX`, `ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_bind"
    )]
    safe fn bpf_bind(ctx: *const u8, addr: *const u8, addr_len: u64) -> u64;

    /// `struct bpf_sock *bpf_sk_lookup_udp(void *ctx, struct bpf_sock_tuple
    /// *tuple, u32 tuple_size, u64 netns, u64 flags)`: the kernel takes its
    /// arguments the way [`bpf_sk_lookup_tcp`] takes them and answers null
    /// or a full UDP socket the program holds a reference to, which the
    /// program releases through [`bpf_sk_release`] on every path.
    ///
    /// The kernel types the call through `bpf_sk_lookup_udp_proto`
    /// (`RET_PTR_TO_SOCKET_OR_NULL`, `ARG_PTR_TO_CTX`, `ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`, `ARG_ANYTHING`, `ARG_ANYTHING`):
    /// the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sk_lookup_udp"
    )]
    safe fn bpf_sk_lookup_udp(
        ctx: *const u8,
        tuple: *const u8,
        tuple_size: u64,
        netns: u64,
        flags: u64,
    ) -> *const Socket;

    /// `int bpf_sock_addr_set_sun_path(struct bpf_sock_addr_kern *sa_kern,
    /// const u8 *sun_path, u32 sun_path__sz)`: the kfunc of the
    /// `cgroup/*_unix` programs takes `sa_kern` as the trusted pointer
    /// [`bpf_cast_to_kern_ctx`] answers and `sun_path` as readable memory of
    /// `sun_path__sz` bytes, and writes the path into the address of the
    /// socket call (`struct bpf_sock_addr_kern`: `uaddr` 8, `uaddrlen` 32).
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_sock_addr_set_sun_path"
    )]
    safe fn bpf_sock_addr_set_sun_path(
        sa_kern: *const u8,
        sun_path: *const u8,
        sun_path_sz: u64,
    ) -> u64;

    /// `int bpf_kfunc_init_sock(struct init_sock_args *args)`: the
    /// `bpf_testmod` kfunc of the `syscall` programs takes `args` as
    /// readable memory of `struct init_sock_args` (8 bytes: `af`, `type`)
    /// and opens the kernel socket the `bpf_kfunc_call_kernel_*` kfuncs use.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_init_sock"
    )]
    safe fn bpf_kfunc_init_sock(args: *mut u8) -> u64;

    /// `void bpf_kfunc_close_sock(void)`: the `bpf_testmod` kfunc closes the
    /// kernel socket [`bpf_kfunc_init_sock`] opens.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_close_sock"
    )]
    safe fn bpf_kfunc_close_sock();

    /// `int bpf_kfunc_call_kernel_connect(struct addr_args *args)`: the
    /// `bpf_testmod` kfunc takes `args` as memory of `struct addr_args` (132
    /// bytes: `addr` 0, the 128 bytes of a `struct __kernel_sockaddr_storage`,
    /// and `addrlen` 128) and connects the kernel socket to `addr`.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_kernel_connect"
    )]
    safe fn bpf_kfunc_call_kernel_connect(args: *mut u8) -> u64;

    /// `int bpf_kfunc_call_kernel_bind(struct addr_args *args)`: the kfunc
    /// takes `args` the way [`bpf_kfunc_call_kernel_connect`] takes it and
    /// binds the kernel socket to `addr`.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_kernel_bind"
    )]
    safe fn bpf_kfunc_call_kernel_bind(args: *mut u8) -> u64;

    /// `int bpf_kfunc_call_kernel_listen(void)`: the kfunc puts the kernel
    /// socket into the listening state.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_kernel_listen"
    )]
    safe fn bpf_kfunc_call_kernel_listen() -> u64;

    /// `int bpf_kfunc_call_kernel_sendmsg(struct sendmsg_args *args)`: the
    /// kfunc takes `args` as memory of `struct sendmsg_args` (148 bytes:
    /// `addr` 0, `msg` 132, `msglen` 144) and sends `msg` through
    /// `kernel_sendmsg`.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_kernel_sendmsg"
    )]
    safe fn bpf_kfunc_call_kernel_sendmsg(args: *mut u8) -> u64;

    /// `int bpf_kfunc_call_sock_sendmsg(struct sendmsg_args *args)`: the kfunc
    /// takes `args` the way [`bpf_kfunc_call_kernel_sendmsg`] takes it and
    /// sends `msg` through `sock_sendmsg`.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_sock_sendmsg"
    )]
    safe fn bpf_kfunc_call_sock_sendmsg(args: *mut u8) -> u64;

    /// `int bpf_kfunc_call_kernel_getsockname(struct addr_args *args)`: the
    /// kfunc takes `args` the way [`bpf_kfunc_call_kernel_connect`] takes it
    /// and writes the local address of the kernel socket into it.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_kernel_getsockname"
    )]
    safe fn bpf_kfunc_call_kernel_getsockname(args: *mut u8) -> u64;

    /// `int bpf_kfunc_call_kernel_getpeername(struct addr_args *args)`: the
    /// kfunc takes `args` the way [`bpf_kfunc_call_kernel_connect`] takes it
    /// and writes the peer address of the kernel socket into it.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_kfunc_call_kernel_getpeername"
    )]
    safe fn bpf_kfunc_call_kernel_getpeername(args: *mut u8) -> u64;

    /// `long bpf_sock_ops_cb_flags_set(struct bpf_sock_ops *bpf_sock, int
    /// argval)`: the kernel takes `bpf_sock` as the unmoved context of a
    /// `sockops` program and `argval` as any value, sets the callback flags
    /// of the socket and answers the flags it leaves unset.
    ///
    /// The kernel types the call through `bpf_sock_ops_cb_flags_set_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sock_ops_cb_flags_set"
    )]
    safe fn bpf_sock_ops_cb_flags_set(bpf_sock: *const u8, argval: u64) -> u64;

    /// `long bpf_load_hdr_opt(struct bpf_sock_ops *skops, void *searchby_res,
    /// u32 len, u64 flags)`: the kernel takes `skops` as the unmoved context
    /// of a `sockops` program (`ARG_PTR_TO_CTX`), `searchby_res` as writable
    /// memory of `len` bytes (`ARG_PTR_TO_MEM | MEM_WRITE`, `ARG_MEM_SIZE`)
    /// whose first bytes name the option to search, and `flags` as any value,
    /// and copies the option it finds into `searchby_res`, answering its
    /// length or a negative error.
    ///
    /// The kernel types the call through `bpf_sock_ops_load_hdr_opt_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_PTR_TO_MEM | MEM_WRITE`,
    /// `ARG_MEM_SIZE`, `ARG_ANYTHING`): the answer first, then the arguments in
    /// order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_load_hdr_opt"
    )]
    safe fn bpf_load_hdr_opt(
        skops: *const u8,
        searchby_res: *mut u8,
        len: u64,
        flags: u64,
    ) -> u64;

    /// `long bpf_store_hdr_opt(struct bpf_sock_ops *skops, const void *from,
    /// u32 len, u64 flags)`: the kernel takes `skops` as the unmoved context,
    /// `from` as readable memory of `len` bytes (`ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE`) and `flags` as any value, and writes the
    /// option into the space the program reserved in the TCP header.
    ///
    /// The kernel types the call through `bpf_sock_ops_store_hdr_opt_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE`, `ARG_ANYTHING`): the answer first, then the arguments in
    /// order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_store_hdr_opt"
    )]
    safe fn bpf_store_hdr_opt(
        skops: *const u8,
        from: *const u8,
        len: u64,
        flags: u64,
    ) -> u64;

    /// `long bpf_reserve_hdr_opt(struct bpf_sock_ops *skops, u32 len, u64
    /// flags)`: the kernel takes `skops` as the unmoved context and `len` and
    /// `flags` as any values, and reserves `len` bytes of option space in the
    /// TCP header.
    ///
    /// The kernel types the call through `bpf_sock_ops_reserve_hdr_opt_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_ANYTHING`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_reserve_hdr_opt"
    )]
    safe fn bpf_reserve_hdr_opt(skops: *const u8, len: u64, flags: u64) -> u64;

    /// `int bpf_sock_ops_enable_tx_tstamp(struct bpf_sock_ops_kern *skops,
    /// u64 flags)`: the kfunc of the `sockops` programs takes `skops` as the
    /// trusted kernel context `bpf_cast_to_kern_ctx` answers and `flags` as
    /// any value, and turns on the transmit timestamp of the packet of a
    /// `BPF_SOCK_OPS_TSTAMP_SENDMSG_CB` callback.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_sock_ops_enable_tx_tstamp"
    )]
    safe fn bpf_sock_ops_enable_tx_tstamp(skops: *const u8, flags: u64) -> u64;

    /// `int bpf_sk_assign_tcp_reqsk(struct __sk_buff *s, struct sock *sk,
    /// struct bpf_tcp_req_attrs *attrs, int attrs__sz)`: the kfunc of the
    /// `tc` programs takes `s` as the unmoved context, `sk` as a listening
    /// socket (`bpf_skc_to_tcp_sock`), `attrs` as memory of `attrs__sz`
    /// bytes, and assigns a request socket of those attributes to the
    /// packet, answering 0 or a negative error (`-EINVAL` where `attrs__sz`
    /// differs from the 20 bytes of `struct bpf_tcp_req_attrs`).
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_sk_assign_tcp_reqsk"
    )]
    safe fn bpf_sk_assign_tcp_reqsk(
        s: *const u8,
        sk: *const u8,
        attrs: *mut u8,
        attrs_sz: u64,
    ) -> u64;

    /// `long bpf_get_retval(void)`: the helper of the cgroup hooks whose
    /// attach type admits it (`cgroup_current_func_proto`), answering the
    /// value the hook returns to the caller of the socket call.
    ///
    /// The kernel bounds the answer past the call (`do_refine_retval_range`,
    /// `kernel/bpf/verifier.c:10482-10503`): `r0` holds a signed value in
    /// `[-MAX_ERRNO, 0]` (`[-4095, 0]`) on its 64 bits and on its low 32
    /// bits. Two attach types take another answer: a `cgroup/getsockopt`
    /// program (`BPF_PROG_TYPE_CGROUP_SOCKOPT` with `BPF_CGROUP_GETSOCKOPT`)
    /// takes the 64 unknown bits `mark_reg_unknown` writes, since
    /// `bpf_prog_run_array_cg` hands the hook any value, and an `lsm_cgroup`
    /// program (`BPF_PROG_TYPE_LSM` with `BPF_LSM_CGROUP`) takes the range
    /// `bpf_lsm_get_retval_range` gives its hook (`kernel/bpf/bpf_lsm.c:452`):
    /// `[0, 1]` for a hook of `bool_lsm_hooks`, `[-MAX_ERRNO, 0]` for every
    /// other hook that returns `int`, and the 64 unknown bits for a hook that
    /// returns `void`.
    ///
    /// The kernel types the call through `bpf_get_retval_proto`
    /// (`RET_INTEGER`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_get_retval"
    )]
    safe fn bpf_get_retval() -> u64;

    /// `long bpf_sk_assign(void *ctx, struct bpf_sock *sk, u64 flags)`: in an
    /// `sk_lookup` program the kernel takes `ctx` as the unmoved context, `sk`
    /// as null or a full socket (`ARG_PTR_TO_SOCKET_OR_NULL`) and `flags` as
    /// any value, and selects `sk` for the lookup, which `ctx->sk` then
    /// answers (`BPF_SK_LOOKUP_F_REPLACE` 1, `BPF_SK_LOOKUP_F_NO_REUSEPORT`
    /// 2); in a `tc` program it takes `sk` as a non-null socket
    /// (`ARG_PTR_TO_BTF_ID_SOCK_COMMON`) and assigns it to the packet.
    ///
    /// The kernel types the call through `bpf_sk_assign_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_CTX`, `ARG_PTR_TO_BTF_ID_SOCK_COMMON`, `ARG_ANYTHING`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sk_assign"
    )]
    safe fn bpf_sk_assign(
        ctx: *const u8,
        sk: *const SockCommon,
        flags: u64,
    ) -> u64;

    /// `u64 bpf_skb_cgroup_id(struct sk_buff *skb)`: the kernel takes `skb`
    /// as the unmoved context and answers the cgroup id of its socket.
    ///
    /// The kernel types the call through `bpf_skb_cgroup_id_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`): the answer first, then the arguments
    /// in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_cgroup_id"
    )]
    safe fn bpf_skb_cgroup_id(skb: *const u8) -> u64;

    /// `u64 bpf_skb_ancestor_cgroup_id(struct sk_buff *skb, int
    /// ancestor_level)`: the kernel takes `skb` as the unmoved context and
    /// answers the id of the ancestor cgroup at `ancestor_level`.
    ///
    /// The kernel types the call through `bpf_skb_ancestor_cgroup_id_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_ancestor_cgroup_id"
    )]
    safe fn bpf_skb_ancestor_cgroup_id(
        skb: *const u8,
        ancestor_level: u64,
    ) -> u64;

    /// `u64 bpf_sk_cgroup_id(void *sk)`: the kernel takes `sk` as a non-null
    /// socket (`ARG_PTR_TO_BTF_ID_SOCK_COMMON`) and answers its cgroup id.
    ///
    /// The kernel types the call through `bpf_sk_cgroup_id_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_BTF_ID_SOCK_COMMON`): the answer first, then
    /// the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sk_cgroup_id"
    )]
    safe fn bpf_sk_cgroup_id(sk: *const SockCommon) -> u64;

    /// `u64 bpf_sk_ancestor_cgroup_id(void *sk, int ancestor_level)`: the
    /// kernel takes `sk` as [`bpf_sk_cgroup_id`] takes it and answers the id
    /// of the ancestor cgroup at `ancestor_level`.
    ///
    /// The kernel types the call through `bpf_sk_ancestor_cgroup_id_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_BTF_ID_SOCK_COMMON`, `ARG_ANYTHING`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_sk_ancestor_cgroup_id"
    )]
    safe fn bpf_sk_ancestor_cgroup_id(
        sk: *const SockCommon,
        ancestor_level: u64,
    ) -> u64;

    /// `long bpf_skb_change_proto(struct sk_buff *skb, __be16 proto, u64
    /// flags)`: the kernel takes `skb` as the unmoved context and the rest
    /// as any values, changes the protocol of the packet and ends every
    /// packet pointer the program holds, in a local function as in its
    /// callers.
    ///
    /// The kernel types the call through `bpf_skb_change_proto_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_ANYTHING`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_change_proto"
    )]
    safe fn bpf_skb_change_proto(skb: *const u8, proto: u64, flags: u64)
    -> u64;

    /// `long bpf_redirect_peer(u32 ifindex, u64 flags)`: the `tc` helper
    /// takes any values and redirects the packet to the peer of `ifindex`.
    ///
    /// The kernel types the call through `bpf_redirect_peer_proto`
    /// (`RET_INTEGER`, `ARG_ANYTHING`, `ARG_ANYTHING`): the answer first, then
    /// the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_redirect_peer"
    )]
    safe fn bpf_redirect_peer(ifindex: u64, flags: u64) -> u64;

    /// `long bpf_xdp_output(void *ctx, struct bpf_map *map, u64 flags, void
    /// *data, u64 size)`: the tracing helper takes `ctx` as a `struct
    /// xdp_buff` pointer (`ARG_PTR_TO_BTF_ID`), `map` as a perf event array
    /// and `data` as readable memory of `size` bytes, and outputs the bytes
    /// with the low 32 bits of `flags` the CPU and the high 32 bits the
    /// length of the packet appended.
    ///
    /// The kernel types the call through `bpf_xdp_output_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_BTF_ID`, `ARG_CONST_MAP_PTR`, `ARG_ANYTHING`,
    /// `ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`): the answer
    /// first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_xdp_output"
    )]
    safe fn bpf_xdp_output(
        ctx: *const u8,
        map: *const BpfMap,
        flags: u64,
        data: *const u8,
        size: u64,
    ) -> u64;

    /// `int bpf_xdp_metadata_rx_hash(const struct xdp_md *ctx, u32 *hash,
    /// enum xdp_rss_hash_type *rss_type)`: the XDP metadata kfunc takes `ctx`
    /// as the unmoved context and `hash` and `rss_type` as 4 writable bytes
    /// each, and writes the receive hash of the packet.
    ///
    /// The kernel registers the kfunc through `XDP_METADATA_KFUNC`, with no
    /// flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_xdp_metadata_rx_hash"
    )]
    safe fn bpf_xdp_metadata_rx_hash(
        ctx: *const u8,
        hash: *mut u32,
        rss_type: *mut u32,
    ) -> u64;

    /// `int bpf_skb_set_xfrm_info(struct __sk_buff *skb_ctx, const struct
    /// bpf_xfrm_info *from)`: the `tc` kfunc takes `skb_ctx` as the unmoved
    /// context and `from` as 8 readable bytes (`if_id` 0, `link` 4).
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_skb_set_xfrm_info"
    )]
    safe fn bpf_skb_set_xfrm_info(skb_ctx: *const u8, from: *const u8) -> u64;

    /// `int bpf_skb_get_xfrm_info(struct __sk_buff *skb_ctx, struct
    /// bpf_xfrm_info *to)`: the `tc` kfunc takes `skb_ctx` as the unmoved
    /// context and `to` as 8 writable bytes.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_skb_get_xfrm_info"
    )]
    safe fn bpf_skb_get_xfrm_info(skb_ctx: *const u8, to: *mut u8) -> u64;

    /// `long bpf_skb_ecn_set_ce(struct sk_buff *skb)`: the kernel takes `skb`
    /// as the unmoved context and sets the congestion mark of the packet.
    ///
    /// The kernel types the call through `bpf_skb_ecn_set_ce_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`): the answer first, then the arguments
    /// in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_ecn_set_ce"
    )]
    safe fn bpf_skb_ecn_set_ce(skb: *const u8) -> u64;

    /// `long bpf_skb_change_type(struct sk_buff *skb, u32 type)`: the kernel
    /// takes `skb` as the unmoved context and `type` as any value, and sets
    /// the packet type of the packet.
    ///
    /// The kernel types the call through `bpf_skb_change_type_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_change_type"
    )]
    safe fn bpf_skb_change_type(skb: *const u8, ty: u64) -> u64;

    /// `struct flow_offload_tuple_rhash *bpf_xdp_flow_lookup(struct xdp_md
    /// *ctx, struct bpf_fib_lookup *fib_tuple, struct bpf_flowtable_opts
    /// *opts, u32 opts_len)`: the XDP kfunc takes `ctx` as the unmoved
    /// context, `fib_tuple` as the 64 bytes of `struct bpf_fib_lookup` and
    /// `opts` as `opts_len` writable bytes (`error` 0), and answers null or
    /// the flowtable entry of the tuple.
    ///
    /// The kernel registers the kfunc with `KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_xdp_flow_lookup"
    )]
    safe fn bpf_xdp_flow_lookup(
        ctx: *const u8,
        fib_tuple: *mut u8,
        opts: *mut u8,
        opts_len: u64,
    ) -> *const u8;

    /// `long bpf_redirect_neigh(u32 ifindex, struct bpf_redir_neigh *params,
    /// int plen, u64 flags)`: the `tc` helper takes `params` as null or
    /// readable memory of `plen` bytes (`ARG_PTR_TO_MEM_OR_NULL | MEM_RDONLY`,
    /// `ARG_CONST_SIZE_OR_ZERO`) and redirects the packet through the
    /// neighbour of `ifindex`.
    ///
    /// The kernel types the call through `bpf_redirect_neigh_proto`
    /// (`RET_INTEGER`, `ARG_ANYTHING`, `ARG_PTR_TO_MEM | PTR_MAYBE_NULL |
    /// MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_redirect_neigh"
    )]
    safe fn bpf_redirect_neigh(
        ifindex: u64,
        params: *const u8,
        plen: u64,
        flags: u64,
    ) -> u64;

    /// `int bpf_icmp_send(struct __sk_buff *skb_ctx, int type, int code)`:
    /// the kfunc of the `cgroup_skb` programs takes `skb_ctx` as the unmoved
    /// context and sends the ICMP error `type`/`code` for the packet.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_icmp_send"
    )]
    safe fn bpf_icmp_send(skb_ctx: *const u8, ty: u64, code: u64) -> u64;

    /// `int bpf_xdp_metadata_rx_timestamp(const struct xdp_md *ctx, __u64
    /// *timestamp)`: the XDP metadata kfunc takes `ctx` as the unmoved
    /// context and `timestamp` as 8 writable bytes, and writes the receive
    /// timestamp of the packet.
    ///
    /// The kernel registers the kfunc through `XDP_METADATA_KFUNC`, with no
    /// flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_xdp_metadata_rx_timestamp"
    )]
    safe fn bpf_xdp_metadata_rx_timestamp(
        ctx: *const u8,
        timestamp: *mut u64,
    ) -> u64;

    /// `int bpf_xdp_metadata_rx_vlan_tag(const struct xdp_md *ctx, __be16
    /// *vlan_proto, __u16 *vlan_tci)`: the XDP metadata kfunc takes `ctx` as
    /// the unmoved context and `vlan_proto` and `vlan_tci` as 2 writable
    /// bytes each, and writes the VLAN tag of the packet.
    ///
    /// The kernel registers the kfunc through `XDP_METADATA_KFUNC`, with no
    /// flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_xdp_metadata_rx_vlan_tag"
    )]
    safe fn bpf_xdp_metadata_rx_vlan_tag(
        ctx: *const u8,
        vlan_proto: *mut u16,
        vlan_tci: *mut u16,
    ) -> u64;

    /// `long bpf_lwt_seg6_store_bytes(struct sk_buff *skb, u32 offset, const
    /// void *from, u32 len)`: the kernel takes `skb` as the unmoved context
    /// and `from` as readable memory of `len` bytes (`ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE`), writes the bytes into the flags, the tag
    /// or the TLVs of the segment routing header at `offset`, and ends every
    /// packet pointer the program holds.
    ///
    /// The kernel types the call through `bpf_lwt_seg6_store_bytes_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE`): the answer first, then the arguments in
    /// order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_lwt_seg6_store_bytes"
    )]
    safe fn bpf_lwt_seg6_store_bytes(
        skb: *const u8,
        offset: u64,
        from: *const u8,
        len: u64,
    ) -> u64;

    /// `long bpf_lwt_seg6_adjust_srh(struct sk_buff *skb, u32 offset, s32
    /// delta)`: the kernel takes `skb` as the unmoved context, grows or
    /// shrinks the TLV area of the segment routing header by `delta` bytes at
    /// `offset`, and ends every packet pointer the program holds.
    ///
    /// The kernel types the call through `bpf_lwt_seg6_adjust_srh_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_ANYTHING`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_lwt_seg6_adjust_srh"
    )]
    safe fn bpf_lwt_seg6_adjust_srh(
        skb: *const u8,
        offset: u64,
        delta: u64,
    ) -> u64;

    /// `long bpf_lwt_seg6_action(struct sk_buff *skb, u32 action, void
    /// *param, u32 param_len)`: the kernel takes `skb` as the unmoved context
    /// and `param` as readable memory of `param_len` bytes (`ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE`), applies the `seg6local` action, and ends
    /// every packet pointer the program holds.
    ///
    /// The kernel types the call through `bpf_lwt_seg6_action_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE`): the answer first, then the arguments in
    /// order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_lwt_seg6_action"
    )]
    safe fn bpf_lwt_seg6_action(
        skb: *const u8,
        action: u64,
        param: *const u8,
        param_len: u64,
    ) -> u64;

    /// `long bpf_skb_set_tstamp(struct __sk_buff *skb, __u64 tstamp, __u32
    /// tstamp_type)`: the kernel takes `skb` as the unmoved context and sets
    /// `skb->tstamp` and `skb->tstamp_type`, answering 0 or `-EINVAL` for a
    /// type the kernel leaves out.
    ///
    /// The kernel types the call through `bpf_skb_set_tstamp_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_ANYTHING`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_set_tstamp"
    )]
    safe fn bpf_skb_set_tstamp(
        skb: *const u8,
        tstamp: u64,
        tstamp_type: u64,
    ) -> u64;

    /// `long bpf_skb_set_tunnel_key(struct sk_buff *skb, struct
    /// bpf_tunnel_key *key, u32 size, u64 flags)`: the kernel takes `skb` as
    /// the unmoved context and `key` as readable memory of `size` bytes
    /// (`ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE`), and sets the tunnel
    /// metadata of the packet, answering 0 or a negative error.
    ///
    /// The kernel types the call through `bpf_skb_set_tunnel_key_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE`, `ARG_ANYTHING`): the answer first, then the arguments in
    /// order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_set_tunnel_key"
    )]
    safe fn bpf_skb_set_tunnel_key(
        skb: *const u8,
        key: *const u8,
        size: u64,
        flags: u64,
    ) -> u64;

    /// `s64 bpf_tcp_raw_gen_syncookie_ipv4(struct iphdr *iph, struct tcphdr
    /// *th, u32 th_len)`: the kernel takes `iph` as 20 readable bytes
    /// (`ARG_PTR_TO_FIXED_SIZE_MEM | MEM_RDONLY`, `sizeof(struct iphdr)`) and
    /// `th` as readable memory of `th_len` bytes (`ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`), and answers the SYN cookie in
    /// the low 32 bits and the MSS in the high bits, or a negative error.
    ///
    /// The kernel types the call through `bpf_tcp_raw_gen_syncookie_ipv4_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_FIXED_SIZE_MEM | MEM_RDONLY`,
    /// `ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`): the answer
    /// first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_tcp_raw_gen_syncookie_ipv4"
    )]
    safe fn bpf_tcp_raw_gen_syncookie_ipv4(
        iph: *const u8,
        th: *const u8,
        th_len: u64,
    ) -> u64;

    /// `s64 bpf_tcp_raw_gen_syncookie_ipv6(struct ipv6hdr *iph, struct tcphdr
    /// *th, u32 th_len)`: the kernel takes `iph` as 40 readable bytes
    /// (`sizeof(struct ipv6hdr)`) and `th` as readable memory of `th_len`
    /// bytes, and answers the SYN cookie or a negative error.
    ///
    /// The kernel types the call through `bpf_tcp_raw_gen_syncookie_ipv6_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_FIXED_SIZE_MEM | MEM_RDONLY`,
    /// `ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`): the answer
    /// first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_tcp_raw_gen_syncookie_ipv6"
    )]
    safe fn bpf_tcp_raw_gen_syncookie_ipv6(
        iph: *const u8,
        th: *const u8,
        th_len: u64,
    ) -> u64;

    /// `long bpf_tcp_raw_check_syncookie_ipv6(struct ipv6hdr *iph, struct
    /// tcphdr *th)`: the kernel takes `iph` as 40 readable bytes and `th` as
    /// 20 readable bytes (`ARG_PTR_TO_FIXED_SIZE_MEM | MEM_RDONLY`), and
    /// answers 0 for a valid cookie of the ACK and a negative error otherwise.
    ///
    /// The kernel types the call through
    /// `bpf_tcp_raw_check_syncookie_ipv6_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_FIXED_SIZE_MEM | MEM_RDONLY`, `ARG_PTR_TO_FIXED_SIZE_MEM |
    /// MEM_RDONLY`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_tcp_raw_check_syncookie_ipv6"
    )]
    safe fn bpf_tcp_raw_check_syncookie_ipv6(
        iph: *const u8,
        th: *const u8,
    ) -> u64;

    /// `long bpf_skb_get_tunnel_key(struct sk_buff *skb, struct
    /// bpf_tunnel_key *key, u32 size, u64 flags)`: the kernel takes `skb` as
    /// the unmoved context and `key` as `size` bytes it writes
    /// (`ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`), and fills the tunnel
    /// metadata of the packet, answering 0 or a negative error.
    ///
    /// The kernel types the call through `bpf_skb_get_tunnel_key_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_PTR_TO_UNINIT_MEM`,
    /// `ARG_MEM_SIZE`, `ARG_ANYTHING`): the answer first, then the arguments in
    /// order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_get_tunnel_key"
    )]
    safe fn bpf_skb_get_tunnel_key(
        skb: *const u8,
        key: *mut u8,
        size: u64,
        flags: u64,
    ) -> u64;

    /// `long bpf_skb_set_tunnel_opt(struct sk_buff *skb, void *opt, u32
    /// size)`: the kernel takes `skb` as the unmoved context and `opt` as
    /// readable memory of `size` bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE`), and sets the tunnel options of the packet.
    ///
    /// The kernel types the call through `bpf_skb_set_tunnel_opt_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_set_tunnel_opt"
    )]
    safe fn bpf_skb_set_tunnel_opt(
        skb: *const u8,
        opt: *const u8,
        size: u64,
    ) -> u64;

    /// `long bpf_skb_get_tunnel_opt(struct sk_buff *skb, void *opt, u32
    /// size)`: the kernel takes `skb` as the unmoved context and `opt` as
    /// `size` bytes it writes (`ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`), and
    /// answers the length of the options or a negative error.
    ///
    /// The kernel types the call through `bpf_skb_get_tunnel_opt_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_PTR_TO_UNINIT_MEM`,
    /// `ARG_MEM_SIZE`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_get_tunnel_opt"
    )]
    safe fn bpf_skb_get_tunnel_opt(
        skb: *const u8,
        opt: *mut u8,
        size: u64,
    ) -> u64;

    /// `long bpf_l3_csum_replace(struct sk_buff *skb, u32 offset, u64 from,
    /// u64 to, u64 size)`: the kernel takes `skb` as the unmoved context,
    /// rewrites the layer 3 checksum at `offset`, and ends every packet
    /// pointer the program holds.
    ///
    /// The kernel types the call through `bpf_l3_csum_replace_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`, `ARG_ANYTHING`,
    /// `ARG_ANYTHING`, `ARG_ANYTHING`): the answer first, then the arguments in
    /// order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_l3_csum_replace"
    )]
    safe fn bpf_l3_csum_replace(
        skb: *const u8,
        offset: u64,
        from: u64,
        to: u64,
        size: u64,
    ) -> u64;

    /// `long bpf_skb_get_xfrm_state(struct sk_buff *skb, u32 index, struct
    /// bpf_xfrm_state *xfrm_state, u32 size, u64 flags)`: the kernel takes
    /// `skb` as the unmoved context and `xfrm_state` as `size` bytes it
    /// writes (`ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`), answering 0 or a
    /// negative error.
    ///
    /// The kernel types the call through `bpf_skb_get_xfrm_state_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_CTX`, `ARG_ANYTHING`,
    /// `ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`, `ARG_ANYTHING`): the answer
    /// first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skb_get_xfrm_state"
    )]
    safe fn bpf_skb_get_xfrm_state(
        skb: *const u8,
        index: u64,
        xfrm_state: *mut u8,
        size: u64,
        flags: u64,
    ) -> u64;

    /// `int bpf_skb_set_fou_encap(struct __sk_buff *skb_ctx, struct
    /// bpf_fou_encap *encap, int type)`: the kfunc takes `skb_ctx` as the
    /// context and `encap` as the 4 readable bytes of `struct bpf_fou_encap`,
    /// and sets the FOU or GUE encapsulation of the tunnel.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_skb_set_fou_encap"
    )]
    safe fn bpf_skb_set_fou_encap(
        skb_ctx: *const u8,
        encap: *mut u8,
        r#type: u64,
    ) -> u64;

    /// `int bpf_skb_get_fou_encap(struct __sk_buff *skb_ctx, struct
    /// bpf_fou_encap *encap)`: the kfunc takes `skb_ctx` as the context and
    /// `encap` as the 4 bytes of `struct bpf_fou_encap` it writes.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_skb_get_fou_encap"
    )]
    safe fn bpf_skb_get_fou_encap(skb_ctx: *const u8, encap: *mut u8) -> u64;

    /// `struct xfrm_state *bpf_xdp_get_xfrm_state(struct xdp_md *ctx, struct
    /// bpf_xfrm_state_opts *opts, u32 opts__sz)`: the kfunc takes `opts` as
    /// `opts__sz` readable bytes and answers a referenced `struct xfrm_state`
    /// or null (`KF_RET_NULL | KF_ACQUIRE`), which the program releases.
    ///
    /// The kernel registers the kfunc with `KF_RET_NULL | KF_ACQUIRE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_xdp_get_xfrm_state"
    )]
    safe fn bpf_xdp_get_xfrm_state(
        ctx: *const u8,
        opts: *mut u8,
        opts__sz: u64,
    ) -> Option<Referenced<'static, kernel::XfrmState>>;

    /// `void bpf_xdp_xfrm_state_release(struct xfrm_state *x)`: the kfunc
    /// releases the reference `bpf_xdp_get_xfrm_state` answers
    /// (`KF_RELEASE`).
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_xdp_xfrm_state_release"
    )]
    safe fn bpf_xdp_xfrm_state_release(
        x: Referenced<'static, kernel::XfrmState>,
    );

    /// `long bpf_csum_level(struct sk_buff *skb, u64 level)`: the kernel
    /// takes `skb` as the unmoved context and raises, lowers, resets or
    /// answers the checksum level of the packet.
    ///
    /// The kernel types the call through `bpf_csum_level_proto` (`RET_INTEGER`,
    /// `ARG_PTR_TO_CTX`, `ARG_ANYTHING`): the answer first, then the arguments
    /// in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_csum_level"
    )]
    safe fn bpf_csum_level(skb: *const u8, level: u64) -> u64;

    /// `long bpf_tcp_check_syncookie(void *sk, void *iph, u32 iph_len, struct
    /// tcphdr *th, u32 th_len)`: the kernel takes `sk` as a socket
    /// (`ARG_PTR_TO_BTF_ID_SOCK_COMMON`), `iph` and `th` as readable memory of
    /// `iph_len` and `th_len` bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE`), and answers 0 for a valid SYN cookie of the ACK.
    ///
    /// The kernel types the call through `bpf_tcp_check_syncookie_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_BTF_ID_SOCK_COMMON`, `ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE`, `ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_tcp_check_syncookie"
    )]
    safe fn bpf_tcp_check_syncookie(
        sk: *const SockCommon,
        iph: *const u8,
        iph_len: u64,
        th: *const u8,
        th_len: u64,
    ) -> u64;

    /// `s64 bpf_tcp_gen_syncookie(void *sk, void *iph, u32 iph_len, struct
    /// tcphdr *th, u32 th_len)`: the kernel takes its arguments the way
    /// [`bpf_tcp_check_syncookie`] takes them (`ARG_PTR_TO_BTF_ID_SOCK_COMMON`,
    /// `ARG_PTR_TO_MEM | MEM_RDONLY` with `ARG_MEM_SIZE` twice), and answers
    /// the SYN cookie of the SYN in the low 32 bits and its MSS in the high 16
    /// bits, or a negative error (`-ENOENT` where the listener sends no
    /// cookie).
    ///
    /// The kernel types the call through `bpf_tcp_gen_syncookie_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_BTF_ID_SOCK_COMMON`, `ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE`, `ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE`): the answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_tcp_gen_syncookie"
    )]
    safe fn bpf_tcp_gen_syncookie(
        sk: *const SockCommon,
        iph: *const u8,
        iph_len: u64,
        th: *const u8,
        th_len: u64,
    ) -> u64;

    /// `int bpf_crypto_encrypt(struct bpf_crypto_ctx *ctx, const struct
    /// bpf_dynptr *src, const struct bpf_dynptr *dst, const struct bpf_dynptr
    /// *siv__nullable)`: the kernel takes `ctx` as a trusted crypto context
    /// (a kptr the program loads inside its RCU region counts), `src` and
    /// `dst` as initialized dynptrs and `siv` as null or one, and the kfunc
    /// encrypts `src` into `dst`, answering `-EINVAL` where `dst` holds fewer
    /// bytes than `src`.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_crypto_encrypt"
    )]
    safe fn bpf_crypto_encrypt(
        ctx: &kernel::BpfCryptoCtx,
        src: *const u8,
        dst: *const u8,
        siv: *const u8,
    ) -> u64;

    /// `int bpf_crypto_decrypt(struct bpf_crypto_ctx *ctx, const struct
    /// bpf_dynptr *src, const struct bpf_dynptr *dst, const struct bpf_dynptr
    /// *siv__nullable)`: the form of [`bpf_crypto_encrypt`] that decrypts,
    /// under the same terms.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_crypto_decrypt"
    )]
    safe fn bpf_crypto_decrypt(
        ctx: &kernel::BpfCryptoCtx,
        src: *const u8,
        dst: *const u8,
        siv: *const u8,
    ) -> u64;

    /// `int bpf_get_file_xattr(struct file *file, const char *name__str,
    /// struct bpf_dynptr *value_p)`: the sleepable kfunc of `lsm.s`
    /// programs takes `file` as a trusted file, `name` as a constant string
    /// and `value_p` as an initialized dynptr, and reads the extended
    /// attribute `name` into it, answering its length or a negative error.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_get_file_xattr"
    )]
    safe fn bpf_get_file_xattr(
        file: &kernel::File,
        name: *const u8,
        value_p: *mut u8,
    ) -> u64;

    /// `int bpf_get_dentry_xattr(struct dentry *dentry, const char
    /// *name__str, struct bpf_dynptr *value_p)`: the form of
    /// [`bpf_get_file_xattr`] over a trusted dentry.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_get_dentry_xattr"
    )]
    safe fn bpf_get_dentry_xattr(
        dentry: &kernel::Dentry,
        name: *const u8,
        value_p: *mut u8,
    ) -> u64;

    /// `int bpf_set_dentry_xattr(struct dentry *dentry, const char
    /// *name__str, const struct bpf_dynptr *value_p, int flags)`: the
    /// sleepable kfunc takes `dentry` as a trusted dentry, `name` as a
    /// constant string and `value_p` as an initialized dynptr, and writes the
    /// attribute `name` of the `security.bpf.` namespace, answering a
    /// negative error for every other name; the kernel turns it into its
    /// `_locked` form inside the `inode_setxattr` and `inode_removexattr`
    /// hooks.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_set_dentry_xattr"
    )]
    safe fn bpf_set_dentry_xattr(
        dentry: *const u8,
        name: *const u8,
        value_p: *const u8,
        flags: u64,
    ) -> u64;

    /// `int bpf_remove_dentry_xattr(struct dentry *dentry, const char
    /// *name__str)`: the form of [`bpf_set_dentry_xattr`] that removes the
    /// attribute, under the same terms.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_remove_dentry_xattr"
    )]
    safe fn bpf_remove_dentry_xattr(dentry: *const u8, name: *const u8) -> u64;

    /// `int bpf_get_fsverity_digest(struct file *file, struct bpf_dynptr
    /// *digest_p)`: the kfunc takes `file` as a trusted file and `digest_p`
    /// as an initialized dynptr, and writes the `struct fsverity_digest` of
    /// the file into it, answering its length or a negative error.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_get_fsverity_digest"
    )]
    safe fn bpf_get_fsverity_digest(
        file: &kernel::File,
        digest_p: *mut u8,
    ) -> u64;

    /// `long bpf_task_under_cgroup(struct task_struct *task, struct cgroup
    /// *ancestor)`: the kfunc (`KF_RCU`) takes `task` and `ancestor` as
    /// trusted or RCU pointers and answers whether `task` runs in `ancestor`
    /// or below it.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_task_under_cgroup"
    )]
    safe fn bpf_task_under_cgroup(
        task: &kernel::TaskStruct,
        ancestor: &kernel::Cgroup,
    ) -> u64;

    /// `struct nf_conn___init *bpf_xdp_ct_alloc(struct xdp_md *xdp_ctx,
    /// struct bpf_sock_tuple *bpf_tuple, u32 tuple__sz, struct bpf_ct_opts
    /// *opts, u32 opts__sz)`: the XDP form of [`bpf_skb_ct_alloc`], with the
    /// same terms.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_xdp_ct_alloc"
    )]
    safe fn bpf_xdp_ct_alloc(
        xdp_ctx: *const u8,
        bpf_tuple: *mut u8,
        tuple_sz: u64,
        opts: *mut u8,
        opts_sz: u64,
    ) -> Option<Referenced<'static, kernel::NfConnInit>>;

    /// `void bpf_ct_set_timeout(struct nf_conn___init *nfct, u32 timeout)`:
    /// the kernel takes `nfct` as a reference to an allocated `struct
    /// nf_conn___init`, and the kfunc sets its timeout.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_ct_set_timeout"
    )]
    safe fn bpf_ct_set_timeout(nfct: &kernel::NfConnInit, timeout: u64);

    /// `int bpf_ct_change_timeout(struct nf_conn *nfct, u32 timeout)`: the
    /// kernel takes `nfct` as a reference to an inserted `struct nf_conn`,
    /// and the kfunc changes its timeout.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_ct_change_timeout"
    )]
    safe fn bpf_ct_change_timeout(nfct: &kernel::NfConn, timeout: u64) -> u64;

    /// `int bpf_ct_change_status(struct nf_conn *nfct, u32 status)`: the
    /// kernel takes `nfct` as a reference to an inserted `struct nf_conn`,
    /// and the kfunc changes its status bits.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_ct_change_status"
    )]
    safe fn bpf_ct_change_status(nfct: &kernel::NfConn, status: u64) -> u64;

    /// `int bpf_ct_set_nat_info(struct nf_conn___init *nfct, union
    /// nf_inet_addr *addr, int port, enum nf_nat_manip_type manip)`: the
    /// kernel takes `nfct` as a reference to an allocated `struct
    /// nf_conn___init` and `addr` as the 16 readable bytes of the address,
    /// and the kfunc sets the source or destination translation.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_ct_set_nat_info"
    )]
    safe fn bpf_ct_set_nat_info(
        nfct: &kernel::NfConnInit,
        addr: *const u8,
        port: u64,
        manip: u64,
    ) -> u64;

    /// `void css_rstat_updated(struct cgroup_subsys_state *css, int cpu)`:
    /// the kfunc takes `css` as a trusted cgroup state and marks its
    /// statistics of `cpu` for the next flush.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_css_rstat_updated"
    )]
    safe fn css_rstat_updated(css: &kernel::CgroupSubsysState, cpu: u64);

    /// `void css_rstat_flush(struct cgroup_subsys_state *css)`: the sleepable
    /// kfunc takes `css` as a trusted cgroup state and flushes the
    /// statistics of its subtree.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_css_rstat_flush"
    )]
    safe fn css_rstat_flush(css: &kernel::CgroupSubsysState);

    /// `void tcp_reno_cong_avoid(struct sock *sk, u32 ack, u32 acked)`: a
    /// kfunc of the `tcp_congestion_ops` programs, which takes `sk` as the
    /// trusted socket of the operator and grows the window the Reno way.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_tcp_reno_cong_avoid"
    )]
    safe fn tcp_reno_cong_avoid(sk: *mut u8, ack: u64, acked: u64);

    /// `u32 tcp_reno_undo_cwnd(struct sock *sk)`: a kfunc of the
    /// `tcp_congestion_ops` programs, which answers the window to restore.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_tcp_reno_undo_cwnd"
    )]
    safe fn tcp_reno_undo_cwnd(sk: *mut u8) -> u64;

    /// `u32 tcp_slow_start(struct tcp_sock *tp, u32 acked)`: a kfunc of the
    /// `tcp_congestion_ops` programs, which grows the window by `acked` up to
    /// the slow start threshold and answers the packets left over.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_tcp_slow_start"
    )]
    safe fn tcp_slow_start(tp: *mut u8, acked: u64) -> u64;

    /// `void tcp_cong_avoid_ai(struct tcp_sock *tp, u32 w, u32 acked)`: a
    /// kfunc of the `tcp_congestion_ops` programs, which grows the window by
    /// one for every `w` acknowledged packets.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_tcp_cong_avoid_ai"
    )]
    safe fn tcp_cong_avoid_ai(tp: *mut u8, w: u64, acked: u64);

    /// `long bpf_tcp_send_ack(void *tp, u32 rcv_nxt)`: a helper of the
    /// `tcp_congestion_ops` programs, which takes `tp` as a `struct
    /// tcp_sock` (`ARG_PTR_TO_BTF_ID`) and sends an acknowledgement of
    /// `rcv_nxt`.
    ///
    /// The kernel types the call through `bpf_tcp_send_ack_proto`
    /// (`RET_INTEGER`, `ARG_PTR_TO_BTF_ID`, `ARG_ANYTHING`): the answer first,
    /// then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_tcp_send_ack"
    )]
    safe fn bpf_tcp_send_ack(tp: *mut u8, rcv_nxt: u64) -> u64;

    /// `void bbr_init(struct sock *sk)`: the BBR operator, a kfunc of the
    /// `tcp_congestion_ops` programs.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bbr_init"
    )]
    safe fn bbr_init(sk: *mut u8);

    /// `void bbr_main(struct sock *sk, u32 ack, int flag, const struct
    /// rate_sample *rs)`: the BBR operator, a kfunc of the
    /// `tcp_congestion_ops` programs.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bbr_main"
    )]
    safe fn bbr_main(sk: *mut u8, ack: u64, flag: u64, rs: *const u8);

    /// `u32 bbr_sndbuf_expand(struct sock *sk)`: the BBR operator.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bbr_sndbuf_expand"
    )]
    safe fn bbr_sndbuf_expand(sk: *mut u8) -> u64;

    /// `u32 bbr_undo_cwnd(struct sock *sk)`: the BBR operator.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bbr_undo_cwnd"
    )]
    safe fn bbr_undo_cwnd(sk: *mut u8) -> u64;

    /// `void bbr_cwnd_event_tx_start(struct sock *sk)`: the BBR operator.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bbr_cwnd_event_tx_start"
    )]
    safe fn bbr_cwnd_event_tx_start(sk: *mut u8);

    /// `u32 bbr_ssthresh(struct sock *sk)`: the BBR operator.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bbr_ssthresh"
    )]
    safe fn bbr_ssthresh(sk: *mut u8) -> u64;

    /// `u32 bbr_min_tso_segs(struct sock *sk)`: the BBR operator.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bbr_min_tso_segs"
    )]
    safe fn bbr_min_tso_segs(sk: *mut u8) -> u64;

    /// `void bbr_set_state(struct sock *sk, u8 new_state)`: the BBR operator.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bbr_set_state"
    )]
    safe fn bbr_set_state(sk: *mut u8, new_state: u64);

    /// `void dctcp_init(struct sock *sk)`: the DCTCP operator, a kfunc of the
    /// `tcp_congestion_ops` programs.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_dctcp_init"
    )]
    safe fn dctcp_init(sk: *mut u8);

    /// `void dctcp_update_alpha(struct sock *sk, u32 flags)`: the DCTCP
    /// operator.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_dctcp_update_alpha"
    )]
    safe fn dctcp_update_alpha(sk: *mut u8, flags: u64);

    /// `void dctcp_cwnd_event(struct sock *sk, enum tcp_ca_event ev)`: the
    /// DCTCP operator.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_dctcp_cwnd_event"
    )]
    safe fn dctcp_cwnd_event(sk: *mut u8, ev: u64);

    /// `void dctcp_cwnd_event_tx_start(struct sock *sk)`: the DCTCP
    /// operator.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_dctcp_cwnd_event_tx_start"
    )]
    safe fn dctcp_cwnd_event_tx_start(sk: *mut u8);

    /// `u32 dctcp_ssthresh(struct sock *sk)`: the DCTCP operator.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_dctcp_ssthresh"
    )]
    safe fn dctcp_ssthresh(sk: *mut u8) -> u64;

    /// `u32 dctcp_cwnd_undo(struct sock *sk)`: the DCTCP operator.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_dctcp_cwnd_undo"
    )]
    safe fn dctcp_cwnd_undo(sk: *mut u8) -> u64;

    /// `void dctcp_state(struct sock *sk, u8 new_state)`: the DCTCP operator.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_dctcp_state"
    )]
    safe fn dctcp_state(sk: *mut u8, new_state: u64);

    /// `void cubictcp_init(struct sock *sk)`: the CUBIC operator, a kfunc of
    /// the `tcp_congestion_ops` programs.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_cubictcp_init"
    )]
    safe fn cubictcp_init(sk: *mut u8);

    /// `u32 cubictcp_recalc_ssthresh(struct sock *sk)`: the CUBIC operator.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_cubictcp_recalc_ssthresh"
    )]
    safe fn cubictcp_recalc_ssthresh(sk: *mut u8) -> u64;

    /// `void cubictcp_cong_avoid(struct sock *sk, u32 ack, u32 acked)`: the
    /// CUBIC operator.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_cubictcp_cong_avoid"
    )]
    safe fn cubictcp_cong_avoid(sk: *mut u8, ack: u64, acked: u64);

    /// `void cubictcp_state(struct sock *sk, u8 new_state)`: the CUBIC
    /// operator.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_cubictcp_state"
    )]
    safe fn cubictcp_state(sk: *mut u8, new_state: u64);

    /// `void cubictcp_cwnd_event_tx_start(struct sock *sk)`: the CUBIC
    /// operator.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_cubictcp_cwnd_event_tx_start"
    )]
    safe fn cubictcp_cwnd_event_tx_start(sk: *mut u8);

    /// `void cubictcp_acked(struct sock *sk, const struct ack_sample
    /// *sample)`: the CUBIC operator.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_cubictcp_acked"
    )]
    safe fn cubictcp_acked(sk: *mut u8, sample: *const u8);

    /// `void bpf_qdisc_bstats_update(struct Qdisc *sch, const struct sk_buff
    /// *skb)`: a kfunc of the `Qdisc_ops` programs, which adds `skb` to the
    /// byte and packet counters of `sch`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_qdisc_bstats_update"
    )]
    safe fn bpf_qdisc_bstats_update(sch: &kernel::Qdisc, skb: &kernel::SkBuff);

    /// `void bpf_qdisc_watchdog_schedule(struct Qdisc *sch, u64 expire, u64
    /// delta_ns)`: a kfunc of the `Qdisc_ops` programs, which schedules the
    /// watchdog of `sch` at `expire`.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_qdisc_watchdog_schedule"
    )]
    safe fn bpf_qdisc_watchdog_schedule(
        sch: &kernel::Qdisc,
        expire: u64,
        delta_ns: u64,
    );

    /// `u32 bpf_skb_get_hash(struct sk_buff *skb)`: a kfunc of the
    /// `Qdisc_ops` programs, which answers the flow key of `skb`
    /// (`skb->hash`).
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_skb_get_hash"
    )]
    safe fn bpf_skb_get_hash(skb: &kernel::SkBuff) -> u64;

    /// `struct mptcp_sock *bpf_skc_to_mptcp_sock(void *sk)`: the kernel takes
    /// `sk` the way [`bpf_skc_to_tcp_sock`] takes it and answers null or the
    /// `struct mptcp_sock` of `sk`.
    ///
    /// The kernel types the call through `bpf_skc_to_mptcp_sock_proto`
    /// (`RET_PTR_TO_BTF_ID_OR_NULL`, `ARG_PTR_TO_SOCK_COMMON`): the answer
    /// first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skc_to_mptcp_sock"
    )]
    safe fn bpf_skc_to_mptcp_sock(sk: *const SockCommon) -> *const u8;

    /// `struct unix_sock *bpf_skc_to_unix_sock(void *sk)`: the kernel takes
    /// `sk` the way [`bpf_skc_to_tcp_sock`] takes it and answers null or the
    /// `struct unix_sock` of `sk`.
    ///
    /// The kernel types the call through `bpf_skc_to_unix_sock_proto`
    /// (`RET_PTR_TO_BTF_ID_OR_NULL`, `ARG_PTR_TO_BTF_ID_SOCK_COMMON`): the
    /// answer first, then the arguments in order.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_helper_skc_to_unix_sock"
    )]
    safe fn bpf_skc_to_unix_sock(sk: *const SockCommon) -> *const u8;

    /// `void *bpf_percpu_obj_new_impl(u64 local_type_id__k, void
    /// *meta__ign)`: the form of [`bpf_percpu_obj_new`] the program spells
    /// with `NULL` for `meta`, which the kernel fills.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_percpu_obj_new_impl"
    )]
    safe fn bpf_percpu_obj_new_impl(
        local_type_id: u64,
        meta: *mut u8,
    ) -> Option<Referenced<'static, u8>>;

    /// `s32 scx_bpf_create_dsq(u64 dsq_id, s32 node)`: the kfunc
    /// (`KF_SLEEPABLE`), which the kernel admits in the sleepable operators
    /// of a `struct sched_ext_ops` and in `syscall` programs, creates the
    /// dispatch queue `dsq_id` on the NUMA node `node` (`-1` for any) and
    /// answers 0 or a negative error.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS | KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_create_dsq"
    )]
    safe fn scx_bpf_create_dsq(dsq_id: u64, node: u64) -> u64;

    /// `void scx_bpf_destroy_dsq(u64 dsq_id)`: the kfunc destroys the
    /// dispatch queue `dsq_id`.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_destroy_dsq"
    )]
    safe fn scx_bpf_destroy_dsq(dsq_id: u64);

    /// `bool scx_bpf_dsq_insert___v2(struct task_struct *p, u64 dsq_id, u64
    /// slice, u64 enq_flags)`, the kfunc the `scx_bpf_dsq_insert` wrapper of
    /// `compat.bpf.h` reaches on the 7.3 kernel: the kernel (`KF_RCU`) takes
    /// `p` as a trusted or RCU task, and the kfunc inserts `p` into the
    /// dispatch queue `dsq_id` with the slice `slice` (0 keeps the slice the
    /// task holds), answering false where the kernel refuses the insertion at
    /// run time (a bogus queue, a second insertion of one task) and ejects
    /// the scheduler.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS | KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_dsq_insert"
    )]
    safe fn scx_bpf_dsq_insert(
        p: &kernel::TaskStruct,
        dsq_id: u64,
        slice: u64,
        enq_flags: u64,
    ) -> u64;

    /// `bool __scx_bpf_dsq_insert_vtime(struct task_struct *p, struct
    /// scx_bpf_dsq_insert_vtime_args *args)`: the kernel (`KF_RCU`) takes `p`
    /// as a trusted or RCU task and `args` as the 32 readable bytes of
    /// `dsq_id`, `slice`, `vtime` and `enq_flags`, and the kfunc inserts `p`
    /// into the priority queue of the dispatch queue `dsq_id` at `vtime`.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS | KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc___scx_bpf_dsq_insert_vtime"
    )]
    safe fn __scx_bpf_dsq_insert_vtime(
        p: &kernel::TaskStruct,
        args: *const u8,
    ) -> u64;

    /// `s32 __scx_bpf_select_cpu_and(struct task_struct *p, const struct
    /// cpumask *cpus_allowed, struct scx_bpf_select_cpu_and_args *args)`: the
    /// kernel (`KF_RCU`) takes `p` as a trusted or RCU task, `cpus_allowed`
    /// as a trusted or RCU cpumask and `args` as the 24 readable bytes of
    /// `prev_cpu` (`s32` at 0), `wake_flags` (8) and `flags` (16), and the
    /// kfunc answers an idle CPU of `cpus_allowed` the task may run on, or a
    /// negative error.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS | KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc___scx_bpf_select_cpu_and"
    )]
    safe fn __scx_bpf_select_cpu_and(
        p: &kernel::TaskStruct,
        cpus_allowed: *const u8,
        args: *const u8,
    ) -> u64;

    /// `s32 scx_bpf_select_cpu_dfl(struct task_struct *p, s32 prev_cpu, u64
    /// wake_flags, bool *is_idle)`: the kernel (`KF_RCU`) takes `p` as a
    /// trusted or RCU task and `is_idle` as 1 writable byte, and the kfunc
    /// answers the CPU the default policy picks for `p`, writing into
    /// `is_idle` whether the CPU stands idle.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS | KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_select_cpu_dfl"
    )]
    safe fn scx_bpf_select_cpu_dfl(
        p: &kernel::TaskStruct,
        prev_cpu: u64,
        wake_flags: u64,
        is_idle: *mut bool,
    ) -> u64;

    /// `bool scx_bpf_dsq_move_to_local___v2(u64 dsq_id, u64 enq_flags)`, the
    /// kfunc the `scx_bpf_dsq_move_to_local` wrapper of `compat.bpf.h`
    /// reaches on the 7.3 kernel: the kfunc moves the first task of the
    /// dispatch queue `dsq_id` into the local queue of the dispatching CPU
    /// and answers whether it moved one.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_dsq_move_to_local"
    )]
    safe fn scx_bpf_dsq_move_to_local(dsq_id: u64, enq_flags: u64) -> u64;

    /// `void scx_bpf_kick_cpu(s32 cpu, u64 flags)`: the kfunc, which the
    /// kernel admits in the operators of a `struct sched_ext_ops` and in
    /// `syscall` and tracing programs and ends in the operators of any other
    /// `struct_ops` type (`calling kernel function scx_bpf_kick_cpu is not
    /// allowed`), kicks the CPU `cpu` into its scheduler.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_kick_cpu"
    )]
    safe fn scx_bpf_kick_cpu(cpu: u64, flags: u64);

    /// `struct task_struct *scx_bpf_dsq_peek(u64 dsq_id)`: the kfunc
    /// (`KF_RCU_PROTECTED | KF_RET_NULL`) answers null or the first task of
    /// the dispatch queue `dsq_id` as an RCU pointer, which the program checks
    /// against null before a load through it.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS | KF_RCU_PROTECTED
    /// | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_dsq_peek"
    )]
    safe fn scx_bpf_dsq_peek(dsq_id: u64) -> *const kernel::TaskStruct;

    /// `int bpf_iter_scx_dsq_new(struct bpf_iter_scx_dsq *it, u64 dsq_id, u64
    /// flags)`: the kernel takes `it` as the 48 bytes of an iterator of the
    /// frame the program holds unwritten, and the kfunc starts it over the
    /// dispatch queue `dsq_id`, answering 0 or a negative error; the program
    /// destroys it through [`bpf_iter_scx_dsq_destroy`] on every path.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS | KF_ITER_NEW |
    /// KF_RCU_PROTECTED`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_scx_dsq_new"
    )]
    safe fn bpf_iter_scx_dsq_new(it: *mut u8, dsq_id: u64, flags: u64) -> u64;

    /// `struct task_struct *bpf_iter_scx_dsq_next(struct bpf_iter_scx_dsq
    /// *it)`: the kfunc (`KF_ITER_NEXT | KF_RET_NULL`) answers null or the
    /// next task of the queue.
    ///
    /// The kernel registers the kfunc with `KF_ITER_NEXT | KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_scx_dsq_next"
    )]
    safe fn bpf_iter_scx_dsq_next(it: *mut u8) -> *const kernel::TaskStruct;

    /// `void bpf_iter_scx_dsq_destroy(struct bpf_iter_scx_dsq *it)`: the
    /// kfunc ends the iterator `it` holds.
    ///
    /// The kernel registers the kfunc with `KF_ITER_DESTROY`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_iter_scx_dsq_destroy"
    )]
    safe fn bpf_iter_scx_dsq_destroy(it: *mut u8);

    /// `void scx_bpf_exit_bstr(s64 exit_code, char *fmt, unsigned long long
    /// *data, u32 data__sz)`: the kernel takes `fmt` as a pointer to memory
    /// of the program and `data` as `data__sz` readable bytes, and the kfunc
    /// exits the scheduler with `exit_code` and the message `fmt` formats.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_exit_bstr"
    )]
    safe fn scx_bpf_exit_bstr(
        exit_code: u64,
        fmt: *const u8,
        data: *const u64,
        data_sz: u64,
    );

    /// `void scx_bpf_error_bstr(char *fmt, unsigned long long *data, u32
    /// data_len)`: the kernel takes `fmt` and `data` the way
    /// [`scx_bpf_exit_bstr`] takes them, and the kfunc ejects the scheduler
    /// with the error message `fmt` formats.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_error_bstr"
    )]
    safe fn scx_bpf_error_bstr(fmt: *const u8, data: *const u64, data_len: u64);

    /// `u32 scx_bpf_nr_node_ids(void)`: the kfunc answers the number of NUMA
    /// node ids.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_nr_node_ids"
    )]
    safe fn scx_bpf_nr_node_ids() -> u64;

    /// `int scx_bpf_cpu_node(s32 cpu)`: the kfunc answers the NUMA node of
    /// the CPU `cpu`.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_cpu_node"
    )]
    safe fn scx_bpf_cpu_node(cpu: u64) -> u64;

    /// `const struct cpumask *scx_bpf_get_online_cpumask(void)`: the kfunc
    /// (`KF_ACQUIRE`) answers a reference to the online cpumask, which the
    /// program releases through [`scx_bpf_put_cpumask`] on every path.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_get_online_cpumask"
    )]
    safe fn scx_bpf_get_online_cpumask() -> Referenced<'static, kernel::Cpumask>;

    /// `void scx_bpf_put_cpumask(const struct cpumask *cpumask)`: the kfunc
    /// (`KF_RELEASE`) releases a cpumask reference the program acquires.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_put_cpumask"
    )]
    safe fn scx_bpf_put_cpumask(cpumask: Referenced<'static, kernel::Cpumask>);

    /// `const struct cpumask *scx_bpf_get_idle_cpumask(void)`: the kfunc
    /// (`KF_ACQUIRE`) answers a reference to the idle cpumask, which the
    /// program releases through [`scx_bpf_put_idle_cpumask`] or
    /// [`scx_bpf_put_cpumask`] on every path.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS | KF_ACQUIRE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_get_idle_cpumask"
    )]
    safe fn scx_bpf_get_idle_cpumask() -> Referenced<'static, kernel::Cpumask>;

    /// `const struct cpumask *scx_bpf_get_idle_cpumask_node(int node)`: the
    /// kfunc (`KF_ACQUIRE`) answers a reference to the idle cpumask of the
    /// NUMA node `node`, released the way [`scx_bpf_get_idle_cpumask`]
    /// answers are.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS | KF_ACQUIRE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_get_idle_cpumask_node"
    )]
    safe fn scx_bpf_get_idle_cpumask_node(
        node: u64,
    ) -> Referenced<'static, kernel::Cpumask>;

    /// `void scx_bpf_put_idle_cpumask(const struct cpumask *cpumask)`: the
    /// kfunc (`KF_RELEASE`) releases an idle cpumask reference.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_put_idle_cpumask"
    )]
    safe fn scx_bpf_put_idle_cpumask(
        cpumask: Referenced<'static, kernel::Cpumask>,
    );

    /// `bool scx_bpf_test_and_clear_cpu_idle(s32 cpu)`: the kfunc clears the
    /// idle bit of the CPU `cpu` and answers whether it stood set.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_test_and_clear_cpu_idle"
    )]
    safe fn scx_bpf_test_and_clear_cpu_idle(cpu: u64) -> u64;

    /// `s32 scx_bpf_pick_idle_cpu(const cpumask_t *cpus_allowed, u64
    /// flags)`: the kernel (`KF_RCU`) takes `cpus_allowed` as a trusted or
    /// RCU cpumask, and the kfunc claims and answers an idle CPU of it, or a
    /// negative error.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS | KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_pick_idle_cpu"
    )]
    safe fn scx_bpf_pick_idle_cpu(cpus_allowed: *const u8, flags: u64) -> u64;

    /// `s32 scx_bpf_pick_idle_cpu_node(const cpumask_t *cpus_allowed, int
    /// node, u64 flags)`: [`scx_bpf_pick_idle_cpu`] within the NUMA node
    /// `node`.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS | KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_pick_idle_cpu_node"
    )]
    safe fn scx_bpf_pick_idle_cpu_node(
        cpus_allowed: *const u8,
        node: u64,
        flags: u64,
    ) -> u64;

    /// `s32 scx_bpf_pick_any_cpu_node(const cpumask_t *cpus_allowed, int
    /// node, u64 flags)`: the kfunc answers an idle CPU of `cpus_allowed`
    /// within the NUMA node `node` where one stands idle and any CPU of
    /// `cpus_allowed` otherwise, or a negative error.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS | KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_pick_any_cpu_node"
    )]
    safe fn scx_bpf_pick_any_cpu_node(
        cpus_allowed: *const u8,
        node: u64,
        flags: u64,
    ) -> u64;

    /// `s32 scx_bpf_task_cpu(const struct task_struct *p)`: the kernel
    /// (`KF_RCU`) takes `p` as a trusted or RCU task, and the kfunc answers
    /// the CPU it stands on.
    ///
    /// The kernel registers the kfunc with `KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_task_cpu"
    )]
    safe fn scx_bpf_task_cpu(p: &kernel::TaskStruct) -> u64;

    /// `struct task_struct *scx_bpf_cpu_curr(s32 cpu)`: the kfunc (`KF_RET_NULL
    /// | KF_RCU_PROTECTED`), which the kernel admits inside an RCU read region
    /// alone, answers null or the task running on the CPU `cpu`.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS | KF_RET_NULL |
    /// KF_RCU_PROTECTED`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_cpu_curr"
    )]
    safe fn scx_bpf_cpu_curr(cpu: u64) -> *const kernel::TaskStruct;

    /// `bool scx_bpf_task_set_dsq_vtime(struct task_struct *p, u64 vtime)`:
    /// the kernel (`KF_RCU`) takes `p` as a trusted or RCU task, and the
    /// kfunc sets its `scx.dsq_vtime`.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS | KF_RCU`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_task_set_dsq_vtime"
    )]
    safe fn scx_bpf_task_set_dsq_vtime(
        p: &kernel::TaskStruct,
        vtime: u64,
    ) -> u64;

    /// `u32 scx_bpf_nr_cids(void)`: the kfunc answers the number of CPU ids
    /// of the cid space.
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_nr_cids"
    )]
    safe fn scx_bpf_nr_cids() -> u64;

    /// `s32 scx_bpf_cid_to_cpu(s32 cid)`: the kfunc answers the CPU of the
    /// cid `cid`, or a negative error.
    ///
    /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_scx_bpf_cid_to_cpu"
    )]
    safe fn scx_bpf_cid_to_cpu(cid: u64) -> u64;

    /// `int bpf_binprm_set_interp(struct linux_binprm *bprm, const char *path,
    /// size_t path__sz)`: the kfunc (`KF_SLEEPABLE`), which the kernel admits
    /// in the `load` operator of a `struct binfmt_misc_ops` alone, takes
    /// `path` as `path__sz` readable bytes and selects the interpreter at that
    /// path for `bprm`, answering 0 or a negative error.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_binprm_set_interp"
    )]
    safe fn bpf_binprm_set_interp(
        bprm: *const u8,
        path: *const u8,
        path_sz: u64,
    ) -> u64;

    /// `int bpf_binprm_select_interp(struct linux_binprm *bprm, const char
    /// *name, size_t name__sz)`: the kfunc (`KF_SLEEPABLE`), admitted where
    /// [`bpf_binprm_set_interp`] stands, takes `name` as `name__sz` readable
    /// bytes and selects the interpreter the entry binds under that name.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_binprm_select_interp"
    )]
    safe fn bpf_binprm_select_interp(
        bprm: *const u8,
        name: *const u8,
        name_sz: u64,
    ) -> u64;

    /// `int bpf_binprm_set_flags(struct linux_binprm *bprm, enum
    /// bpf_binprm_flags flags)`: the kfunc (`KF_SLEEPABLE`), admitted where
    /// [`bpf_binprm_set_interp`] stands, sets the run flags of `bprm`
    /// (`BPF_BINPRM_TRANSPARENT` `1 << 3`, `BPF_BINPRM_LOADER` `1 << 4`).
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_binprm_set_flags"
    )]
    safe fn bpf_binprm_set_flags(bprm: *const u8, flags: u64) -> u64;

    /// `u64 bpf_skb_get_pay_offset(u64 r1, ...)`, `BPF_CALL_1` of `struct
    /// sk_buff *skb` (`net/core/filter.c`): the kernel function
    /// `convert_bpf_extensions` emits (`BPF_EMIT_CALL`) for the classic load
    /// `SKF_AD_OFF + SKF_AD_PAY_OFFSET`, `r1` holding the `struct sk_buff` of
    /// the context. It answers in `r0` the offset of the transport payload of
    /// `skb` (`skb_get_poff`), zero-extended from 32 bits, and the classic
    /// accumulator `A` takes its low 32 bits; the call leaves `r1` to `r5`
    /// unwritten for the instructions past it. `bpf_check_classic` admits the
    /// load wherever it stands, the eBPF verifier leaving the converted
    /// program unwalked.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_classic_bpf_skb_get_pay_offset"
    )]
    safe fn bpf_skb_get_pay_offset(skb: *const u8) -> u64;

    /// `u64 bpf_skb_get_nlattr(u64 r1, u64 r2, u64 r3, ...)`, `BPF_CALL_3` of
    /// `struct sk_buff *skb, u32 a, u32 x` (`net/core/filter.c`): the kernel
    /// function `convert_bpf_extensions` emits for `SKF_AD_OFF +
    /// SKF_AD_NLATTR`, with the context in `r1`, the classic `A` in `r2` and
    /// `X` in `r3`, each the zero-extended 32 bits of its register. It
    /// answers 0 for a nonlinear `skb`, for `skb->len` below the 4 bytes of
    /// `struct nlattr` and for `a` past `skb->len - 4`, and otherwise the
    /// offset from `skb->data` of the first attribute of type `x` at or past
    /// offset `a` (`nla_find`), or 0 where none stands there.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_classic_bpf_skb_get_nlattr"
    )]
    safe fn bpf_skb_get_nlattr(skb: *const u8, a: u64, x: u64) -> u64;

    /// `u64 bpf_skb_get_nlattr_nest(u64 r1, u64 r2, u64 r3, ...)`,
    /// `BPF_CALL_3` of `struct sk_buff *skb, u32 a, u32 x`: the kernel
    /// function of `SKF_AD_OFF + SKF_AD_NLATTR_NEST`, with the registers of
    /// [`bpf_skb_get_nlattr`]. It answers 0 under the bounds of
    /// [`bpf_skb_get_nlattr`], and for an attribute at `a` whose length
    /// (`nla_len`) passes `skb->len - a`, and otherwise the offset of the
    /// nested attribute of type `x` inside the attribute at `a`
    /// (`nla_find_nested`), or 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_classic_bpf_skb_get_nlattr_nest"
    )]
    safe fn bpf_skb_get_nlattr_nest(skb: *const u8, a: u64, x: u64) -> u64;

    /// `u64 bpf_get_raw_cpu_id(u64 r1, ...)`, `BPF_CALL_0`
    /// (`kernel/bpf/core.c`): the kernel function of `SKF_AD_OFF +
    /// SKF_AD_CPU`, which answers the number of the running processor
    /// (`raw_smp_processor_id`), below `nr_cpu_ids`, zero-extended from 32
    /// bits: `r0` holds an unsigned value in `[0, nr_cpu_ids - 1]`, the range
    /// the verifier gives the answer of [`bpf_get_smp_processor_id`]
    /// (`kernel/bpf/verifier.c:10477-10480`), within `[0, 127]` under the 128
    /// of `CONFIG_NR_CPUS` (`config.x86_64`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_classic_bpf_get_raw_cpu_id"
    )]
    safe fn bpf_get_raw_cpu_id() -> u64;

    /// `u64 bpf_skb_load_helper_8_no_cache(u64 r1, u64 r2, ...)`,
    /// `BPF_CALL_2` of `const struct sk_buff *skb, int offset`
    /// (`net/core/filter.c:261`): the kernel function `bpf_gen_ld_abs`
    /// (`:9392`) emits in place of a 1-byte legacy packet load, `r1` holding
    /// the context of `r6` and `r2` the offset. It answers the byte at
    /// `offset` of the packet, zero-extended, or `-EFAULT` where the packet
    /// ends before it, and the rewrite exits with `r0 = 0` on a negative
    /// answer (`BPF_JSGE r0, 0`); the call leaves `r1` to `r5` unwritten.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_classic_bpf_skb_load_helper_8_no_cache"
    )]
    safe fn bpf_skb_load_helper_8_no_cache(skb: *const u8, offset: u64) -> u64;

    /// `u64 bpf_skb_load_helper_16_no_cache(u64 r1, u64 r2, ...)`
    /// (`net/core/filter.c:286`): the call of
    /// [`bpf_skb_load_helper_8_no_cache`] for a 2-byte legacy load, answering
    /// the 2 bytes at `offset` in network order, zero-extended, or `-EFAULT`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_classic_bpf_skb_load_helper_16_no_cache"
    )]
    safe fn bpf_skb_load_helper_16_no_cache(skb: *const u8, offset: u64)
    -> u64;

    /// `u64 bpf_skb_load_helper_32_no_cache(u64 r1, u64 r2, ...)`
    /// (`net/core/filter.c:311`): the call of
    /// [`bpf_skb_load_helper_8_no_cache`] for a 4-byte legacy load, answering
    /// the 4 bytes at `offset` in network order, zero-extended, or `-EFAULT`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_classic_bpf_skb_load_helper_32_no_cache"
    )]
    safe fn bpf_skb_load_helper_32_no_cache(skb: *const u8, offset: u64)
    -> u64;

    /// `__u8 *hid_bpf_get_data(struct hid_bpf_ctx *ctx, unsigned int offset,
    /// const size_t rdwr_buf_size)`: the kfunc (`KF_RET_NULL`) takes `ctx` as
    /// the trusted, non-null context of the device (`&kernel::HidBpfCtx`, the
    /// argument of the operator lent through [`Trusted::get`] or the deref of
    /// the [`Referenced`] context [`hid_bpf_allocate_context`] answers, every
    /// kfunc pointer argument trusted, `kernel/bpf/verifier.c:12745` and
    /// `:13094`) and `rdwr_buf_size` as a constant, which sizes the answer,
    /// and answers null or `rdwr_buf_size` writable bytes of the report at
    /// `offset`.
    ///
    /// The kernel registers the kfunc with `KF_RET_NULL`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_hid_bpf_get_data"
    )]
    safe fn hid_bpf_get_data(
        ctx: &kernel::HidBpfCtx,
        offset: u64,
        rdwr_buf_size: u64,
    ) -> *mut u8;

    /// `struct hid_bpf_ctx *hid_bpf_allocate_context(unsigned int hid_id)`:
    /// the kfunc (`KF_ACQUIRE | KF_RET_NULL | KF_SLEEPABLE`) answers null or a
    /// reference to a context of the device `hid_id`, which the program
    /// releases through [`hid_bpf_release_context`] on every path.
    ///
    /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL |
    /// KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_hid_bpf_allocate_context"
    )]
    safe fn hid_bpf_allocate_context(
        hid_id: u64,
    ) -> Option<Referenced<'static, kernel::HidBpfCtx>>;

    /// `void hid_bpf_release_context(struct hid_bpf_ctx *ctx)`: the kfunc
    /// (`KF_RELEASE | KF_SLEEPABLE`) releases a context reference.
    ///
    /// The kernel registers the kfunc with `KF_RELEASE | KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_hid_bpf_release_context"
    )]
    safe fn hid_bpf_release_context(
        ctx: Referenced<'static, kernel::HidBpfCtx>,
    );

    /// `int hid_bpf_hw_request(struct hid_bpf_ctx *ctx, __u8 *buf, size_t
    /// buf__sz, enum hid_report_type rtype, enum hid_class_request
    /// reqtype)`: the kfunc (`KF_SLEEPABLE`) takes `ctx` as the trusted
    /// context of the device (`&kernel::HidBpfCtx`) and `buf` as `buf__sz`
    /// writable bytes, and runs the raw request on the device of `ctx`.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_hid_bpf_hw_request"
    )]
    safe fn hid_bpf_hw_request(
        ctx: &kernel::HidBpfCtx,
        buf: *mut u8,
        buf_sz: u64,
        rtype: u64,
        reqtype: u64,
    ) -> u64;

    /// `int hid_bpf_hw_output_report(struct hid_bpf_ctx *ctx, __u8 *buf,
    /// size_t buf__sz)`: the kfunc (`KF_SLEEPABLE`) takes `ctx` as the trusted
    /// context of the device (`&kernel::HidBpfCtx`) and sends `buf__sz` bytes
    /// of `buf` as an output report.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_hid_bpf_hw_output_report"
    )]
    safe fn hid_bpf_hw_output_report(
        ctx: &kernel::HidBpfCtx,
        buf: *mut u8,
        buf_sz: u64,
    ) -> u64;

    /// `int hid_bpf_input_report(struct hid_bpf_ctx *ctx, enum
    /// hid_report_type type, u8 *buf, const size_t buf__sz)`: the kfunc
    /// (`KF_SLEEPABLE`) takes `ctx` as the trusted context of the device
    /// (`&kernel::HidBpfCtx`) and injects `buf__sz` bytes of `buf` as an
    /// input report.
    ///
    /// The kernel registers the kfunc with `KF_SLEEPABLE`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_hid_bpf_input_report"
    )]
    safe fn hid_bpf_input_report(
        ctx: &kernel::HidBpfCtx,
        ty: u64,
        buf: *mut u8,
        buf_sz: u64,
    ) -> u64;

    /// `int hid_bpf_try_input_report(struct hid_bpf_ctx *ctx, enum
    /// hid_report_type type, u8 *buf, const size_t buf__sz)`: the
    /// non-sleepable form of [`hid_bpf_input_report`].
    ///
    /// The kernel registers the kfunc with no flags.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_kfunc_hid_bpf_try_input_report"
    )]
    safe fn hid_bpf_try_input_report(
        ctx: &kernel::HidBpfCtx,
        ty: u64,
        buf: *mut u8,
        buf_sz: u64,
    ) -> u64;
}

/// A map the loader creates before the load (`BPF_MAP_CREATE`), read as the
/// attributes of `union bpf_attr` the kernel creates it from: the map type
/// (`enum bpf_map_type`), `key_size`, `value_size`, `max_entries`,
/// `map_flags`, `map_extra` and, for a map of maps
/// (`BPF_MAP_TYPE_ARRAY_OF_MAPS`, `BPF_MAP_TYPE_HASH_OF_MAPS`), the inner map
/// whose attributes every map the outer map holds takes (`inner_map_fd`,
/// the `values` template of a BTF map definition). The loader takes them
/// from the BTF map definition of `.maps` (`__uint(type, ...)`,
/// `__type(key, ...)`, `__type(value, ...)`, `__uint(max_entries, ...)`,
/// `__uint(map_flags, ...)`, `__ulong(map_extra, ...)`, `__array(values,
/// ...)`), from the `create_map` calls of `test_verifier.c` or from the
/// `bpf_map_create` call of a `prog_tests/*.c` file, with the sizes libbpf
/// fixes (4 bytes of value for a map of maps and a program array).
///
/// libbpf fixes `max_entries` before it creates the map. A
/// `BPF_MAP_TYPE_PERF_EVENT_ARRAY` whose definition leaves `max_entries` at
/// 0 takes the count of possible processors (`map_set_def_max_entries`,
/// `tools/lib/bpf/libbpf.c:5626-5641`, `libbpf_num_possible_cpus`), so its
/// static at 0 reads as that count, 1 to the 128 of `CONFIG_NR_CPUS`
/// (`config.x86_64`); the inner map of a map of maps takes the same rule
/// (`libbpf.c:5444`). A `BPF_MAP_TYPE_RINGBUF` or
/// `BPF_MAP_TYPE_USER_RINGBUF` takes its `max_entries` rounded up to a
/// power-of-2 multiple of the 4096-byte page (`adjust_ringbuf_sz`,
/// `libbpf.c:2823-2852`, at `fill_map_from_def` and at
/// `bpf_map__set_max_entries`), and 0 stays 0. A map whose size the runner
/// sets before the load (`bpf_map__set_max_entries` of a `prog_tests/*.c`
/// file, the user ring buffer of `prog_tests/user_ringbuf.c` at
/// `getpagesize()` among them) takes that size in place of its definition.
///
/// The kernel holds the register a `ld_imm64` of `BPF_PSEUDO_MAP_FD` writes
/// (`r1 = map ll`) as `CONST_PTR_TO_MAP` of this map, and checks every
/// helper argument against these attributes: `ARG_PTR_TO_MAP_KEY` reads
/// `key_size` bytes, `ARG_PTR_TO_MAP_VALUE` reads `value_size` bytes,
/// `check_map_func_compatibility` pairs the map type with the helper, and a
/// lookup answers `PTR_TO_MAP_VALUE_OR_NULL` of `value_size` bytes (an array
/// map with a constant key below `max_entries` answers `PTR_TO_MAP_VALUE`),
/// read-only under `BPF_F_RDONLY_PROG` and write-only under
/// `BPF_F_WRONLY_PROG`; a lookup in a map of maps answers
/// `CONST_PTR_TO_MAP` of the inner map, or null.
#[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_ebpf_map")]
#[repr(C)]
struct BpfMap {
    r#type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    map_extra: u64,
    inner_map: Option<&'static BpfMap>,
    value: Option<extern "C" fn()>,
}

impl BpfMap {
    /// The map of type `r#type` with `max_entries` entries of `key_size`
    /// bytes of key and `value_size` bytes of value, created under
    /// `map_flags`.
    const fn new(
        r#type: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        map_flags: u32,
    ) -> Self {
        Self {
            r#type,
            key_size,
            value_size,
            max_entries,
            map_flags,
            map_extra: 0,
            inner_map: None,
            value: None,
        }
    }

    /// The map with `map_extra` set: the number of hash functions of a
    /// bloom filter, or the user address of an arena (`user_vm_start`).
    const fn extra(self, map_extra: u64) -> Self {
        Self { map_extra, ..self }
    }

    /// The map whose value carries the BTF of `V` (`__type(value, ...)` of a
    /// BTF map definition): a `#[repr(C)]` struct of `value_size` bytes whose
    /// special fields stand typed ([`Kptr`], [`BpfSpinLock`], [`BpfTimer`]
    /// and the rest), the record (`btf_record`, `btf_parse_fields`,
    /// `kernel/bpf/btf.c`) the kernel builds for the map and checks every
    /// access of a value against (`check_map_access`,
    /// `kernel/bpf/verifier.c`): an access that overlaps a special field
    /// other than through its kfuncs and helpers ends the load, a kptr field
    /// admits the 8-byte loads and the exchanges of its kind, and a helper
    /// that takes the value as memory ends where the record holds a special
    /// field in the bytes it reaches. The map records `V` through the
    /// function [`map_value`] instantiated at `V`.
    const fn value<V>(self) -> Self {
        Self {
            value: Some(map_value::<V>),
            ..self
        }
    }

    /// The map of maps whose every element takes the attributes of
    /// `inner_map`.
    const fn inner(self, inner_map: &'static BpfMap) -> Self {
        Self {
            inner_map: Some(inner_map),
            ..self
        }
    }
}

/// The value type a [`BpfMap`] carries ([`BpfMap::value`]): the map holds
/// this function instantiated at the `#[repr(C)]` struct of its value, the
/// type of `__type(value, ...)` the loader hands the kernel as the value
/// BTF of the map.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_map_value"
)]
extern "C" fn map_value<V>() {}

/// A referenced kptr field (`__kptr`, `BPF_KPTR_REF`) of a map value or of
/// an allocated object: the 8 bytes of null or of a pointer to `T` the map
/// owns. A load of the field answers an RCU pointer to `T` inside an RCU
/// read region and an untrusted one outside it, [`bpf_kptr_xchg`] moves
/// the reference in and out, a store ends the load (`store to referenced
/// kptr disallowed`), and every access off its 8 bytes ends the load
/// (`kptr access size must be BPF_DW`, `kptr access misaligned`).
#[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_ebpf_kptr")]
#[repr(transparent)]
struct Kptr<T>(u64, core::marker::PhantomData<fn() -> T>);

/// An untrusted kptr field (`__kptr_untrusted`, `BPF_KPTR_UNREF`): the 8
/// bytes of null or of a pointer to `T` the program stores and loads, a
/// load answering an untrusted pointer whose loads read the probe load the
/// kernel translates them to.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_kptr_untrusted"
)]
#[repr(transparent)]
struct KptrUntrusted<T>(u64, core::marker::PhantomData<fn() -> T>);

/// A per-CPU kptr field (`__percpu_kptr`, `BPF_KPTR_PERCPU`): the 8 bytes
/// of null or of a per-CPU object of `T` from `bpf_percpu_obj_new`, which
/// the program reaches through `bpf_this_cpu_ptr` and `bpf_per_cpu_ptr`.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_percpu_kptr"
)]
#[repr(transparent)]
struct PercpuKptr<T>(u64, core::marker::PhantomData<fn() -> T>);

/// A user pointer field (`__uptr`, `BPF_UPTR`) of a task storage value: the
/// 8 bytes of a pointer to user memory of `T` the user space pins, which
/// the program loads as memory of `T` or null and never stores (`store to
/// uptr disallowed`).
#[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_ebpf_uptr")]
#[repr(transparent)]
struct Uptr<T>(u64, core::marker::PhantomData<fn() -> T>);

/// A per-CPU kernel variable (`__ksym` of a symbol of `.data..percpu`): the
/// `ld_imm64` of `BPF_PSEUDO_BTF_ID` that names it holds the per-CPU pointer
/// of `T` (`PTR_TO_BTF_ID | MEM_PERCPU`, `__check_pseudo_btf_id`,
/// `kernel/bpf/verifier.c:18749`), which the program hands to
/// [`bpf_per_cpu_ptr`] and [`bpf_this_cpu_ptr`] (`ARG_PTR_TO_PERCPU_BTF_ID`).
/// Each answers the copy of one CPU (`RET_PTR_TO_MEM_OR_BTF_ID`,
/// `kernel/bpf/verifier.c:11169`): the BTF pointer of `T` where `T` is a
/// struct of [`kernel`], and the read-only memory of the size of `T`
/// (`PTR_TO_MEM | MEM_RDONLY`, `mem_size`) for every other type. A load or a
/// store through the per-CPU pointer itself ends the load (`R1 is
/// ptr_rq access percpu memory: off=0`, `kernel/bpf/verifier.c:6040`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_ksym_percpu"
)]
#[repr(transparent)]
struct PerCpu<T>(core::mem::MaybeUninit<T>);

impl<T> PerCpu<T> {
    /// The symbol, whose copies the kernel holds and the loader resolves.
    const fn new() -> Self {
        Self(core::mem::MaybeUninit::uninit())
    }
}

/// A byte the source types as a scalar (`u8`, `__u8`, `unsigned char`): the
/// pointee of a pointer argument of a global function, which
/// `btf_prepare_func_args` (`kernel/bpf/btf.c:8255`) types as null or the 1
/// byte of memory (`ARG_PTR_TO_MEM | PTR_MAYBE_NULL`, `mem_size` 1), apart
/// from the byte pointer `*mut u8` that spells `void *`.
#[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_ebpf_u8")]
#[repr(transparent)]
struct U8(u8);

/// `struct bpf_spin_lock` (`include/uapi/linux/bpf.h`, 4 bytes): the lock
/// of a map value or an allocated object, one per value, which the program
/// reaches through [`bpf_spin_lock`] and [`bpf_spin_unlock`] alone
/// (`bpf_spin_lock cannot be accessed directly by load/store`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_spin_lock"
)]
#[repr(C, align(4))]
struct BpfSpinLock(u32);

/// `struct bpf_res_spin_lock` (`include/asm-generic/rqspinlock.h:29`, 4
/// bytes, aligned to the 4 bytes of `struct rqspinlock` on x86-64): the
/// resilient lock of a map value or an allocated object (`BPF_RES_SPIN_LOCK`),
/// one per value, which the program reaches through `bpf_res_spin_lock` and
/// `bpf_res_spin_unlock` (and their `irqsave` forms) alone, an access of its
/// bytes ending the load the way an access of a [`BpfSpinLock`] does.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_res_spin_lock"
)]
#[repr(C, align(4))]
struct BpfResSpinLock(u32);

/// `struct bpf_timer` (`include/uapi/linux/bpf.h`, 16 bytes, aligned to 8):
/// the timer of a map value, which the program reaches through the
/// `bpf_timer_*` helpers alone.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_timer"
)]
#[repr(C, align(8))]
struct BpfTimer([u64; 2]);

/// `struct bpf_wq` (`include/uapi/linux/bpf.h`, 16 bytes, aligned to 8):
/// the workqueue of a map value, which the program reaches through the
/// `bpf_wq_*` kfuncs alone.
#[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_ebpf_wq")]
#[repr(C, align(8))]
struct BpfWq([u64; 2]);

/// `struct bpf_task_work` (`include/uapi/linux/bpf.h`, 8 bytes, aligned to
/// 8): the task work of a map value, which the program reaches through the
/// `bpf_task_work_schedule_*` kfuncs alone.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_task_work"
)]
#[repr(C, align(8))]
struct BpfTaskWork(u64);

/// `struct bpf_refcount` (`include/uapi/linux/bpf.h`, 4 bytes): the
/// reference count of an allocated object, which `bpf_refcount_acquire`
/// reaches alone.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_refcount"
)]
#[repr(C, align(4))]
struct BpfRefcount(u32);

/// `struct bpf_list_head` (`include/uapi/linux/bpf.h`, 16 bytes, aligned to
/// 8) of a list of `T` (`__contains(T, node)`), each element linked through
/// the [`BpfListNode`] at `NODE` of `T`, guarded by the [`BpfSpinLock`] of
/// the same value.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_list_head"
)]
#[repr(C, align(8))]
struct BpfListHead<T, const NODE: usize>(
    [u64; 2],
    core::marker::PhantomData<fn() -> T>,
);

/// `struct bpf_list_node` (`include/uapi/linux/bpf.h`, 24 bytes, aligned to
/// 8): the link of an allocated object in a list.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_list_node"
)]
#[repr(C, align(8))]
struct BpfListNode([u64; 3]);

/// `struct bpf_rb_root` (`include/uapi/linux/bpf.h`, 16 bytes, aligned to
/// 8) of a red-black tree of `T` (`__contains(T, node)`), each element
/// linked through the [`BpfRbNode`] at `NODE` of `T`, guarded by the
/// [`BpfSpinLock`] of the same value.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_rb_root"
)]
#[repr(C, align(8))]
struct BpfRbRoot<T, const NODE: usize>(
    [u64; 2],
    core::marker::PhantomData<fn() -> T>,
);

/// `struct bpf_rb_node` (`include/uapi/linux/bpf.h`, 32 bytes, aligned to
/// 8): the link of an allocated object in a red-black tree.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_rb_node"
)]
#[repr(C, align(8))]
struct BpfRbNode([u64; 4]);

/// The kernel structs the programs read through BTF (`PTR_TO_BTF_ID`), each
/// under the compiler identity `polyasm_ebpf_btf_<struct name>` and the
/// CamelCase of its C name, laid out as the configured 7.3 tree lays them out
/// (`/mnt/build/sigbpf-generalization/kernel73-build`: x86-64, `CONFIG_NR_CPUS`
/// 64, lock debugging off) with the options of
/// `tools/testing/selftests/bpf/config` and
/// `tools/testing/selftests/sched_ext/config` set over it, each option the
/// two files set defined over `include/generated/autoconf.h` of the tree.
/// Each field a program reads stands at its offset in the
/// width of its kernel type: a pointer field holds the 8 bytes of the kernel
/// address (`u64`), a `bool`, an `enum` and a bitfield the bytes that hold
/// them, a member of a struct type the programs read into the struct of that
/// type, and a member of an unnamed struct type the struct named after its
/// parent and member (`InetConnectionSockIcskAck`). The bytes between the
/// fields stand as byte arrays named by their offset, so the size and the
/// alignment of each struct are those of the kernel struct. A program reaches a
/// field by name, and the loader relocates the access against the BTF of the
/// running kernel (CO-RE), so a body reads the field at `offset_of!` of its
/// struct: a trusted pointer (the answer of `bpf_get_current_task_btf`, a task
/// argument of a BTF program) reads as a reference to the struct, through which
/// the kernel admits loads alone (`only read is supported`), and every other
/// BTF pointer reads as a raw pointer to the struct whose loads read the probe
/// load the kernel translates them to; a load past the size of the struct ends
/// (`access beyond struct task_struct`).
mod kernel {
    /// `struct ack_sample` (`include/net/tcp.h`, 12 bytes, aligned to 4):
    /// `rtt_us` 4.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_ack_sample"
    )]
    #[repr(C, align(4))]
    pub(super) struct AckSample {
        _at_0: [u8; 4],
        pub(super) rtt_us: i32,
        _at_8: [u8; 4],
    }

    /// `struct block_device` (`include/linux/blk_types.h`, 952 bytes, aligned
    /// to 8): `bd_dev` 52.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_block_device"
    )]
    #[repr(C, align(8))]
    pub(super) struct BlockDevice {
        _at_0: [u8; 52],
        pub(super) bd_dev: u32,
        _at_56: [u8; 896],
    }

    /// `struct bpf_array` (`include/linux/bpf.h`, 288 bytes, aligned to 8):
    /// `map` 0, `elem_size` 272.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_array"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfArray {
        pub(super) map: BpfMap,
        pub(super) elem_size: u32,
        _at_276: [u8; 12],
    }

    /// `union bpf_attr` (`include/uapi/linux/bpf.h`, 168 bytes, aligned to
    /// 8): `view` 0, the union itself, [`BpfAttrView`]. The compiler identity
    /// stands on this struct, which holds the union as its one member, since
    /// a Rust union carries no diagnostic item.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_attr"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfAttr {
        pub(super) view: BpfAttrView,
    }

    /// The members of `union bpf_attr` (168 bytes, aligned to 8) the
    /// commands of `bpf(2)` read, each at 0: `map_elem`, the unnamed struct
    /// of the `BPF_MAP_*_ELEM` and `BPF_MAP_FREEZE` commands, and
    /// `raw_tracepoint`, the member of `BPF_RAW_TRACEPOINT_OPEN`; `_bytes`
    /// spans the 168 bytes of the union. A program reaches a member of the
    /// unnamed struct by its own name (`attr->value`), which reads as the
    /// member of the view that holds it (`attr.view.map_elem.value`), at the
    /// offset the 7.3 tree gives it inside the union.
    #[derive(Clone, Copy)]
    #[repr(C, align(8))]
    pub(super) union BpfAttrView {
        pub(super) map_elem: BpfAttrMapElem,
        pub(super) raw_tracepoint: BpfAttrRawTracepoint,
        _bytes: [u8; 168],
    }

    /// The unnamed struct of the map element commands of [`BpfAttr`] (32
    /// bytes, aligned to 8): `map_fd` 0, `key` 8 (the user address of the
    /// key), `value` 16 (the user address of the value, the unnamed union it
    /// forms with `next_key`, the user address of the next key) and `flags`
    /// 24.
    #[derive(Clone, Copy)]
    #[repr(C, align(8))]
    pub(super) struct BpfAttrMapElem {
        pub(super) map_fd: u32,
        _at_4: [u8; 4],
        pub(super) key: u64,
        pub(super) value: u64,
        pub(super) flags: u64,
    }

    /// The unnamed struct `raw_tracepoint` of [`BpfAttr`] (24 bytes, aligned
    /// to 8): `name` 0, the user address of the tracepoint name.
    #[derive(Clone, Copy)]
    #[repr(C, align(8))]
    pub(super) struct BpfAttrRawTracepoint {
        pub(super) name: u64,
        _at_8: [u8; 16],
    }

    /// `struct bpf_cgroup_storage_map` (`kernel/bpf/local_storage.c`, 304
    /// bytes, aligned to 8): `map` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_cgroup_storage_map"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfCgroupStorageMap {
        pub(super) map: BpfMap,
        _at_272: [u8; 32],
    }

    /// `struct bpf_cpumask` (`kernel/bpf/cpumask.c`, 16 bytes, aligned to 8):
    /// `cpumask` 0, `usage` 8 (`refcount_t`), the object
    /// `bpf_cpumask_create` allocates and the cpumask kfuncs take.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_cpumask"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfCpumask {
        pub(super) cpumask: Cpumask,
        pub(super) usage: i32,
        _at_12: [u8; 4],
    }

    /// `struct bpf_cpu_map` (`kernel/bpf/cpumap.c`, 280 bytes, aligned to 8):
    /// `map` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_cpu_map"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfCpuMap {
        pub(super) map: BpfMap,
        _at_272: [u8; 8],
    }

    /// `struct bpf_crypto_ctx` (`kernel/bpf/crypto.c`, 48 bytes, aligned to
    /// 8): `type` 0, `tfm` 8, `siv_len` 16, `rcu` 24, `usage` 40
    /// (`refcount_t`), the object `bpf_crypto_ctx_create` allocates.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_crypto_ctx"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfCryptoCtx {
        pub(super) r#type: u64,
        pub(super) tfm: u64,
        pub(super) siv_len: u32,
        _at_20: [u8; 4],
        pub(super) rcu: CallbackHead,
        pub(super) usage: i32,
        _at_44: [u8; 4],
    }

    /// `struct bpf_dtab` (`kernel/bpf/devmap.c`, 320 bytes, aligned to 8):
    /// `map` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_dtab"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfDtab {
        pub(super) map: BpfMap,
        _at_272: [u8; 48],
    }

    /// `struct bpf_dummy_ops_state` (`include/linux/bpf.h`, 4 bytes, aligned
    /// to 4): `val` 0, the bytes `bpf_dummy_ops_btf_struct_access`
    /// (`net/bpf/bpf_dummy_struct_ops.c`) admits stores into.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_dummy_ops_state"
    )]
    #[repr(C, align(4))]
    pub(super) struct BpfDummyOpsState {
        pub(super) val: i32,
    }

    /// `struct bpf_fentry_test_t` (`net/bpf/test_run.c:536`, 8 bytes, aligned
    /// to 8): `a` 0, the pointer to the next `struct bpf_fentry_test_t`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_fentry_test_t"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfFentryTestT {
        pub(super) a: u64,
    }

    /// `struct bpf_htab` (`kernel/bpf/hashtab.c`, 832 bytes, aligned to 64):
    /// `map` 0, `ma` 272, `count` 752 (`atomic_t`), `n_buckets` 760,
    /// `elem_size` 764.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_htab"
    )]
    #[repr(C, align(64))]
    pub(super) struct BpfHtab {
        pub(super) map: BpfMap,
        pub(super) ma: BpfMemAlloc,
        _at_352: [u8; 400],
        pub(super) count: i32,
        _at_756: [u8; 4],
        pub(super) n_buckets: u32,
        pub(super) elem_size: u32,
        _at_768: [u8; 64],
    }

    /// `struct bpf_iter_meta` (`include/linux/bpf.h`, 24 bytes, aligned to 8):
    /// `seq` 0, `seq_num` 16.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_iter_meta"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfIterMeta {
        pub(super) seq: u64,
        _at_8: [u8; 8],
        pub(super) seq_num: u64,
    }

    /// `struct bpf_key` (`include/linux/bpf.h:3852`, 16 bytes, aligned to 8):
    /// `key` 0, `has_ref` 8, the object `bpf_lookup_user_key` and
    /// `bpf_lookup_system_key` answer.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_key"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfKey {
        pub(super) key: u64,
        pub(super) has_ref: u8,
        _at_9: [u8; 7],
    }

    /// `struct bpf_ksock` (`net/core/bpf_ksock.c:25`, 72 bytes, aligned to
    /// 8): `sock` 0, `usage` 8 (`refcount_t`), `rwork` 16 (`struct
    /// rcu_work`, 56 bytes without `CONFIG_LOCKDEP`), the object
    /// `bpf_ksock_create` allocates.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_ksock"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfKsock {
        pub(super) sock: u64,
        pub(super) usage: i32,
        _at_12: [u8; 60],
    }

    /// `struct bpf_link` (`include/linux/bpf.h`, 80 bytes, aligned to 8): `id`
    /// 8.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_link"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfLink {
        _at_0: [u8; 8],
        pub(super) id: u32,
        _at_12: [u8; 68],
    }

    /// `struct bpf_local_storage_map` (`include/linux/bpf_local_storage.h`, 288
    /// bytes, aligned to 8): `map` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_local_storage_map"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfLocalStorageMap {
        pub(super) map: BpfMap,
        _at_272: [u8; 16],
    }

    /// `struct bpf_map` (`include/linux/bpf.h`, 272 bytes, aligned to 8):
    /// `map_type` 56, `key_size` 60, `value_size` 64, `max_entries` 68, `id`
    /// 84, `name` 120 (`BPF_OBJ_NAME_LEN` 16 bytes), `refcnt` 160, `usercnt`
    /// 168, `work` 176.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_map"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfMap {
        _at_0: [u8; 56],
        pub(super) map_type: u32,
        pub(super) key_size: u32,
        pub(super) value_size: u32,
        pub(super) max_entries: u32,
        _at_72: [u8; 12],
        pub(super) id: u32,
        _at_88: [u8; 32],
        pub(super) name: [u8; 16],
        _at_136: [u8; 24],
        pub(super) refcnt: i64,
        pub(super) usercnt: i64,
        pub(super) work: WorkStruct,
        _at_208: [u8; 64],
    }

    /// `struct bpf_mem_alloc` (`include/linux/bpf_mem_alloc.h`, 80 bytes,
    /// aligned to 8): `cache` 8.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_mem_alloc"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfMemAlloc {
        _at_0: [u8; 8],
        pub(super) cache: u64,
        _at_16: [u8; 64],
    }

    /// `struct bpf_mem_cache` (`kernel/bpf/memalloc.c`, 224 bytes, aligned to
    /// 8): `unit_size` 64, `free_by_rcu_ttrace` 184, `waiting_for_gp_ttrace`
    /// 192, `call_rcu_ttrace_in_progress` 216.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_mem_cache"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfMemCache {
        _at_0: [u8; 64],
        pub(super) unit_size: i32,
        _at_68: [u8; 116],
        pub(super) free_by_rcu_ttrace: LlistHead,
        pub(super) waiting_for_gp_ttrace: LlistHead,
        _at_200: [u8; 16],
        pub(super) call_rcu_ttrace_in_progress: i32,
        _at_220: [u8; 4],
    }

    /// `struct bpf_queue_stack` (`kernel/bpf/queue_stack_maps.c`, 288 bytes,
    /// aligned to 8): `map` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_queue_stack"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfQueueStack {
        pub(super) map: BpfMap,
        _at_272: [u8; 16],
    }

    /// `struct bpf_ringbuf` (`kernel/bpf/ringbuf.c`, 12288 bytes, aligned to
    /// 4096): `consumer_pos` 4096, `producer_pos` 8192.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_ringbuf"
    )]
    #[repr(C, align(4096))]
    pub(super) struct BpfRingbuf {
        _at_0: [u8; 4096],
        pub(super) consumer_pos: u64,
        _at_4104: [u8; 4088],
        pub(super) producer_pos: u64,
        _at_8200: [u8; 4088],
    }

    /// `struct bpf_ringbuf_map` (`kernel/bpf/ringbuf.c`, 280 bytes, aligned to
    /// 8): `map` 0, `rb` 272.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_ringbuf_map"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfRingbufMap {
        pub(super) map: BpfMap,
        pub(super) rb: u64,
    }

    /// `struct bpf_shtab` (`net/core/sock_map.c`, 360 bytes, aligned to 8):
    /// `map` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_shtab"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfShtab {
        pub(super) map: BpfMap,
        _at_272: [u8; 88],
    }

    /// `struct bpf_sk_buff_ptr` (`net/sched/bpf_qdisc.c`, 8 bytes, aligned to
    /// 8): `skb` 0, the `to_free` argument of the `enqueue` operator of
    /// `struct Qdisc_ops`, which `bpf_qdisc_is_valid_access` types
    /// `PTR_TO_BTF_ID | PTR_TRUSTED`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_sk_buff_ptr"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfSkBuffPtr {
        pub(super) skb: u64,
    }

    /// `struct bpf_sock_addr_kern` (`include/linux/filter.h`, 40 bytes, aligned
    /// to 8): `uaddr` 8, `uaddrlen` 32.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_sock_addr_kern"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfSockAddrKern {
        _at_0: [u8; 8],
        pub(super) uaddr: u64,
        _at_16: [u8; 16],
        pub(super) uaddrlen: u32,
        _at_36: [u8; 4],
    }

    /// `struct bpf_sock_ops_kern` (`include/linux/filter.h`, 64 bytes, aligned
    /// to 8): `sk` 0, `skb` 32.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_sock_ops_kern"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfSockOpsKern {
        pub(super) sk: u64,
        _at_8: [u8; 24],
        pub(super) skb: u64,
        _at_40: [u8; 24],
    }

    /// `struct bpf_testmod_btf_type_tag_1`
    /// (`tools/testing/selftests/bpf/test_kmods/bpf_testmod.c:458`, 4 bytes,
    /// aligned to 4): `a` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_testmod_btf_type_tag_1"
    )]
    #[repr(C, align(4))]
    pub(super) struct BpfTestmodBtfTypeTag1 {
        pub(super) a: i32,
    }

    /// `struct bpf_testmod_btf_type_tag_2`
    /// (`tools/testing/selftests/bpf/test_kmods/bpf_testmod.c:462`, 8 bytes,
    /// aligned to 8): `p` 0, the `__user` pointer to `struct
    /// bpf_testmod_btf_type_tag_1`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_testmod_btf_type_tag_2"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfTestmodBtfTypeTag2 {
        pub(super) p: u64,
    }

    /// `struct bpf_testmod_btf_type_tag_3`
    /// (`tools/testing/selftests/bpf/test_kmods/bpf_testmod.c:466`, 8 bytes,
    /// aligned to 8): `p` 0, the `__percpu` pointer to `struct
    /// bpf_testmod_btf_type_tag_1`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_testmod_btf_type_tag_3"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfTestmodBtfTypeTag3 {
        pub(super) p: u64,
    }

    /// `struct bpf_testmod_ctx`
    /// (`tools/testing/selftests/bpf/test_kmods/bpf_testmod_kfunc.h:90`, 24
    /// bytes, aligned to 8): `rcu` 0, `usage` 16 (`refcount_t`), the object
    /// `bpf_testmod_ctx_create` allocates.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_testmod_ctx"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfTestmodCtx {
        pub(super) rcu: CallbackHead,
        pub(super) usage: i32,
        _at_20: [u8; 4],
    }

    /// `struct bpf_testmod_struct_arg_1`
    /// (`tools/testing/selftests/bpf/test_kmods/bpf_testmod.c:41`, 4 bytes,
    /// aligned to 4): `a` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_testmod_struct_arg_1"
    )]
    #[repr(C, align(4))]
    pub(super) struct BpfTestmodStructArg1 {
        pub(super) a: i32,
    }

    /// `struct bpf_testmod_struct_arg_3`
    /// (`tools/testing/selftests/bpf/test_kmods/bpf_testmod.c:49`, 4 bytes,
    /// aligned to 4): `a` 0, the flexible array `b` 4.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_testmod_struct_arg_3"
    )]
    #[repr(C, align(4))]
    pub(super) struct BpfTestmodStructArg3 {
        pub(super) a: i32,
        pub(super) b: [i32; 0],
    }

    /// `struct bpf_testmod_test_read_ctx`
    /// (`tools/testing/selftests/bpf/test_kmods/bpf_testmod.h:11`, 24 bytes,
    /// aligned to 8): `buf` 0, `off` 8, `len` 16, the second argument of the
    /// tracepoint `bpf_testmod_test_read` and the context of its `fentry`
    /// and `fexit` targets.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_testmod_test_read_ctx"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfTestmodTestReadCtx {
        _at_0: [u8; 16],
        pub(super) len: u64,
    }

    /// `struct bpf_testmod_test_write_ctx`
    /// (`tools/testing/selftests/bpf/test_kmods/bpf_testmod.h:17`, 24 bytes,
    /// aligned to 8): `buf` 0, `off` 8, `len` 16, the second argument of the
    /// tracepoint `bpf_testmod_test_write_bare_tp`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_testmod_test_write_ctx"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfTestmodTestWriteCtx {
        _at_0: [u8; 16],
        pub(super) len: u64,
    }

    /// `struct bpf_stab` (`net/core/sock_map.c`, 352 bytes, aligned to 8):
    /// `map` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_stab"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfStab {
        pub(super) map: BpfMap,
        _at_272: [u8; 80],
    }

    /// `struct bpf_stack_map` (`kernel/bpf/stackmap.c`, 312 bytes, aligned to
    /// 8): `map` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_stack_map"
    )]
    #[repr(C, align(8))]
    pub(super) struct BpfStackMap {
        pub(super) map: BpfMap,
        _at_272: [u8; 40],
    }

    /// `struct bpf_ws_lock` (`drivers/base/power/power.h`): the opaque object
    /// [`bpf_wakeup_sources_read_lock`] answers, which the kernel declares
    /// without a body. Its BTF holds no member, so the program loads nothing
    /// through it (`access beyond struct`) and hands it to
    /// [`bpf_wakeup_sources_read_unlock`] alone.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_bpf_ws_lock"
    )]
    #[repr(C)]
    pub(super) struct BpfWsLock {
        _opaque: [u8; 0],
    }

    /// `struct callback_head` (`include/linux/types.h`, 16 bytes, aligned to
    /// 8): `next` 0, `func` 8.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_callback_head"
    )]
    #[repr(C, align(8))]
    pub(super) struct CallbackHead {
        pub(super) next: u64,
        pub(super) func: u64,
    }

    /// `struct cgroup` (`include/linux/cgroup-defs.h`, 2176 bytes, aligned to
    /// 64): `self` 0, `level` 256, `kn` 296.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_cgroup"
    )]
    #[repr(C, align(64))]
    pub(super) struct Cgroup {
        pub(super) self_: CgroupSubsysState,
        _at_248: [u8; 8],
        pub(super) level: i32,
        _at_260: [u8; 36],
        pub(super) kn: u64,
        _at_304: [u8; 1872],
    }

    /// `struct cgroup_namespace` (`include/linux/cgroup_namespace.h`, 384
    /// bytes, aligned to 64): `root_cset` 336.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_cgroup_namespace"
    )]
    #[repr(C, align(64))]
    pub(super) struct CgroupNamespace {
        _at_0: [u8; 336],
        pub(super) root_cset: u64,
        _at_344: [u8; 40],
    }

    /// `struct cgroup_root` (`include/linux/cgroup-defs.h`, 6400 bytes, aligned
    /// to 64): `kf_root` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_cgroup_root"
    )]
    #[repr(C, align(64))]
    pub(super) struct CgroupRoot {
        pub(super) kf_root: u64,
        _at_8: [u8; 6392],
    }

    /// `struct cgroup_subsys` (`include/linux/cgroup-defs.h`, 256 bytes,
    /// aligned to 8): `id` 156, `root` 176.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_cgroup_subsys"
    )]
    #[repr(C, align(8))]
    pub(super) struct CgroupSubsys {
        _at_0: [u8; 156],
        pub(super) id: i32,
        _at_160: [u8; 16],
        pub(super) root: u64,
        _at_184: [u8; 72],
    }

    /// `struct cgroup_subsys_state` (`include/linux/cgroup-defs.h`, 248 bytes,
    /// aligned to 8): `cgroup` 0, `ss` 8, `rstat_cpu` 32 (a `__percpu`
    /// pointer to [`CssRstatCpu`]), `id` 72.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_cgroup_subsys_state"
    )]
    #[repr(C, align(8))]
    pub(super) struct CgroupSubsysState {
        pub(super) cgroup: u64,
        pub(super) ss: u64,
        _at_16: [u8; 16],
        pub(super) rstat_cpu: u64,
        _at_40: [u8; 32],
        pub(super) id: i32,
        _at_76: [u8; 172],
    }

    /// `struct cpumask` (`include/linux/cpumask_types.h`, 8 bytes, aligned
    /// to 8): `bits` 0, the 64 bits of `CONFIG_NR_CPUS`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_cpumask"
    )]
    #[repr(C, align(8))]
    pub(super) struct Cpumask {
        pub(super) bits: [u64; 1],
    }

    /// `struct cred` (`include/linux/cred.h`, 184 bytes, aligned to 8): `uid`
    /// 8, `cap_effective` 64.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_cred"
    )]
    #[repr(C, align(8))]
    pub(super) struct Cred {
        _at_0: [u8; 8],
        pub(super) uid: u32,
        _at_12: [u8; 52],
        pub(super) cap_effective: u64,
        _at_72: [u8; 112],
    }

    /// `struct css_rstat_cpu` (`include/linux/cgroup-defs.h`, 32 bytes,
    /// aligned to 8): `updated_children` 0, the per-CPU copy the `__percpu`
    /// `rstat_cpu` of [`CgroupSubsysState`] addresses.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_css_rstat_cpu"
    )]
    #[repr(C, align(8))]
    pub(super) struct CssRstatCpu {
        pub(super) updated_children: u64,
        _at_8: [u8; 24],
    }

    /// `struct css_set` (`include/linux/cgroup-defs.h`, 592 bytes, aligned to
    /// 8): `subsys` 0, `dfl_cgrp` 128.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_css_set"
    )]
    #[repr(C, align(8))]
    pub(super) struct CssSet {
        pub(super) subsys: [u64; 14],
        _at_112: [u8; 16],
        pub(super) dfl_cgrp: u64,
        _at_136: [u8; 456],
    }

    /// `struct dentry` (`include/linux/dcache.h`, 192 bytes, aligned to 8):
    /// `d_parent` 24, `d_name` 32, `d_inode` 48, `d_sb` 104.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_dentry"
    )]
    #[repr(C, align(8))]
    pub(super) struct Dentry {
        _at_0: [u8; 24],
        pub(super) d_parent: u64,
        pub(super) d_name: Qstr,
        pub(super) d_inode: u64,
        _at_56: [u8; 48],
        pub(super) d_sb: u64,
        _at_112: [u8; 80],
    }

    /// `struct dev_ifalias` (`include/linux/netdevice.h`, 16 bytes, aligned to
    /// 8): `rcuhead` 0, `ifalias` 16.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_dev_ifalias"
    )]
    #[repr(C, align(8))]
    pub(super) struct DevIfalias {
        pub(super) rcuhead: CallbackHead,
        pub(super) ifalias: [u8; 0],
    }

    /// `struct dma_buf` (`include/linux/dma-buf.h`, 232 bytes, aligned to 8):
    /// `size` 0, `file` 8, `exp_name` 64, `name` 72.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_dma_buf"
    )]
    #[repr(C, align(8))]
    pub(super) struct DmaBuf {
        pub(super) size: u64,
        pub(super) file: u64,
        _at_16: [u8; 48],
        pub(super) exp_name: u64,
        pub(super) name: u64,
        _at_80: [u8; 152],
    }

    /// `struct fastopen_queue` (`include/net/request_sock.h`, 40 bytes, aligned
    /// to 8): `max_qlen` 24.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_fastopen_queue"
    )]
    #[repr(C, align(8))]
    pub(super) struct FastopenQueue {
        _at_0: [u8; 24],
        pub(super) max_qlen: i32,
        _at_28: [u8; 12],
    }

    /// `struct fib6_info` (`include/net/ip6_fib.h`, 200 bytes, aligned to 8):
    /// `fib6_ref` 44, `fib6_dst` 80, `fib6_flags` 100, `fib6_src` 104,
    /// `fib6_metric` 144, `nh` 192, `fib6_nh` 200.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_fib6_info"
    )]
    #[repr(C, align(8))]
    pub(super) struct Fib6Info {
        _at_0: [u8; 44],
        pub(super) fib6_ref: i32,
        _at_48: [u8; 32],
        pub(super) fib6_dst: Rt6key,
        pub(super) fib6_flags: u32,
        pub(super) fib6_src: Rt6key,
        _at_124: [u8; 20],
        pub(super) fib6_metric: u32,
        _at_148: [u8; 44],
        pub(super) nh: u64,
        pub(super) fib6_nh: [Fib6Nh; 0],
    }

    /// `struct fib6_nh` (`include/net/ip6_fib.h`, 88 bytes, aligned to 8):
    /// `nh_common` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_fib6_nh"
    )]
    #[repr(C, align(8))]
    pub(super) struct Fib6Nh {
        pub(super) nh_common: FibNhCommon,
        _at_72: [u8; 16],
    }

    /// `struct fib_nh_common` (`include/net/ip_fib.h`, 72 bytes, aligned to 8):
    /// `nhc_dev` 0, `nhc_gw_family` 14, `nhc_gw` 24.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_fib_nh_common"
    )]
    #[repr(C, align(8))]
    pub(super) struct FibNhCommon {
        pub(super) nhc_dev: u64,
        _at_8: [u8; 6],
        pub(super) nhc_gw_family: u8,
        _at_15: [u8; 9],
        pub(super) nhc_gw: [u8; 16],
        _at_40: [u8; 32],
    }

    /// `struct file` (`include/linux/fs.h`, 176 bytes, aligned to 8): `f_mode`
    /// 4, `f_op` 8, `f_inode` 32, `f_flags` 40, `f_path` 64.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_file"
    )]
    #[repr(C, align(8))]
    pub(super) struct File {
        _at_0: [u8; 4],
        pub(super) f_mode: u32,
        pub(super) f_op: u64,
        _at_16: [u8; 16],
        pub(super) f_inode: u64,
        pub(super) f_flags: u32,
        _at_44: [u8; 20],
        pub(super) f_path: Path,
        _at_80: [u8; 96],
    }

    /// `struct gnet_stats_queue` (`include/uapi/linux/gen_stats.h`, 20 bytes,
    /// aligned to 4): `backlog` 4, `drops` 8.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_gnet_stats_queue"
    )]
    #[repr(C, align(4))]
    pub(super) struct GnetStatsQueue {
        _at_0: [u8; 4],
        pub(super) backlog: u32,
        pub(super) drops: u32,
        _at_12: [u8; 8],
    }

    /// `struct hid_bpf_ctx` (`include/linux/hid_bpf.h`, 16 bytes, aligned to
    /// 8): `hid` 0, `size` 12.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_hid_bpf_ctx"
    )]
    #[repr(C, align(8))]
    pub(super) struct HidBpfCtx {
        pub(super) hid: u64,
        _at_8: [u8; 4],
        pub(super) size: i32,
    }

    /// `struct hid_device` (`include/linux/hid.h`, 7616 bytes, aligned to 8):
    /// `name` 7216, `phys` 7344, `uniq` 7408, `id` 7612.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_hid_device"
    )]
    #[repr(C, align(8))]
    pub(super) struct HidDevice {
        _at_0: [u8; 7216],
        pub(super) name: [u8; 128],
        pub(super) phys: [u8; 64],
        pub(super) uniq: [u8; 64],
        _at_7472: [u8; 140],
        pub(super) id: i32,
    }

    /// `struct hlist_node` (`include/linux/types.h`, 16 bytes, aligned to 8):
    /// `pprev` 8.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_hlist_node"
    )]
    #[repr(C, align(8))]
    pub(super) struct HlistNode {
        _at_0: [u8; 8],
        pub(super) pprev: u64,
    }

    /// `struct in6_addr` (`include/uapi/linux/in6.h`, 16 bytes, aligned to 4):
    /// `in6_u` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_in6_addr"
    )]
    #[repr(C, align(4))]
    pub(super) struct In6Addr {
        pub(super) in6_u: In6AddrIn6U,
    }

    /// The unnamed struct `in6_u` of [`In6Addr`] (16 bytes, aligned to 4):
    /// `u6_addr32` 0.
    #[repr(C, align(4))]
    pub(super) struct In6AddrIn6U {
        pub(super) u6_addr32: [u32; 4],
    }

    /// `struct inet_connection_sock` (`include/net/inet_connection_sock.h`,
    /// 1416 bytes, aligned to 8): `icsk_inet` 0, `icsk_accept_queue` 1032,
    /// `icsk_keepalive_timer` 1160, `icsk_rto` 1200, `icsk_ca_ops` 1224,
    /// `icsk_ca_state` 1264 (bits 0 to 4), `icsk_retransmits` 1265,
    /// `icsk_pending` 1266, `icsk_probes_out` 1269, `icsk_ack` 1272,
    /// `icsk_ca_priv` 1312.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_inet_connection_sock"
    )]
    #[repr(C, align(8))]
    pub(super) struct InetConnectionSock {
        pub(super) icsk_inet: InetSock,
        pub(super) icsk_accept_queue: RequestSockQueue,
        _at_1104: [u8; 56],
        pub(super) icsk_keepalive_timer: TimerList,
        pub(super) icsk_rto: u32,
        _at_1204: [u8; 20],
        pub(super) icsk_ca_ops: u64,
        _at_1232: [u8; 32],
        pub(super) icsk_ca_state: u8,
        pub(super) icsk_retransmits: u8,
        pub(super) icsk_pending: u8,
        _at_1267: [u8; 2],
        pub(super) icsk_probes_out: u8,
        _at_1270: [u8; 2],
        pub(super) icsk_ack: InetConnectionSockIcskAck,
        _at_1288: [u8; 24],
        pub(super) icsk_ca_priv: [u64; 13],
    }

    /// The unnamed struct `icsk_ack` of [`InetConnectionSock`] (16 bytes,
    /// aligned to 4): `pending` 0, `quick` 1, `pingpong` 2, `ato` 4 (bits 0 to
    /// 7).
    #[repr(C, align(4))]
    pub(super) struct InetConnectionSockIcskAck {
        pub(super) pending: u8,
        pub(super) quick: u8,
        pub(super) pingpong: u8,
        _at_3: [u8; 1],
        pub(super) ato: u8,
        _at_5: [u8; 11],
    }

    /// `struct inet_hashinfo` (`include/net/inet_hashtables.h`, 128 bytes,
    /// aligned to 64): `lhash2_mask` 60.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_inet_hashinfo"
    )]
    #[repr(C, align(64))]
    pub(super) struct InetHashinfo {
        _at_0: [u8; 60],
        pub(super) lhash2_mask: u32,
        _at_64: [u8; 64],
    }

    /// `struct inet_request_sock` (`include/net/inet_sock.h`, 256 bytes,
    /// aligned to 8): `req` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_inet_request_sock"
    )]
    #[repr(C, align(8))]
    pub(super) struct InetRequestSock {
        pub(super) req: RequestSock,
        _at_232: [u8; 24],
    }

    /// `struct inet_sock` (`include/net/inet_sock.h`, 1032 bytes, aligned to
    /// 8): `sk` 0, `inet_sport` 814.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_inet_sock"
    )]
    #[repr(C, align(8))]
    pub(super) struct InetSock {
        pub(super) sk: Sock,
        _at_784: [u8; 30],
        pub(super) inet_sport: u16,
        _at_816: [u8; 216],
    }

    /// `struct inet_timewait_death_row` (`include/net/netns/ipv4.h`, 128 bytes,
    /// aligned to 64): `hashinfo` 64.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_inet_timewait_death_row"
    )]
    #[repr(C, align(64))]
    pub(super) struct InetTimewaitDeathRow {
        _at_0: [u8; 64],
        pub(super) hashinfo: u64,
        _at_72: [u8; 56],
    }

    /// `struct inet_timewait_sock` (`include/net/inet_timewait_sock.h`, 216
    /// bytes, aligned to 8): `__tw_common` 0, `tw_substate` 140, `tw_sport`
    /// 142, `tw_timer` 160.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_inet_timewait_sock"
    )]
    #[repr(C, align(8))]
    pub(super) struct InetTimewaitSock {
        pub(super) __tw_common: SockCommon,
        _at_136: [u8; 4],
        pub(super) tw_substate: u8,
        _at_141: [u8; 1],
        pub(super) tw_sport: u16,
        _at_144: [u8; 16],
        pub(super) tw_timer: TimerList,
        _at_200: [u8; 16],
    }

    /// `struct inode` (`include/linux/fs.h`, 544 bytes, aligned to 8): `i_mode`
    /// 0, `i_sb` 40, `i_ino` 64.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_inode"
    )]
    #[repr(C, align(8))]
    pub(super) struct Inode {
        pub(super) i_mode: u16,
        _at_2: [u8; 38],
        pub(super) i_sb: u64,
        _at_48: [u8; 16],
        pub(super) i_ino: u64,
        _at_72: [u8; 472],
    }

    /// `struct kallsym_iter` (`kernel/kallsyms.c`, 624 bytes, aligned to 8):
    /// `pos` 0, `pos_mod_end` 8, `pos_ftrace_mod_end` 16, `pos_bpf_end` 24,
    /// `value` 32, `type` 44, `name` 45, `module_name` 557, `exported` 616,
    /// `show_value` 620.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_kallsym_iter"
    )]
    #[repr(C, align(8))]
    pub(super) struct KallsymIter {
        pub(super) pos: i64,
        pub(super) pos_mod_end: i64,
        pub(super) pos_ftrace_mod_end: i64,
        pub(super) pos_bpf_end: i64,
        pub(super) value: u64,
        _at_40: [u8; 4],
        pub(super) r#type: u8,
        pub(super) name: [u8; 512],
        pub(super) module_name: [u8; 56],
        _at_613: [u8; 3],
        pub(super) exported: i32,
        pub(super) show_value: i32,
    }

    /// `struct kernfs_iattrs` (`fs/kernfs/kernfs-internal.h`, 80 bytes, aligned
    /// to 8): `ia_mtime` 24.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_kernfs_iattrs"
    )]
    #[repr(C, align(8))]
    pub(super) struct KernfsIattrs {
        _at_0: [u8; 24],
        pub(super) ia_mtime: Timespec64,
        _at_40: [u8; 40],
    }

    /// `struct kernfs_node` (`include/linux/kernfs.h`, 136 bytes, aligned to
    /// 8): `__parent` 8, `name` 16, `id` 96, `iattr` 112.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_kernfs_node"
    )]
    #[repr(C, align(8))]
    pub(super) struct KernfsNode {
        _at_0: [u8; 8],
        pub(super) __parent: u64,
        pub(super) name: u64,
        _at_24: [u8; 72],
        pub(super) id: u64,
        _at_104: [u8; 8],
        pub(super) iattr: u64,
        _at_120: [u8; 16],
    }

    /// `struct kernfs_root` (`fs/kernfs/kernfs-internal.h`, 232 bytes, aligned
    /// to 8): `kn` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_kernfs_root"
    )]
    #[repr(C, align(8))]
    pub(super) struct KernfsRoot {
        pub(super) kn: u64,
        _at_8: [u8; 224],
    }

    /// `struct kmem_cache` (`mm/slab.h`, 1208 bytes, aligned to 8): `size` 24,
    /// `object_size` 28, `name` 88.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_kmem_cache"
    )]
    #[repr(C, align(8))]
    pub(super) struct KmemCache {
        _at_0: [u8; 24],
        pub(super) size: u32,
        pub(super) object_size: u32,
        _at_32: [u8; 56],
        pub(super) name: u64,
        _at_96: [u8; 1112],
    }

    /// `struct linux_binprm` (`include/linux/binfmts.h`, 472 bytes, aligned to
    /// 8): `vma` 0, `mm` 24, `file` 88, `filename` 120, `buf` 216.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_linux_binprm"
    )]
    #[repr(C, align(8))]
    pub(super) struct LinuxBinprm {
        pub(super) vma: u64,
        _at_8: [u8; 16],
        pub(super) mm: u64,
        _at_32: [u8; 56],
        pub(super) file: u64,
        _at_96: [u8; 24],
        pub(super) filename: u64,
        _at_128: [u8; 88],
        pub(super) buf: [u8; 256],
    }

    /// `struct llist_head` (`include/linux/llist.h`, 8 bytes, aligned to 8):
    /// `first` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_llist_head"
    )]
    #[repr(C, align(8))]
    pub(super) struct LlistHead {
        pub(super) first: u64,
    }

    /// `struct lpm_trie` (`kernel/bpf/lpm_trie.c`, 392 bytes, aligned to 8):
    /// `map` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_lpm_trie"
    )]
    #[repr(C, align(8))]
    pub(super) struct LpmTrie {
        pub(super) map: BpfMap,
        _at_272: [u8; 120],
    }

    /// `struct mem_cgroup` (`include/linux/memcontrol.h`, 1216 bytes, aligned
    /// to 64): `css` 0, laid out with `CONFIG_MEMCG` set over the options of
    /// `tools/testing/selftests/bpf/config` and
    /// `tools/testing/selftests/sched_ext/config`, the option
    /// `tools/testing/selftests/bpf/config.x86_64` sets for the x86-64 runs
    /// and `mm/Makefile` builds `mm/bpf_memcontrol.c` under; the object
    /// [`bpf_get_mem_cgroup`] answers.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_mem_cgroup"
    )]
    #[repr(C, align(64))]
    pub(super) struct MemCgroup {
        pub(super) css: CgroupSubsysState,
        _at_248: [u8; 968],
    }

    /// `struct mm_struct` (`include/linux/mm_types.h`, 1664 bytes, aligned to
    /// 64): `start_stack` 720, `arg_start` 728, `arg_end` 736, `env_start` 744,
    /// `env_end` 752.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_mm_struct"
    )]
    #[repr(C, align(64))]
    pub(super) struct MmStruct {
        _at_0: [u8; 720],
        pub(super) start_stack: u64,
        pub(super) arg_start: u64,
        pub(super) arg_end: u64,
        pub(super) env_start: u64,
        pub(super) env_end: u64,
        _at_760: [u8; 904],
    }

    /// `struct mptcp_pm_data` (`net/mptcp/protocol.h`, 128 bytes, aligned to
    /// 8): `extra_subflows` 70.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_mptcp_pm_data"
    )]
    #[repr(C, align(8))]
    pub(super) struct MptcpPmData {
        _at_0: [u8; 70],
        pub(super) extra_subflows: u8,
        _at_71: [u8; 57],
    }

    /// `struct mptcp_sock` (`include/net/mptcp.h`, 1968 bytes, aligned to 8):
    /// `token` 1568, `conn_list` 1672, `first` 1728, `pm` 1736, `ca_name` 1924.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_mptcp_sock"
    )]
    #[repr(C, align(8))]
    pub(super) struct MptcpSock {
        _at_0: [u8; 1568],
        pub(super) token: u32,
        _at_1572: [u8; 100],
        pub(super) conn_list: [u8; 16],
        _at_1688: [u8; 40],
        pub(super) first: u64,
        pub(super) pm: MptcpPmData,
        _at_1864: [u8; 60],
        pub(super) ca_name: [u8; 16],
        _at_1940: [u8; 28],
    }

    /// `struct mptcp_subflow_context` (`net/mptcp/protocol.h`, 280 bytes,
    /// aligned to 8): `node` 0, `tcp_sock` 224.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_mptcp_subflow_context"
    )]
    #[repr(C, align(8))]
    pub(super) struct MptcpSubflowContext {
        pub(super) node: [u8; 16],
        _at_16: [u8; 208],
        pub(super) tcp_sock: u64,
        _at_232: [u8; 48],
    }

    /// `struct nameidata` (`fs/namei.c`, 240 bytes, aligned to 8): `pathname`
    /// 208, the `const char *` of the path the walk resolves.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_nameidata"
    )]
    #[repr(C, align(8))]
    pub(super) struct Nameidata {
        _at_0: [u8; 208],
        pub(super) pathname: u64,
        _at_216: [u8; 24],
    }

    /// `struct net` (`include/net/net_namespace.h`, 4352 bytes, aligned to 64):
    /// `ns` 192, `hash_mix` 712, `ipv4` 1024, `smc` 4208.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_net"
    )]
    #[repr(C, align(64))]
    pub(super) struct Net {
        _at_0: [u8; 192],
        pub(super) ns: NsCommon,
        _at_512: [u8; 200],
        pub(super) hash_mix: u32,
        _at_716: [u8; 308],
        pub(super) ipv4: NetnsIpv4,
        _at_1984: [u8; 2224],
        pub(super) smc: NetnsSmc,
        _at_4312: [u8; 40],
    }

    /// `struct net_device` (`include/linux/netdevice.h`, 2688 bytes, aligned to
    /// 64): `mtu` 56, `needed_headroom` 60, `hard_header_len` 180, `ifindex`
    /// 224, `nd_net` 264, `name` 288, `ifalias` 312, `needed_tailroom` 482.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_net_device"
    )]
    #[repr(C, align(64))]
    pub(super) struct NetDevice {
        _at_0: [u8; 56],
        pub(super) mtu: u32,
        pub(super) needed_headroom: u16,
        _at_62: [u8; 118],
        pub(super) hard_header_len: u16,
        _at_182: [u8; 42],
        pub(super) ifindex: i32,
        _at_228: [u8; 36],
        pub(super) nd_net: u64,
        _at_272: [u8; 16],
        pub(super) name: [u8; 16],
        _at_304: [u8; 8],
        pub(super) ifalias: u64,
        _at_320: [u8; 162],
        pub(super) needed_tailroom: u16,
        _at_484: [u8; 2204],
    }

    /// `struct netdev_queue` (`include/linux/netdevice.h`, 320 bytes, aligned
    /// to 64): `dev` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_netdev_queue"
    )]
    #[repr(C, align(64))]
    pub(super) struct NetdevQueue {
        pub(super) dev: u64,
        _at_8: [u8; 312],
    }

    /// `struct netlink_sock` (`net/netlink/af_netlink.h`, 1088 bytes, aligned
    /// to 8): `sk` 0, `portid` 792, `groups` 816, `cb_running` 865.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_netlink_sock"
    )]
    #[repr(C, align(8))]
    pub(super) struct NetlinkSock {
        pub(super) sk: Sock,
        _at_784: [u8; 8],
        pub(super) portid: u32,
        _at_796: [u8; 20],
        pub(super) groups: u64,
        _at_824: [u8; 41],
        pub(super) cb_running: u8,
        _at_866: [u8; 222],
    }

    /// `struct netns_ipv4` (`include/net/netns/ipv4.h`, 960 bytes, aligned to
    /// 64): `tcp_death_row` 128, `udp_table` 256.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_netns_ipv4"
    )]
    #[repr(C, align(64))]
    pub(super) struct NetnsIpv4 {
        _at_0: [u8; 128],
        pub(super) tcp_death_row: InetTimewaitDeathRow,
        pub(super) udp_table: u64,
        _at_264: [u8; 696],
    }

    /// `struct netns_smc` (`include/net/netns/smc.h`, 104 bytes, aligned to
    /// 8): `hs_ctrl` 56 (`CONFIG_SMC_HS_CTRL_BPF`), the `struct smc_hs_ctrl`
    /// a `struct_ops` map registers for the namespace, or null.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_netns_smc"
    )]
    #[repr(C, align(8))]
    pub(super) struct NetnsSmc {
        _at_0: [u8; 56],
        pub(super) hs_ctrl: u64,
        _at_64: [u8; 40],
    }

    /// `struct nexthop` (`include/net/nexthop.h`, 136 bytes, aligned to 8):
    /// `nh_info` 128.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_nexthop"
    )]
    #[repr(C, align(8))]
    pub(super) struct Nexthop {
        _at_0: [u8; 128],
        pub(super) nh_info: u64,
    }

    /// `struct nf_conn` (`include/net/netfilter/nf_conntrack.h`, 248 bytes,
    /// aligned to 8): `timeout` 8, `tuplehash` 16, `status` 128, `mark` 168.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_nf_conn"
    )]
    #[repr(C, align(8))]
    pub(super) struct NfConn {
        _at_0: [u8; 8],
        pub(super) timeout: u32,
        _at_12: [u8; 4],
        pub(super) tuplehash: [NfConntrackTupleHash; 2],
        pub(super) status: u64,
        _at_136: [u8; 32],
        pub(super) mark: u32,
        _at_172: [u8; 76],
    }

    /// `struct nf_conn___init` (`net/netfilter/nf_conntrack_bpf.c`, 248
    /// bytes, aligned to 8): `ct` 0, the `struct nf_conn` an allocating
    /// conntrack kfunc answers before [`super::bpf_ct_insert_entry`] inserts
    /// it.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_nf_conn___init"
    )]
    #[repr(C, align(8))]
    pub(super) struct NfConnInit {
        pub(super) ct: NfConn,
    }

    /// `struct nf_conntrack_man` (`include/net/netfilter/nf_conntrack_tuple.h`,
    /// 20 bytes, aligned to 4): `u3` 0, `u` 16.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_nf_conntrack_man"
    )]
    #[repr(C, align(4))]
    pub(super) struct NfConntrackMan {
        pub(super) u3: [u8; 16],
        pub(super) u: u16,
        _at_18: [u8; 2],
    }

    /// `struct nf_conntrack_tuple`
    /// (`include/net/netfilter/nf_conntrack_tuple.h`, 40 bytes, aligned to 4):
    /// `src` 0, `dst` 20.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_nf_conntrack_tuple"
    )]
    #[repr(C, align(4))]
    pub(super) struct NfConntrackTuple {
        pub(super) src: NfConntrackMan,
        pub(super) dst: NfConntrackTupleDst,
    }

    /// The unnamed struct `dst` of [`NfConntrackTuple`] (20 bytes, aligned to
    /// 4): `u3` 0, `u` 16.
    #[repr(C, align(4))]
    pub(super) struct NfConntrackTupleDst {
        pub(super) u3: [u8; 16],
        pub(super) u: u16,
        _at_18: [u8; 2],
    }

    /// `struct nf_conntrack_tuple_hash`
    /// (`include/net/netfilter/nf_conntrack_tuple.h`, 56 bytes, aligned to 8):
    /// `tuple` 16.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_nf_conntrack_tuple_hash"
    )]
    #[repr(C, align(8))]
    pub(super) struct NfConntrackTupleHash {
        _at_0: [u8; 16],
        pub(super) tuple: NfConntrackTuple,
    }

    /// `struct nh_info` (`include/net/nexthop.h`, 136 bytes, aligned to 8):
    /// `fib6_nh` 32.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_nh_info"
    )]
    #[repr(C, align(8))]
    pub(super) struct NhInfo {
        _at_0: [u8; 32],
        pub(super) fib6_nh: Fib6Nh,
        _at_120: [u8; 16],
    }

    /// `struct ns_common` (`include/linux/ns/ns_common_types.h`, 320 bytes,
    /// aligned to 64): `inum` 88.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_ns_common"
    )]
    #[repr(C, align(64))]
    pub(super) struct NsCommon {
        _at_0: [u8; 88],
        pub(super) inum: u32,
        _at_92: [u8; 228],
    }

    /// `struct nsproxy` (`include/linux/nsproxy.h`, 72 bytes, aligned to 8):
    /// `net_ns` 40, `cgroup_ns` 64.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_nsproxy"
    )]
    #[repr(C, align(8))]
    pub(super) struct Nsproxy {
        _at_0: [u8; 40],
        pub(super) net_ns: u64,
        _at_48: [u8; 16],
        pub(super) cgroup_ns: u64,
    }

    /// `struct numa_drop_counters` (`include/linux/netdevice.h`, 128 bytes,
    /// aligned to 64): `drops0` 0, `drops1` 64.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_numa_drop_counters"
    )]
    #[repr(C, align(64))]
    pub(super) struct NumaDropCounters {
        pub(super) drops0: i32,
        _at_4: [u8; 60],
        pub(super) drops1: i32,
        _at_68: [u8; 60],
    }

    /// `struct path` (`include/linux/path.h`, 16 bytes, aligned to 8): `mnt` 0,
    /// `dentry` 8.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_path"
    )]
    #[repr(C, align(8))]
    pub(super) struct Path {
        pub(super) mnt: u64,
        pub(super) dentry: u64,
    }

    /// `struct pid` (`include/linux/pid.h:57`, 128 bytes, aligned to 8):
    /// `count` 0 (`refcount_t`), `level` 4, `lock` 8, `ino` 16, `pidfs_hash`
    /// 24, `stashed` 32, `attr` 40, `tasks` 48, `inodes` 80, `wait_pidfd` 88,
    /// `rcu` 112, `numbers` 128 (the flexible array past the struct).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_pid"
    )]
    #[repr(C, align(8))]
    pub(super) struct Pid {
        pub(super) count: u32,
        _at_4: [u8; 124],
    }

    /// `struct prog_test_ref_kfunc`
    /// (`tools/testing/selftests/bpf/test_kmods/bpf_testmod_kfunc.h`, 32
    /// bytes, aligned to 8): `a` 0, `b` 4, `memb` 8 (`struct
    /// prog_test_member`: `m.a` 8, `c` 12), `next` 16, `cnt` 24
    /// (`refcount_t`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_prog_test_ref_kfunc"
    )]
    #[repr(C, align(8))]
    pub(super) struct ProgTestRefKfunc {
        pub(super) a: i32,
        pub(super) b: i32,
        pub(super) memb: [i32; 2],
        pub(super) next: u64,
        pub(super) cnt: i32,
        _at_28: [u8; 4],
    }

    /// `struct prog_test_member`
    /// (`tools/testing/selftests/bpf/test_kmods/bpf_testmod_kfunc.h:15`, 8
    /// bytes, aligned to 4): `m` 0, `c` 4.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_prog_test_member"
    )]
    #[repr(C, align(4))]
    pub(super) struct ProgTestMember {
        pub(super) m: ProgTestMember1,
        pub(super) c: i32,
    }

    /// `struct prog_test_member1`
    /// (`tools/testing/selftests/bpf/test_kmods/bpf_testmod_kfunc.h:11`, 4
    /// bytes, aligned to 4): `a` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_prog_test_member1"
    )]
    #[repr(C, align(4))]
    pub(super) struct ProgTestMember1 {
        pub(super) a: i32,
    }

    /// `struct proto` (`include/net/sock.h`, 448 bytes, aligned to 8):
    /// `memory_allocated` 256.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_proto"
    )]
    #[repr(C, align(8))]
    pub(super) struct Proto {
        _at_0: [u8; 256],
        pub(super) memory_allocated: u64,
        _at_264: [u8; 184],
    }

    /// `struct pt_regs` (`arch/x86/include/asm/ptrace.h`, 168 bytes, aligned to
    /// 8): `r11` 48, `r10` 56, `r9` 64, `r8` 72, `ax` 80, `cx` 88, `dx` 96,
    /// `si` 104, `di` 112, `ip` 128, `sp` 152.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_pt_regs"
    )]
    #[repr(C, align(8))]
    pub(super) struct PtRegs {
        _at_0: [u8; 48],
        pub(super) r11: u64,
        pub(super) r10: u64,
        pub(super) r9: u64,
        pub(super) r8: u64,
        pub(super) ax: u64,
        pub(super) cx: u64,
        pub(super) dx: u64,
        pub(super) si: u64,
        pub(super) di: u64,
        _at_120: [u8; 8],
        pub(super) ip: u64,
        _at_136: [u8; 16],
        pub(super) sp: u64,
        _at_160: [u8; 8],
    }

    /// `struct Qdisc` (`include/net/sch_generic.h`, 384 bytes, aligned to 64):
    /// `limit` 20, `dev_queue` 72, `q` 192, `qstats` 244.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_Qdisc"
    )]
    #[repr(C, align(64))]
    pub(super) struct Qdisc {
        _at_0: [u8; 20],
        pub(super) limit: u32,
        _at_24: [u8; 48],
        pub(super) dev_queue: u64,
        _at_80: [u8; 112],
        pub(super) q: QdiscSkbHead,
        _at_216: [u8; 28],
        pub(super) qstats: GnetStatsQueue,
        _at_264: [u8; 120],
    }

    /// `struct qdisc_skb_cb` (`include/net/sch_generic.h`, 32 bytes, aligned to
    /// 4): `pkt_len` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_qdisc_skb_cb"
    )]
    #[repr(C, align(4))]
    pub(super) struct QdiscSkbCb {
        pub(super) pkt_len: u32,
        _at_4: [u8; 28],
    }

    /// `struct qdisc_skb_head` (`include/net/sch_generic.h`, 24 bytes, aligned
    /// to 8): `qlen` 16.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_qdisc_skb_head"
    )]
    #[repr(C, align(8))]
    pub(super) struct QdiscSkbHead {
        _at_0: [u8; 16],
        pub(super) qlen: u32,
        _at_20: [u8; 4],
    }

    /// `struct qstr` (`include/linux/dcache.h`, 16 bytes, aligned to 8): `name`
    /// 8.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_qstr"
    )]
    #[repr(C, align(8))]
    pub(super) struct Qstr {
        _at_0: [u8; 8],
        pub(super) name: u64,
    }

    /// `struct rate_sample` (`include/net/tcp.h`, 72 bytes, aligned to 8):
    /// `losses` 48, `acked_sacked` 52.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_rate_sample"
    )]
    #[repr(C, align(8))]
    pub(super) struct RateSample {
        _at_0: [u8; 48],
        pub(super) losses: i32,
        pub(super) acked_sacked: u32,
        _at_56: [u8; 16],
    }

    /// `struct request_sock` (`include/net/request_sock.h`, 232 bytes, aligned
    /// to 8): `__req_common` 0, `num_timeout` 147 (bits 1 to 7), `rsk_timer`
    /// 152, `sk` 200.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_request_sock"
    )]
    #[repr(C, align(8))]
    pub(super) struct RequestSock {
        pub(super) __req_common: SockCommon,
        _at_136: [u8; 11],
        pub(super) num_timeout: u8,
        _at_148: [u8; 4],
        pub(super) rsk_timer: TimerList,
        _at_192: [u8; 8],
        pub(super) sk: u64,
        _at_208: [u8; 24],
    }

    /// `struct request_sock_queue` (`include/net/request_sock.h`, 72 bytes,
    /// aligned to 8): `fastopenq` 32.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_request_sock_queue"
    )]
    #[repr(C, align(8))]
    pub(super) struct RequestSockQueue {
        _at_0: [u8; 32],
        pub(super) fastopenq: FastopenQueue,
    }

    /// `struct reuseport_array` (`kernel/bpf/reuseport_array.c`, 272 bytes,
    /// aligned to 8): `map` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_reuseport_array"
    )]
    #[repr(C, align(8))]
    pub(super) struct ReuseportArray {
        pub(super) map: BpfMap,
    }

    /// `struct rq` (`kernel/sched/sched.h`, 3392 bytes, aligned to 64): `cpu`
    /// 2856.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_rq"
    )]
    #[repr(C, align(64))]
    pub(super) struct Rq {
        _at_0: [u8; 2856],
        pub(super) cpu: i32,
        _at_2860: [u8; 532],
    }

    /// `struct rt6key` (`include/net/ip6_fib.h`, 20 bytes, aligned to 4):
    /// `addr` 0, `plen` 16.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_rt6key"
    )]
    #[repr(C, align(4))]
    pub(super) struct Rt6key {
        pub(super) addr: In6Addr,
        pub(super) plen: i32,
    }

    /// `struct sched_ext_entity` (`include/linux/sched/ext.h`, 264 bytes,
    /// aligned to 8): `weight` 116, `slice` 200, `dsq_vtime` 208.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_sched_ext_entity"
    )]
    #[repr(C, align(8))]
    pub(super) struct SchedExtEntity {
        _at_0: [u8; 116],
        pub(super) weight: u32,
        _at_120: [u8; 80],
        pub(super) slice: u64,
        pub(super) dsq_vtime: u64,
        _at_216: [u8; 48],
    }

    /// `struct sk_buff` (`include/linux/skbuff.h`, 232 bytes, aligned to 8):
    /// `next` 0, `dev` 16, `sk` 24, `tstamp` 32, `cb` 40, `_skb_refdst` 88,
    /// `len` 112, `data_len` 116, `queue_mapping` 124, `__pkt_type_offset` 128,
    /// `ip_summed` 128 (bits 5 to 6), `encapsulation` 130 (bits 6 to 6),
    /// `csum_start` 140, `priority` 144, `transport_header` 182,
    /// `network_header` 184, `end` 192, `head` 200, `data` 208, `users` 220.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_sk_buff"
    )]
    #[repr(C, align(8))]
    pub(super) struct SkBuff {
        pub(super) next: u64,
        _at_8: [u8; 8],
        pub(super) dev: u64,
        pub(super) sk: u64,
        pub(super) tstamp: i64,
        pub(super) cb: [u8; 48],
        pub(super) _skb_refdst: u64,
        _at_96: [u8; 16],
        pub(super) len: u32,
        pub(super) data_len: u32,
        _at_120: [u8; 4],
        pub(super) queue_mapping: u16,
        _at_126: [u8; 2],
        pub(super) __pkt_type_offset: [u8; 0],
        pub(super) ip_summed: u8,
        _at_129: [u8; 1],
        pub(super) encapsulation: u8,
        _at_131: [u8; 9],
        pub(super) csum_start: u16,
        _at_142: [u8; 2],
        pub(super) priority: u32,
        _at_148: [u8; 34],
        pub(super) transport_header: u16,
        pub(super) network_header: u16,
        _at_186: [u8; 6],
        pub(super) end: u32,
        _at_196: [u8; 4],
        pub(super) head: u64,
        pub(super) data: u64,
        _at_216: [u8; 4],
        pub(super) users: i32,
        _at_224: [u8; 8],
    }

    /// `struct skb_shared_info` (`include/linux/skbuff.h`, 320 bytes, aligned
    /// to 8): `meta_len` 1, `gso_size` 4, `frag_list` 8, `gso_type` 24, `tskey`
    /// 28, `frags` 48 (17 `skb_frag_t` of 16 bytes).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_skb_shared_info"
    )]
    #[repr(C, align(8))]
    pub(super) struct SkbSharedInfo {
        _at_0: [u8; 1],
        pub(super) meta_len: u8,
        _at_2: [u8; 2],
        pub(super) gso_size: u16,
        _at_6: [u8; 2],
        pub(super) frag_list: u64,
        _at_16: [u8; 8],
        pub(super) gso_type: u32,
        pub(super) tskey: u32,
        _at_32: [u8; 16],
        pub(super) frags: [[u64; 2]; 17],
    }

    /// `struct smc_sock` (`net/smc/smc.h`, 1840 bytes, aligned to 8):
    /// `listen_smc` 1584, the listening `struct smc_sock` of an accepted
    /// socket, or null.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_smc_sock"
    )]
    #[repr(C, align(8))]
    pub(super) struct SmcSock {
        _at_0: [u8; 1584],
        pub(super) listen_smc: u64,
        _at_1592: [u8; 248],
    }

    /// `struct sock` (`include/net/sock.h`, 784 bytes, aligned to 8):
    /// `__sk_common` 0, `sk_drops` 136, `sk_backlog` 192, `sk_wq` 256,
    /// `sk_socket` 288, `sk_omem_alloc` 360, `sk_wmem_alloc` 372,
    /// `sk_write_queue` 392, `tcp_retransmit_timer` 432, `sk_pacing_rate` 472,
    /// `sk_pacing_status` 500, `sk_max_pacing_rate` 504, `sk_mark` 524,
    /// `sk_protocol` 532, `sk_type` 534, `sk_kern_sock` 574 (bit 1),
    /// `sk_ack_backlog` 600, `sk_bpf_cb_flags` 655, `sk_cgrp_data` 672.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_sock"
    )]
    #[repr(C, align(8))]
    pub(super) struct Sock {
        pub(super) __sk_common: SockCommon,
        pub(super) sk_drops: i32,
        _at_140: [u8; 52],
        pub(super) sk_backlog: SockSkBacklog,
        _at_216: [u8; 40],
        pub(super) sk_wq: u64,
        _at_264: [u8; 24],
        pub(super) sk_socket: u64,
        _at_296: [u8; 64],
        pub(super) sk_omem_alloc: i32,
        _at_364: [u8; 8],
        pub(super) sk_wmem_alloc: i32,
        _at_376: [u8; 16],
        pub(super) sk_write_queue: [u8; 24],
        _at_416: [u8; 16],
        pub(super) tcp_retransmit_timer: TimerList,
        pub(super) sk_pacing_rate: u64,
        _at_480: [u8; 20],
        pub(super) sk_pacing_status: u32,
        pub(super) sk_max_pacing_rate: u64,
        _at_512: [u8; 12],
        pub(super) sk_mark: u32,
        _at_528: [u8; 4],
        pub(super) sk_protocol: u16,
        pub(super) sk_type: u16,
        _at_536: [u8; 38],
        pub(super) sk_kern_sock: u8,
        _at_575: [u8; 25],
        pub(super) sk_ack_backlog: u32,
        _at_604: [u8; 51],
        pub(super) sk_bpf_cb_flags: u8,
        _at_656: [u8; 16],
        pub(super) sk_cgrp_data: SockCgroupData,
        _at_688: [u8; 96],
    }

    /// `struct sock_cgroup_data` (`include/linux/cgroup-defs.h`, 16 bytes,
    /// aligned to 8): `cgroup` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_sock_cgroup_data"
    )]
    #[repr(C, align(8))]
    pub(super) struct SockCgroupData {
        pub(super) cgroup: u64,
        _at_8: [u8; 8],
    }

    /// `struct sock_common` (`include/net/sock.h`, 136 bytes, aligned to 8):
    /// `skc_daddr` 0, `skc_rcv_saddr` 4, `skc_hash` 8, `skc_dport` 12,
    /// `skc_num` 14, `skc_family` 16, `skc_state` 18, `skc_prot` 40, `skc_net`
    /// 48, `skc_v6_daddr` 56, `skc_v6_rcv_saddr` 72, `skc_cookie` 88,
    /// `skc_refcnt` 128.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_sock_common"
    )]
    #[repr(C, align(8))]
    pub(super) struct SockCommon {
        pub(super) skc_daddr: u32,
        pub(super) skc_rcv_saddr: u32,
        pub(super) skc_hash: u32,
        pub(super) skc_dport: u16,
        pub(super) skc_num: u16,
        pub(super) skc_family: u16,
        pub(super) skc_state: u8,
        _at_19: [u8; 21],
        pub(super) skc_prot: u64,
        pub(super) skc_net: u64,
        pub(super) skc_v6_daddr: In6Addr,
        pub(super) skc_v6_rcv_saddr: In6Addr,
        pub(super) skc_cookie: i64,
        _at_96: [u8; 32],
        pub(super) skc_refcnt: i32,
        _at_132: [u8; 4],
    }

    /// The unnamed struct `sk_backlog` of [`Sock`] (24 bytes, aligned to 8):
    /// `rmem_alloc` 0.
    #[repr(C, align(8))]
    pub(super) struct SockSkBacklog {
        pub(super) rmem_alloc: i32,
        _at_4: [u8; 20],
    }

    /// `struct sockaddr` (`include/linux/socket.h`, 16 bytes, aligned to 2):
    /// `sa_family` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_sockaddr"
    )]
    #[repr(C, align(2))]
    pub(super) struct Sockaddr {
        pub(super) sa_family: u16,
        _at_2: [u8; 14],
    }

    /// `struct sockaddr_un` (`include/uapi/linux/un.h`, 110 bytes, aligned to
    /// 2): `sun_path` 2.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_sockaddr_un"
    )]
    #[repr(C, align(2))]
    pub(super) struct SockaddrUn {
        _at_0: [u8; 2],
        pub(super) sun_path: [u8; 108],
    }

    /// `struct socket` (`include/linux/net.h`, 128 bytes, aligned to 64): `sk`
    /// 24.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_socket"
    )]
    #[repr(C, align(64))]
    pub(super) struct Socket {
        _at_0: [u8; 24],
        pub(super) sk: u64,
        _at_32: [u8; 96],
    }

    /// `struct socket_alloc` (`include/net/sock.h`, 704 bytes, aligned to 64):
    /// `socket` 0, `vfs_inode` 128.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_socket_alloc"
    )]
    #[repr(C, align(64))]
    pub(super) struct SocketAlloc {
        pub(super) socket: Socket,
        pub(super) vfs_inode: Inode,
        _at_672: [u8; 32],
    }

    /// `struct socket_wq` (`include/linux/net.h`, 64 bytes, aligned to 64):
    /// `flags` 32.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_socket_wq"
    )]
    #[repr(C, align(64))]
    pub(super) struct SocketWq {
        _at_0: [u8; 32],
        pub(super) flags: u64,
        _at_40: [u8; 24],
    }

    /// `struct st_ops_args`
    /// (`tools/testing/selftests/bpf/test_kmods/bpf_testmod.h`, 8 bytes,
    /// aligned to 8): `a` 0, the bytes `st_ops_btf_struct_access` of
    /// `bpf_testmod` admits stores into.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_st_ops_args"
    )]
    #[repr(C, align(8))]
    pub(super) struct StOpsArgs {
        pub(super) a: u64,
    }

    /// `struct super_block` (`include/linux/fs/super_types.h`, 1280 bytes,
    /// aligned to 64): `s_dev` 16.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_super_block"
    )]
    #[repr(C, align(64))]
    pub(super) struct SuperBlock {
        _at_0: [u8; 16],
        pub(super) s_dev: u32,
        _at_20: [u8; 1260],
    }

    /// `struct task_struct` (`include/linux/sched.h`, 3648 bytes, aligned to
    /// 64): `flags` 44, `prio` 104, `scx` 776, `nr_cpus_allowed` 1360,
    /// `cpus_ptr` 1368, `user_cpus_ptr` 1376, `cpus_mask` 1384,
    /// `migration_disabled` 1400, `mm` 1656, `pid` 1784,
    /// `tgid` 1788, `real_parent` 1800, `group_leader` 1848, `start_time` 2072,
    /// `real_cred` 2240, `cred` 2248, `comm` 2264, `nameidata` 2280,
    /// `nsproxy` 2352, `self_exec_id` 2528, `cgroups` 2768.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_task_struct"
    )]
    #[repr(C, align(64))]
    pub(super) struct TaskStruct {
        _at_0: [u8; 44],
        pub(super) flags: u32,
        _at_48: [u8; 56],
        pub(super) prio: i32,
        _at_108: [u8; 668],
        pub(super) scx: SchedExtEntity,
        _at_1040: [u8; 320],
        pub(super) nr_cpus_allowed: i32,
        _at_1364: [u8; 4],
        pub(super) cpus_ptr: u64,
        pub(super) user_cpus_ptr: u64,
        pub(super) cpus_mask: Cpumask,
        _at_1392: [u8; 8],
        pub(super) migration_disabled: u16,
        _at_1402: [u8; 254],
        pub(super) mm: u64,
        _at_1664: [u8; 120],
        pub(super) pid: i32,
        pub(super) tgid: i32,
        _at_1792: [u8; 8],
        pub(super) real_parent: u64,
        _at_1808: [u8; 40],
        pub(super) group_leader: u64,
        _at_1856: [u8; 216],
        pub(super) start_time: u64,
        _at_2080: [u8; 160],
        pub(super) real_cred: u64,
        pub(super) cred: u64,
        _at_2256: [u8; 8],
        pub(super) comm: [u8; 16],
        pub(super) nameidata: u64,
        _at_2288: [u8; 64],
        pub(super) nsproxy: u64,
        _at_2360: [u8; 168],
        pub(super) self_exec_id: u64,
        _at_2536: [u8; 232],
        pub(super) cgroups: u64,
        _at_2776: [u8; 872],
    }

    /// `struct tcp6_sock` (`include/linux/ipv6.h`, 2560 bytes, aligned to 64):
    /// `tcp` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_tcp6_sock"
    )]
    #[repr(C, align(64))]
    pub(super) struct Tcp6Sock {
        pub(super) tcp: TcpSock,
        _at_2432: [u8; 128],
    }

    /// `struct tcp_congestion_ops` (`include/net/tcp.h`, 192 bytes, aligned to
    /// 64): `name` 96.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_tcp_congestion_ops"
    )]
    #[repr(C, align(64))]
    pub(super) struct TcpCongestionOps {
        _at_0: [u8; 96],
        pub(super) name: [u8; 16],
        _at_112: [u8; 80],
    }

    /// `struct tcp_request_sock` (`include/linux/tcp.h`, 312 bytes, aligned to
    /// 8): `req` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_tcp_request_sock"
    )]
    #[repr(C, align(8))]
    pub(super) struct TcpRequestSock {
        pub(super) req: InetRequestSock,
        _at_256: [u8; 56],
    }

    /// `struct tcp_sock` (`include/linux/tcp.h`, 2432 bytes, aligned to 64):
    /// `inet_conn` 0, `reordering` 1424, `mss_cache` 1456, `snd_cwnd` 1460,
    /// `prr_out` 1464, `lost_out` 1468, `sacked_out` 1472, `is_cwnd_limited`
    /// 1479 (bits 3 to 3), `copied_seq` 1480, `retrans_out` 1496,
    /// `snd_ssthresh` 1508, `delivered` 1600, `delivered_ce` 1604, `write_seq`
    /// 1668, `lsndtime` 1676, `max_packets_out` 1688, `ecn_flags` 1744,
    /// `tcp_mstamp` 1760, `rcv_nxt` 1768, `snd_nxt` 1772, `snd_una` 1776,
    /// `srtt_us` 1784, `packets_out` 1788, `app_limited` 1812, `snd_cwnd_stamp`
    /// 2016, `prior_cwnd` 2020, `prr_delivered` 2024, `high_seq` 2276,
    /// `bpf_sock_ops_cb_flags` 2336, `is_mptcp` 2356.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_tcp_sock"
    )]
    #[repr(C, align(64))]
    pub(super) struct TcpSock {
        pub(super) inet_conn: InetConnectionSock,
        _at_1416: [u8; 8],
        pub(super) reordering: u32,
        _at_1428: [u8; 28],
        pub(super) mss_cache: u32,
        pub(super) snd_cwnd: u32,
        pub(super) prr_out: u32,
        pub(super) lost_out: u32,
        pub(super) sacked_out: u32,
        _at_1476: [u8; 3],
        pub(super) is_cwnd_limited: u8,
        pub(super) copied_seq: u32,
        _at_1484: [u8; 12],
        pub(super) retrans_out: u32,
        _at_1500: [u8; 8],
        pub(super) snd_ssthresh: u32,
        _at_1512: [u8; 88],
        pub(super) delivered: u32,
        pub(super) delivered_ce: u32,
        _at_1608: [u8; 60],
        pub(super) write_seq: u32,
        _at_1672: [u8; 4],
        pub(super) lsndtime: u32,
        _at_1680: [u8; 8],
        pub(super) max_packets_out: u32,
        _at_1692: [u8; 52],
        pub(super) ecn_flags: u8,
        _at_1745: [u8; 15],
        pub(super) tcp_mstamp: u64,
        pub(super) rcv_nxt: u32,
        pub(super) snd_nxt: u32,
        pub(super) snd_una: u32,
        _at_1780: [u8; 4],
        pub(super) srtt_us: u32,
        pub(super) packets_out: u32,
        _at_1792: [u8; 20],
        pub(super) app_limited: u32,
        _at_1816: [u8; 200],
        pub(super) snd_cwnd_stamp: u32,
        pub(super) prior_cwnd: u32,
        pub(super) prr_delivered: u32,
        _at_2028: [u8; 248],
        pub(super) high_seq: u32,
        _at_2280: [u8; 56],
        pub(super) bpf_sock_ops_cb_flags: u8,
        _at_2337: [u8; 19],
        pub(super) is_mptcp: u8,
        _at_2357: [u8; 75],
    }

    /// `struct tcp_timewait_sock` (`include/linux/tcp.h`, 248 bytes, aligned to
    /// 8): `tw_sk` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_tcp_timewait_sock"
    )]
    #[repr(C, align(8))]
    pub(super) struct TcpTimewaitSock {
        pub(super) tw_sk: InetTimewaitSock,
        _at_216: [u8; 32],
    }

    /// `struct timer_list` (`include/linux/timer_types.h`, 40 bytes, aligned to
    /// 8): `entry` 0, `expires` 16.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_timer_list"
    )]
    #[repr(C, align(8))]
    pub(super) struct TimerList {
        pub(super) entry: HlistNode,
        pub(super) expires: u64,
        _at_24: [u8; 16],
    }

    /// `struct timespec64` (`include/linux/time64.h`, 16 bytes, aligned to 8):
    /// `tv_nsec` 8.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_timespec64"
    )]
    #[repr(C, align(8))]
    pub(super) struct Timespec64 {
        _at_0: [u8; 8],
        pub(super) tv_nsec: i64,
    }

    /// `struct udp_sock` (`include/linux/udp.h`, 1344 bytes, aligned to 64):
    /// `inet` 0, `forward_deficit` 1176, `drop_counters` 1216.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_udp_sock"
    )]
    #[repr(C, align(64))]
    pub(super) struct UdpSock {
        pub(super) inet: InetSock,
        _at_1032: [u8; 144],
        pub(super) forward_deficit: i32,
        _at_1180: [u8; 36],
        pub(super) drop_counters: NumaDropCounters,
    }

    /// `struct udp_table` (`include/net/udp.h`, 32 bytes, aligned to 8): `mask`
    /// 24.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_udp_table"
    )]
    #[repr(C, align(8))]
    pub(super) struct UdpTable {
        _at_0: [u8; 24],
        pub(super) mask: u32,
        _at_28: [u8; 4],
    }

    /// `struct unix_address` (`include/net/af_unix.h`, 8 bytes, aligned to 4):
    /// `len` 4, `name` 8.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_unix_address"
    )]
    #[repr(C, align(4))]
    pub(super) struct UnixAddress {
        _at_0: [u8; 4],
        pub(super) len: i32,
        pub(super) name: [SockaddrUn; 0],
    }

    /// `struct unix_sock` (`include/net/af_unix.h`, 1088 bytes, aligned to 64):
    /// `sk` 0, `addr` 784.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_unix_sock"
    )]
    #[repr(C, align(64))]
    pub(super) struct UnixSock {
        pub(super) sk: Sock,
        pub(super) addr: u64,
        _at_792: [u8; 296],
    }

    /// `struct vm_area_struct` (`include/linux/mm_types.h`, 192 bytes, aligned
    /// to 64): `vm_start` 0, `vm_end` 8, `vm_mm` 16, `vm_flags` 32, `vm_pgoff`
    /// 80, `vm_file` 88.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_vm_area_struct"
    )]
    #[repr(C, align(64))]
    pub(super) struct VmAreaStruct {
        pub(super) vm_start: u64,
        pub(super) vm_end: u64,
        pub(super) vm_mm: u64,
        _at_24: [u8; 8],
        pub(super) vm_flags: u64,
        _at_40: [u8; 40],
        pub(super) vm_pgoff: u64,
        pub(super) vm_file: u64,
        _at_96: [u8; 96],
    }

    /// `struct wakeup_source` (`include/linux/pm_wakeup.h`, 192 bytes, aligned
    /// to 8): `name` 0, `entry` 16, `total_time` 96, `max_time` 104,
    /// `last_time` 112, `start_prevent_time` 120, `prevent_sleep_time` 128,
    /// `event_count` 136, `active_count` 144, `expire_count` 160,
    /// `wakeup_count` 168, `active` 184 (bits 0 to 0).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_wakeup_source"
    )]
    #[repr(C, align(8))]
    pub(super) struct WakeupSource {
        pub(super) name: u64,
        _at_8: [u8; 8],
        pub(super) entry: [u8; 16],
        _at_32: [u8; 64],
        pub(super) total_time: i64,
        pub(super) max_time: i64,
        pub(super) last_time: i64,
        pub(super) start_prevent_time: i64,
        pub(super) prevent_sleep_time: i64,
        pub(super) event_count: u64,
        pub(super) active_count: u64,
        _at_152: [u8; 8],
        pub(super) expire_count: u64,
        pub(super) wakeup_count: u64,
        _at_176: [u8; 8],
        pub(super) active: u8,
        _at_185: [u8; 7],
    }

    /// `struct work_struct` (`include/linux/workqueue_types.h`, 32 bytes,
    /// aligned to 8): the work item a deferred call takes, which the programs
    /// read through the struct that holds it (`work` of [`BpfMap`]).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_work_struct"
    )]
    #[repr(C, align(8))]
    pub(super) struct WorkStruct {
        _at_0: [u8; 32],
    }

    /// `struct xdp_buff` (`include/net/xdp.h`, 56 bytes, aligned to 8): `rxq`
    /// 32.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_xdp_buff"
    )]
    #[repr(C, align(8))]
    pub(super) struct XdpBuff {
        _at_0: [u8; 32],
        pub(super) rxq: u64,
        _at_40: [u8; 16],
    }

    /// `struct xdp_rxq_info` (`include/net/xdp.h`, 64 bytes, aligned to 64):
    /// `dev` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_xdp_rxq_info"
    )]
    #[repr(C, align(64))]
    pub(super) struct XdpRxqInfo {
        pub(super) dev: u64,
        _at_8: [u8; 56],
    }

    /// `struct xfrm_state` (`include/net/xfrm.h`, 832 bytes, aligned to 8):
    /// `replay_esn` 480.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_xfrm_state"
    )]
    #[repr(C, align(8))]
    pub(super) struct XfrmState {
        _at_0: [u8; 480],
        pub(super) replay_esn: u64,
        _at_488: [u8; 344],
    }

    /// `struct xsk_map` (`include/net/xdp_sock.h`, 280 bytes, aligned to 8):
    /// `map` 0.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_btf_xsk_map"
    )]
    #[repr(C, align(8))]
    pub(super) struct XskMap {
        pub(super) map: BpfMap,
        _at_272: [u8; 8],
    }
}

/// `struct __sk_buff` (`include/uapi/linux/bpf.h`, 192 bytes): the context
/// of the socket filter, `tc`, `cgroup/skb`, `lwt_*`, `sk_skb` and
/// `flow_dissector` programs. Each `__bpf_md_ptr` field (`flow_keys`, `sk`)
/// holds the 8 bytes of its pointer.
///
/// `PROG_TYPE` holds the program type of the program the context belongs to
/// and `EXPECTED_ATTACH_TYPE` its expected attach type, which together fix
/// the fields the kernel admits (`is_valid_access` of the program type) and
/// the helpers it admits (`get_func_proto`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_context___sk_buff"
)]
#[repr(C)]
struct SkBuff<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32 = 0> {
    len: u32,
    pkt_type: u32,
    mark: u32,
    queue_mapping: u32,
    protocol: u32,
    vlan_present: u32,
    vlan_tci: u32,
    vlan_proto: u32,
    priority: u32,
    ingress_ifindex: u32,
    ifindex: u32,
    tc_index: u32,
    cb: [u32; 5],
    hash: u32,
    tc_classid: u32,
    data: u32,
    data_end: u32,
    napi_id: u32,
    family: u32,
    remote_ip4: u32,
    local_ip4: u32,
    remote_ip6: [u32; 4],
    local_ip6: [u32; 4],
    remote_port: u32,
    local_port: u32,
    data_meta: u32,
    flow_keys: u64,
    tstamp: u64,
    wire_len: u32,
    gso_segs: u32,
    sk: u64,
    gso_size: u32,
    tstamp_type: u8,
    /// The 24 bits of `__u32 :24`, the padding the kernel keeps for future
    /// use.
    padding: [u8; 3],
    hwtstamp: u64,
}

/// `struct xdp_md` (`include/uapi/linux/bpf.h`, 24 bytes): the context of
/// the `xdp` programs.
///
/// `PROG_TYPE` holds the program type of the program the context belongs to
/// and `EXPECTED_ATTACH_TYPE` its expected attach type, which together fix
/// the fields the kernel admits (`is_valid_access` of the program type) and
/// the helpers it admits (`get_func_proto`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_context_xdp_md"
)]
#[repr(C)]
struct XdpMd<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32 = 0> {
    data: u32,
    data_end: u32,
    data_meta: u32,
    ingress_ifindex: u32,
    rx_queue_index: u32,
    egress_ifindex: u32,
}

/// `struct bpf_sock` (`include/uapi/linux/bpf.h`, 80 bytes): the context of
/// the `cgroup/sock_create`, `cgroup/sock_release` and `cgroup/post_bind*`
/// programs, and the socket `bpf_sk_fullsock` and the socket lookups answer.
///
/// `PROG_TYPE` holds the program type of the program the context belongs to
/// and `EXPECTED_ATTACH_TYPE` its expected attach type, which together fix
/// the fields the kernel admits (`is_valid_access` of the program type) and
/// the helpers it admits (`get_func_proto`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_context_bpf_sock"
)]
#[repr(C)]
struct BpfSock<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32 = 0> {
    bound_dev_if: u32,
    family: u32,
    r#type: u32,
    protocol: u32,
    mark: u32,
    priority: u32,
    src_ip4: u32,
    src_ip6: [u32; 4],
    src_port: u32,
    /// `__be16`, network byte order.
    dst_port: u16,
    /// The 16 bits of `__u16 :16`, zero padding.
    padding: u16,
    dst_ip4: u32,
    dst_ip6: [u32; 4],
    state: u32,
    rx_queue_mapping: i32,
}

/// A full socket the kernel types `PTR_TO_SOCKET`: the answer of
/// [`bpf_sk_lookup_tcp`], [`bpf_sk_lookup_udp`], [`bpf_sk_fullsock`] and
/// [`bpf_get_listener_sock`], and the `sk` field of `struct bpf_sock_ops`,
/// `struct bpf_sk_lookup` and `struct sk_reuseport_md`, read through the
/// layout of `struct bpf_sock` (`include/uapi/linux/bpf.h`, 80 bytes):
/// `bpf_sock_is_valid_access` admits every field, at the sizes `struct
/// bpf_sock` gives (`invalid sock access` elsewhere). The pointer a lookup
/// answers holds null or a referenced socket, which the program hands back
/// to [`bpf_sk_release`] on every path (`Unreleased reference`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_socket"
)]
#[repr(C)]
struct Socket {
    bound_dev_if: u32,
    family: u32,
    r#type: u32,
    protocol: u32,
    mark: u32,
    priority: u32,
    src_ip4: u32,
    src_ip6: [u32; 4],
    src_port: u32,
    /// `__be16`, network byte order.
    dst_port: u16,
    /// The 16 bits of `__u16 :16`, zero padding.
    padding: u16,
    dst_ip4: u32,
    dst_ip6: [u32; 4],
    state: u32,
    rx_queue_mapping: i32,
}

/// A socket the kernel types `PTR_TO_SOCK_COMMON`: the `sk` field of `struct
/// __sk_buff`, the answer of `bpf_skc_lookup_tcp`, and the argument every
/// helper that takes any socket kind admits (`ARG_PTR_TO_SOCK_COMMON`,
/// `ARG_PTR_TO_BTF_ID_SOCK_COMMON`: [`bpf_sk_release`], [`bpf_sk_fullsock`],
/// [`bpf_tcp_sock`], [`bpf_sk_storage_get`] and the rest), read through the
/// layout of `struct bpf_sock`: `bpf_sock_common_is_valid_access` hides
/// `type`, `protocol`, `mark` and `priority` (`invalid sock_common access`)
/// and admits the other fields. A socket of a narrower kind reaches such an
/// argument through `cast`, the conversion the kernel admits.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_sock_common"
)]
#[repr(C)]
struct SockCommon {
    bound_dev_if: u32,
    family: u32,
    r#type: u32,
    protocol: u32,
    mark: u32,
    priority: u32,
    src_ip4: u32,
    src_ip6: [u32; 4],
    src_port: u32,
    /// `__be16`, network byte order.
    dst_port: u16,
    /// The 16 bits of `__u16 :16`, zero padding.
    padding: u16,
    dst_ip4: u32,
    dst_ip6: [u32; 4],
    state: u32,
    rx_queue_mapping: i32,
}

/// A TCP socket the kernel types `PTR_TO_TCP_SOCK`, the answer of
/// [`bpf_tcp_sock`], read through `struct bpf_tcp_sock`
/// (`include/uapi/linux/bpf.h`, 112 bytes): `bpf_tcp_sock_is_valid_access`
/// admits each field at its own size (`invalid tcp_sock access` elsewhere).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_tcp_sock"
)]
#[repr(C)]
struct TcpSock {
    snd_cwnd: u32,
    srtt_us: u32,
    rtt_min: u32,
    snd_ssthresh: u32,
    rcv_nxt: u32,
    snd_nxt: u32,
    snd_una: u32,
    mss_cache: u32,
    ecn_flags: u32,
    rate_delivered: u32,
    rate_interval_us: u32,
    packets_out: u32,
    retrans_out: u32,
    total_retrans: u32,
    segs_in: u32,
    data_segs_in: u32,
    segs_out: u32,
    data_segs_out: u32,
    lost_out: u32,
    sacked_out: u32,
    bytes_received: u64,
    bytes_acked: u64,
    dsack_dups: u32,
    delivered: u32,
    delivered_ce: u32,
    icsk_retransmits: u32,
}

/// An XDP socket the kernel types `PTR_TO_XDP_SOCK`, the answer of a lookup
/// in a `BPF_MAP_TYPE_XSKMAP`, read through `struct bpf_xdp_sock`
/// (`include/uapi/linux/bpf.h`, 4 bytes): `bpf_xdp_sock_is_valid_access`
/// admits `queue_id` at 4 bytes alone.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_xdp_sock"
)]
#[repr(C)]
struct XdpSock {
    queue_id: u32,
}

/// The flow keys the kernel types `PTR_TO_FLOW_KEYS`, the `flow_keys` field
/// of the `struct __sk_buff` of a `flow_dissector` program (144), read
/// through `struct bpf_flow_keys` (`include/uapi/linux/bpf.h`, 56 bytes):
/// `flow_dissector_is_valid_access` answers the field non-null
/// (`net/core/filter.c`), `check_flow_keys_access` admits every access
/// inside the 56 bytes at a constant offset (`kernel/bpf/verifier.c:4957`
/// to `:4977`: `invalid access to flow keys off=4096 size=8` elsewhere), and
/// `adjust_ptr_min_max_vals` ends every pointer arithmetic with a scalar it
/// leaves unknown (`:14649`, `:14659`: `R1 pointer arithmetic on flow_keys
/// prohibited`).
/// `addrs` stands for the union of the IPv4 and the IPv6 addresses.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_flow_keys"
)]
#[repr(C)]
struct BpfFlowKeys {
    nhoff: u16,
    thoff: u16,
    addr_proto: u16,
    is_frag: u8,
    is_first_frag: u8,
    is_encap: u8,
    ip_proto: u8,
    /// `__be16`, network byte order.
    n_proto: u16,
    /// `__be16`, network byte order.
    sport: u16,
    /// `__be16`, network byte order.
    dport: u16,
    addrs: [u32; 8],
    flags: u32,
    /// `__be32`, network byte order.
    flow_label: u32,
}

/// `struct bpf_sock_addr` (`include/uapi/linux/bpf.h`, 72 bytes): the
/// context of the `cgroup/bind*`, `cgroup/connect*`, `cgroup/sendmsg*`,
/// `cgroup/recvmsg*`, `cgroup/getpeername*` and `cgroup/getsockname*`
/// programs. `sk` holds the 8 bytes of its pointer.
///
/// `PROG_TYPE` holds the program type of the program the context belongs to
/// and `EXPECTED_ATTACH_TYPE` its expected attach type, which together fix
/// the fields the kernel admits (`is_valid_access` of the program type) and
/// the helpers it admits (`get_func_proto`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_context_bpf_sock_addr"
)]
#[repr(C)]
struct BpfSockAddr<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32 = 0> {
    user_family: u32,
    user_ip4: u32,
    user_ip6: [u32; 4],
    user_port: u32,
    family: u32,
    r#type: u32,
    protocol: u32,
    msg_src_ip4: u32,
    msg_src_ip6: [u32; 4],
    sk: u64,
}

/// `struct bpf_sock_ops` (`include/uapi/linux/bpf.h`, 224 bytes): the
/// context of the `sockops` programs. `args` stands for the union of `args`,
/// `reply` and `replylong`; `sk`, `skb_data` and `skb_data_end` hold the 8
/// bytes of their pointers.
///
/// `PROG_TYPE` holds the program type of the program the context belongs to
/// and `EXPECTED_ATTACH_TYPE` its expected attach type, which together fix
/// the fields the kernel admits (`is_valid_access` of the program type) and
/// the helpers it admits (`get_func_proto`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_context_bpf_sock_ops"
)]
#[repr(C)]
struct BpfSockOps<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32 = 0> {
    op: u32,
    args: [u32; 4],
    family: u32,
    remote_ip4: u32,
    local_ip4: u32,
    remote_ip6: [u32; 4],
    local_ip6: [u32; 4],
    remote_port: u32,
    local_port: u32,
    is_fullsock: u32,
    snd_cwnd: u32,
    srtt_us: u32,
    bpf_sock_ops_cb_flags: u32,
    state: u32,
    rtt_min: u32,
    snd_ssthresh: u32,
    rcv_nxt: u32,
    snd_nxt: u32,
    snd_una: u32,
    mss_cache: u32,
    ecn_flags: u32,
    rate_delivered: u32,
    rate_interval_us: u32,
    packets_out: u32,
    retrans_out: u32,
    total_retrans: u32,
    segs_in: u32,
    data_segs_in: u32,
    segs_out: u32,
    data_segs_out: u32,
    lost_out: u32,
    sacked_out: u32,
    sk_txhash: u32,
    bytes_received: u64,
    bytes_acked: u64,
    sk: u64,
    skb_data: u64,
    skb_data_end: u64,
    skb_len: u32,
    skb_tcp_flags: u32,
    skb_hwtstamp: u64,
}

/// `struct sk_msg_md` (`include/uapi/linux/bpf.h`, 80 bytes): the context of
/// the `sk_msg` programs. `data`, `data_end` and `sk` hold the 8 bytes of
/// their pointers.
///
/// `PROG_TYPE` holds the program type of the program the context belongs to
/// and `EXPECTED_ATTACH_TYPE` its expected attach type, which together fix
/// the fields the kernel admits (`is_valid_access` of the program type) and
/// the helpers it admits (`get_func_proto`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_context_sk_msg_md"
)]
#[repr(C)]
struct SkMsgMd<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32 = 0> {
    data: u64,
    data_end: u64,
    family: u32,
    remote_ip4: u32,
    local_ip4: u32,
    remote_ip6: [u32; 4],
    local_ip6: [u32; 4],
    remote_port: u32,
    local_port: u32,
    size: u32,
    sk: u64,
}

/// `struct sk_reuseport_md` (`include/uapi/linux/bpf.h`, 56 bytes): the
/// context of the `sk_reuseport` programs, the 4 bytes past `hash` the
/// padding `repr(C)` places before the 8-byte `sk`. `data`, `data_end`, `sk`
/// and `migrating_sk` hold the 8 bytes of their pointers.
///
/// `PROG_TYPE` holds the program type of the program the context belongs to
/// and `EXPECTED_ATTACH_TYPE` its expected attach type, which together fix
/// the fields the kernel admits (`is_valid_access` of the program type) and
/// the helpers it admits (`get_func_proto`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_context_sk_reuseport_md"
)]
#[repr(C)]
struct SkReuseportMd<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32 = 0>
{
    data: u64,
    data_end: u64,
    len: u32,
    eth_protocol: u32,
    ip_protocol: u32,
    bind_inany: u32,
    hash: u32,
    sk: u64,
    migrating_sk: u64,
}

/// `struct bpf_sockopt` (`include/uapi/linux/bpf.h`, 40 bytes): the context
/// of the `cgroup/getsockopt` and `cgroup/setsockopt` programs. `sk`,
/// `optval` and `optval_end` hold the 8 bytes of their pointers.
///
/// `PROG_TYPE` holds the program type of the program the context belongs to
/// and `EXPECTED_ATTACH_TYPE` its expected attach type, which together fix
/// the fields the kernel admits (`is_valid_access` of the program type) and
/// the helpers it admits (`get_func_proto`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_context_bpf_sockopt"
)]
#[repr(C)]
struct BpfSockopt<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32 = 0> {
    sk: u64,
    optval: u64,
    optval_end: u64,
    level: i32,
    optname: i32,
    optlen: i32,
    retval: i32,
}

/// `struct bpf_sysctl` (`include/uapi/linux/bpf.h`, 8 bytes): the context of
/// the `cgroup/sysctl` programs.
///
/// `PROG_TYPE` holds the program type of the program the context belongs to
/// and `EXPECTED_ATTACH_TYPE` its expected attach type, which together fix
/// the fields the kernel admits (`is_valid_access` of the program type) and
/// the helpers it admits (`get_func_proto`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_context_bpf_sysctl"
)]
#[repr(C)]
struct BpfSysctl<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32 = 0> {
    write: u32,
    file_pos: u32,
}

/// `struct bpf_cgroup_dev_ctx` (`include/uapi/linux/bpf.h`, 12 bytes): the
/// context of the `cgroup/dev` programs.
///
/// `PROG_TYPE` holds the program type of the program the context belongs to
/// and `EXPECTED_ATTACH_TYPE` its expected attach type, which together fix
/// the fields the kernel admits (`is_valid_access` of the program type) and
/// the helpers it admits (`get_func_proto`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_context_bpf_cgroup_dev_ctx"
)]
#[repr(C)]
struct BpfCgroupDevCtx<
    const PROG_TYPE: u32,
    const EXPECTED_ATTACH_TYPE: u32 = 0,
> {
    access_type: u32,
    major: u32,
    minor: u32,
}

/// `struct bpf_sk_lookup` (`include/uapi/linux/bpf.h`, 72 bytes): the
/// context of the `sk_lookup` programs. `sk` stands for the union of `sk`
/// and `cookie`, the 8 bytes of the pointer; the 4 bytes past
/// `ingress_ifindex` are the tail padding `repr(C)` places after it.
///
/// `PROG_TYPE` holds the program type of the program the context belongs to
/// and `EXPECTED_ATTACH_TYPE` its expected attach type, which together fix
/// the fields the kernel admits (`is_valid_access` of the program type) and
/// the helpers it admits (`get_func_proto`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_context_bpf_sk_lookup"
)]
#[repr(C)]
struct BpfSkLookup<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32 = 0> {
    sk: u64,
    family: u32,
    protocol: u32,
    remote_ip4: u32,
    remote_ip6: [u32; 4],
    /// `__be16`, network byte order.
    remote_port: u16,
    /// The 16 bits of `__u16 :16`, zero padding.
    padding: u16,
    local_ip4: u32,
    local_ip6: [u32; 4],
    local_port: u32,
    ingress_ifindex: u32,
}

/// `struct pt_regs` (`arch/x86/include/uapi/asm/ptrace.h`, 168 bytes, the
/// x86-64 layout): the context of the `kprobe`, `uprobe` and `usdt`
/// programs, `bpf_user_pt_regs_t` of `struct bpf_perf_event_data`.
///
/// `PROG_TYPE` holds the program type of the program the context belongs to
/// and `EXPECTED_ATTACH_TYPE` its expected attach type, which together fix
/// the fields the kernel admits (`is_valid_access` of the program type) and
/// the helpers it admits (`get_func_proto`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_context_pt_regs"
)]
#[repr(C)]
struct PtRegs<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32 = 0> {
    r15: u64,
    r14: u64,
    r13: u64,
    r12: u64,
    rbp: u64,
    rbx: u64,
    r11: u64,
    r10: u64,
    r9: u64,
    r8: u64,
    rax: u64,
    rcx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    orig_rax: u64,
    rip: u64,
    cs: u64,
    eflags: u64,
    rsp: u64,
    ss: u64,
}

/// `struct bpf_perf_event_data` (`include/uapi/linux/bpf_perf_event.h`, 184
/// bytes): the context of the `perf_event` programs.
///
/// `PROG_TYPE` holds the program type of the program the context belongs to
/// and `EXPECTED_ATTACH_TYPE` its expected attach type, which together fix
/// the fields the kernel admits (`is_valid_access` of the program type) and
/// the helpers it admits (`get_func_proto`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_context_bpf_perf_event_data"
)]
#[repr(C)]
struct BpfPerfEventData<
    const PROG_TYPE: u32,
    const EXPECTED_ATTACH_TYPE: u32 = 0,
> {
    regs: PtRegs<PROG_TYPE, EXPECTED_ATTACH_TYPE>,
    sample_period: u64,
    addr: u64,
}

/// `struct bpf_raw_tracepoint_args` (`include/uapi/linux/bpf.h`, `__u64
/// args[0]`): the context of the `raw_tp` programs, `N` the arguments of the
/// tracepoint. The BTF programs (`tp_btf`, `fentry`, `fexit`, `fmod_ret`,
/// `lsm`, `struct_ops`, `iter`) read their context as the same array of 8-byte
/// arguments, each typed by the BTF of the function they attach to.
///
/// `PROG_TYPE` holds the program type of the program the context belongs to
/// and `EXPECTED_ATTACH_TYPE` its expected attach type, which together fix
/// the fields the kernel admits (`is_valid_access` of the program type) and
/// the helpers it admits (`get_func_proto`).
///
/// `HOOK` holds the hook an `lsm` or `lsm_cgroup` program attaches to, the
/// marker of [`lsm`] its `SEC()` names: the attach target the kernel reads
/// from `attach_btf_id`, which fixes the range of the return slot and of the
/// exit (`bpf_lsm_get_retval_range`, `kernel/bpf/bpf_lsm.c:452`) the way
/// `EXPECTED_ATTACH_TYPE` fixes the attach type. It holds the target an `iter`
/// program attaches to the same way, the marker of [`iter`] its `SEC()` names,
/// which fixes the helpers the program reaches (`bpf_iter_get_func_proto`,
/// `kernel/bpf/bpf_iter.c:370`). Every other program keeps `()`, its attach
/// target spelled by `N` and the two attach parameters.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_context_bpf_raw_tracepoint_args"
)]
#[repr(C)]
struct BpfRawTracepointArgs<
    const N: usize,
    const PROG_TYPE: u32,
    const EXPECTED_ATTACH_TYPE: u32 = 0,
    HOOK = (),
> {
    args: [u64; N],
    hook: core::marker::PhantomData<HOOK>,
}

/// The hooks of `include/linux/lsm_hook_defs.h` the `lsm` and `lsm_cgroup`
/// programs attach to, each the attach target the kernel reads from
/// `attach_btf_id` (the BTF function `bpf_lsm_<hook>`). Each marker takes the
/// name the `LSM_HOOK` line gives the hook, spelled as a Rust type
/// (`file_mprotect` reads [`lsm::FileMprotect`]), carries the compiler
/// identity `polyasm_ebpf_lsm_<hook>` (`polyasm_ebpf_lsm_file_mprotect`), and
/// states the `LSM_HOOK` line of the 7.3 tree in its doc: the return type,
/// the default answer and the arguments. [`BpfRawTracepointArgs`] carries the
/// marker as its `HOOK` parameter, and the compiler reads the range of the
/// return slot from the identity the way `bpf_lsm_get_retval_range`
/// (`kernel/bpf/bpf_lsm.c:452`) reads it from `attach_btf_id`: `[0, 1]` for a
/// hook of `bool_lsm_hooks` (`kernel/bpf/bpf_lsm.c:422`), the slot left out
/// for a `void` hook (`void_lsm_hooks`, `kernel/bpf/bpf_lsm.c:436`), and
/// `[-MAX_ERRNO, 0]` for every other hook.
mod lsm {
    /// `LSM_HOOK(int, 0, audit_rule_known, struct audit_krule *krule)`
    /// (`include/linux/lsm_hook_defs.h:434`), a hook of `bool_lsm_hooks`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_audit_rule_known"
    )]
    pub(super) struct AuditRuleKnown;

    /// `LSM_HOOK(int, 0, bdev_alloc_security, struct block_device *bdev)`
    /// (`include/linux/lsm_hook_defs.h:475`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_bdev_alloc_security"
    )]
    pub(super) struct BdevAllocSecurity;

    /// `LSM_HOOK(void, LSM_RET_VOID, bdev_free_security, struct block_device
    /// *bdev)` (`include/linux/lsm_hook_defs.h:476`), a `void` hook.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_bdev_free_security"
    )]
    pub(super) struct BdevFreeSecurity;

    /// `LSM_HOOK(int, 0, bdev_setintegrity, struct block_device *bdev, enum
    /// lsm_integrity_type type, const void *value, size_t size)`
    /// (`include/linux/lsm_hook_defs.h:477`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_bdev_setintegrity"
    )]
    pub(super) struct BdevSetintegrity;

    /// `LSM_HOOK(int, 0, bpf, int cmd, union bpf_attr *attr, unsigned int
    /// size, bool kernel)` (`include/linux/lsm_hook_defs.h:441`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_bpf"
    )]
    pub(super) struct Bpf;

    /// `LSM_HOOK(int, 0, bpf_map, struct bpf_map *map, fmode_t fmode)`
    /// (`include/linux/lsm_hook_defs.h:442`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_bpf_map"
    )]
    pub(super) struct BpfMap;

    /// `LSM_HOOK(int, 0, bpf_prog_load, struct bpf_prog *prog, union
    /// bpf_attr *attr, struct bpf_token *token, bool kernel)`
    /// (`include/linux/lsm_hook_defs.h:447`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_bpf_prog_load"
    )]
    pub(super) struct BpfProgLoad;

    /// `LSM_HOOK(int, 0, bpf_token_capable, const struct bpf_token *token,
    /// int cap)` (`include/linux/lsm_hook_defs.h:454`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_bpf_token_capable"
    )]
    pub(super) struct BpfTokenCapable;

    /// `LSM_HOOK(int, 0, bpf_token_cmd, const struct bpf_token *token, enum
    /// bpf_cmd cmd)` (`include/linux/lsm_hook_defs.h:453`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_bpf_token_cmd"
    )]
    pub(super) struct BpfTokenCmd;

    /// `LSM_HOOK(void, LSM_RET_VOID, bprm_committed_creds, const struct
    /// linux_binprm *bprm)` (`include/linux/lsm_hook_defs.h:56`), a `void`
    /// hook.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_bprm_committed_creds"
    )]
    pub(super) struct BprmCommittedCreds;

    /// `LSM_HOOK(int, 0, bprm_creds_for_exec, struct linux_binprm *bprm)`
    /// (`include/linux/lsm_hook_defs.h:52`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_bprm_creds_for_exec"
    )]
    pub(super) struct BprmCredsForExec;

    /// `LSM_HOOK(void, LSM_RET_VOID, file_free_security, struct file *file)`
    /// (`include/linux/lsm_hook_defs.h:193`), a `void` hook.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_file_free_security"
    )]
    pub(super) struct FileFreeSecurity;

    /// `LSM_HOOK(int, 0, file_mprotect, struct vm_area_struct *vma, unsigned
    /// long reqprot, unsigned long prot)`
    /// (`include/linux/lsm_hook_defs.h:206`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_file_mprotect"
    )]
    pub(super) struct FileMprotect;

    /// `LSM_HOOK(int, 0, file_open, struct file *file)`
    /// (`include/linux/lsm_hook_defs.h:215`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_file_open"
    )]
    pub(super) struct FileOpen;

    /// `LSM_HOOK(int, 0, file_permission, struct file *file, int mask)`
    /// (`include/linux/lsm_hook_defs.h:190`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_file_permission"
    )]
    pub(super) struct FilePermission;

    /// `LSM_HOOK(int, 0, file_receive, struct file *file)`
    /// (`include/linux/lsm_hook_defs.h:214`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_file_receive"
    )]
    pub(super) struct FileReceive;

    /// `LSM_HOOK(int, -EINVAL, getprocattr, struct task_struct *p, const
    /// char *name, char **value)` (`include/linux/lsm_hook_defs.h:301`), a
    /// hook of `bpf_lsm_disabled_hooks`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_getprocattr"
    )]
    pub(super) struct Getprocattr;

    /// `LSM_HOOK(void, LSM_RET_VOID, inet_csk_clone, struct sock *newsk,
    /// const struct request_sock *req)` (`include/linux/lsm_hook_defs.h:366`),
    /// a `void` hook.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_inet_csk_clone"
    )]
    pub(super) struct InetCskClone;

    /// `LSM_HOOK(int, 0, inode_getattr, const struct path *path)`
    /// (`include/linux/lsm_hook_defs.h:147`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_inode_getattr"
    )]
    pub(super) struct InodeGetattr;

    /// `LSM_HOOK(int, 0, inode_getxattr, struct dentry *dentry, const char
    /// *name)` (`include/linux/lsm_hook_defs.h:154`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_inode_getxattr"
    )]
    pub(super) struct InodeGetxattr;

    /// `LSM_HOOK(int, 0, inode_rename, struct inode *old_dir, struct dentry
    /// *old_dentry, struct inode *new_dir, struct dentry *new_dentry)`
    /// (`include/linux/lsm_hook_defs.h:137`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_inode_rename"
    )]
    pub(super) struct InodeRename;

    /// `LSM_HOOK(int, 0, inode_setxattr, struct mnt_idmap *idmap, struct
    /// dentry *dentry, const char *name, const void *value, size_t size, int
    /// flags)` (`include/linux/lsm_hook_defs.h:149`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_inode_setxattr"
    )]
    pub(super) struct InodeSetxattr;

    /// `LSM_HOOK(int, 0, inode_unlink, struct inode *dir, struct dentry
    /// *dentry)` (`include/linux/lsm_hook_defs.h:129`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_inode_unlink"
    )]
    pub(super) struct InodeUnlink;

    /// `LSM_HOOK(int, 0, inode_xattr_skipcap, const char *name)`
    /// (`include/linux/lsm_hook_defs.h:148`), a hook of `bool_lsm_hooks`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_inode_xattr_skipcap"
    )]
    pub(super) struct InodeXattrSkipcap;

    /// `LSM_HOOK(int, 0, ismaclabel, const char *name)`
    /// (`include/linux/lsm_hook_defs.h:304`), a hook of
    /// `bpf_lsm_disabled_hooks`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_ismaclabel"
    )]
    pub(super) struct Ismaclabel;

    /// `LSM_HOOK(int, 0, kernel_read_file, struct file *file, enum
    /// kernel_read_file_id id, bool contents)`
    /// (`include/linux/lsm_hook_defs.h:236`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_kernel_read_file"
    )]
    pub(super) struct KernelReadFile;

    /// `LSM_HOOK(int, 0, kernfs_init_security, struct kernfs_node *kn_dir,
    /// struct kernfs_node *kn)` (`include/linux/lsm_hook_defs.h:188`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_kernfs_init_security"
    )]
    pub(super) struct KernfsInitSecurity;

    /// `LSM_HOOK(int, 0, mmap_file, struct file *file, unsigned long reqprot,
    /// unsigned long prot, unsigned long flags)`
    /// (`include/linux/lsm_hook_defs.h:202`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_mmap_file"
    )]
    pub(super) struct MmapFile;

    /// `LSM_HOOK(int, -EINVAL, setprocattr, const char *name, void *value,
    /// size_t size)` (`include/linux/lsm_hook_defs.h:303`), a hook of
    /// `bpf_lsm_disabled_hooks`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_setprocattr"
    )]
    pub(super) struct Setprocattr;

    /// `LSM_HOOK(int, 0, sk_alloc_security, struct sock *sk, int family,
    /// gfp_t priority)` (`include/linux/lsm_hook_defs.h:358`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_sk_alloc_security"
    )]
    pub(super) struct SkAllocSecurity;

    /// `LSM_HOOK(int, 0, socket_bind, struct socket *sock, struct sockaddr
    /// *address, int addrlen)` (`include/linux/lsm_hook_defs.h:338`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_socket_bind"
    )]
    pub(super) struct SocketBind;

    /// `LSM_HOOK(int, 0, socket_connect, struct socket *sock, struct sockaddr
    /// *address, int addrlen)` (`include/linux/lsm_hook_defs.h:340`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_socket_connect"
    )]
    pub(super) struct SocketConnect;

    /// `LSM_HOOK(int, 0, socket_create, int family, int type, int protocol,
    /// int kern)` (`include/linux/lsm_hook_defs.h:334`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_socket_create"
    )]
    pub(super) struct SocketCreate;

    /// `LSM_HOOK(int, 0, socket_post_create, struct socket *sock, int family,
    /// int type, int protocol, int kern)`
    /// (`include/linux/lsm_hook_defs.h:335`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_socket_post_create"
    )]
    pub(super) struct SocketPostCreate;

    /// `LSM_HOOK(int, 0, socket_sendmsg, struct socket *sock, struct msghdr
    /// *msg, int size)` (`include/linux/lsm_hook_defs.h:344`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_socket_sendmsg"
    )]
    pub(super) struct SocketSendmsg;

    /// `LSM_HOOK(int, 0, task_alloc, struct task_struct *task, u64
    /// clone_flags)` (`include/linux/lsm_hook_defs.h:218`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_task_alloc"
    )]
    pub(super) struct TaskAlloc;

    /// `LSM_HOOK(void, LSM_RET_VOID, task_free, struct task_struct *task)`
    /// (`include/linux/lsm_hook_defs.h:220`), a `void` hook.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_task_free"
    )]
    pub(super) struct TaskFree;

    /// `LSM_HOOK(int, 0, userns_create, const struct cred *cred)`
    /// (`include/linux/lsm_hook_defs.h:267`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_lsm_userns_create"
    )]
    pub(super) struct UsernsCreate;
}

/// The targets of `bpf_iter_reg` the `iter` programs attach to, each the attach
/// target the kernel reads from `attach_btf_id` (the BTF function
/// `bpf_iter_<target>`, `bpf_iter_prog_supported`,
/// `kernel/bpf/bpf_iter.c:337`). Each marker takes the name of the target,
/// spelled as a Rust type (`tcp` reads [`iter::Tcp`]), carries the compiler
/// identity `polyasm_ebpf_iter_<target>` (`polyasm_ebpf_iter_tcp`), and states
/// the `DEFINE_BPF_ITER_FUNC` line of the 7.3 tree in its doc: the target and
/// the fields of `struct bpf_iter__<target>` past `meta`.
/// [`BpfRawTracepointArgs`] carries the marker as its `HOOK` parameter, and the
/// compiler reads the helpers the program reaches from the identity the way
/// `bpf_iter_get_func_proto` (`kernel/bpf/bpf_iter.c:370`) reads them from
/// `attach_btf_id`: the `get_func_proto` of the target, which admits
/// `bpf_setsockopt` and `bpf_getsockopt` for `tcp` and `unix`.
mod iter {
    /// `DEFINE_BPF_ITER_FUNC(bpf_link, struct bpf_iter_meta *meta, struct
    /// bpf_link *link)` (`kernel/bpf/link_iter.c:42`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_iter_bpf_link"
    )]
    pub(super) struct BpfLink;

    /// `DEFINE_BPF_ITER_FUNC(bpf_map, struct bpf_iter_meta *meta, struct
    /// bpf_map *map)` (`kernel/bpf/map_iter.c:42`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_iter_bpf_map"
    )]
    pub(super) struct BpfMap;

    /// `DEFINE_BPF_ITER_FUNC(bpf_map_elem, struct bpf_iter_meta *meta, struct
    /// bpf_map *map, void *key, void *value)` (`kernel/bpf/map_iter.c:169`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_iter_bpf_map_elem"
    )]
    pub(super) struct BpfMapElem;

    /// `DEFINE_BPF_ITER_FUNC(bpf_sk_storage_map, struct bpf_iter_meta *meta,
    /// struct bpf_map *map, struct sock *sk, void *value)`
    /// (`net/core/bpf_sk_storage.c:788`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_iter_bpf_sk_storage_map"
    )]
    pub(super) struct BpfSkStorageMap;

    /// `DEFINE_BPF_ITER_FUNC(cgroup, struct bpf_iter_meta *meta, struct cgroup
    /// *cgroup)` (`kernel/bpf/cgroup_iter.c:284`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_iter_cgroup"
    )]
    pub(super) struct Cgroup;

    /// `DEFINE_BPF_ITER_FUNC(dmabuf, struct bpf_iter_meta *meta, struct dma_buf
    /// *dmabuf)` (`kernel/bpf/dmabuf_iter.c:135`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_iter_dmabuf"
    )]
    pub(super) struct Dmabuf;

    /// `DEFINE_BPF_ITER_FUNC(ipv6_route, struct bpf_iter_meta *meta, struct
    /// fib6_info *rt)` (`net/ipv6/route.c:6893`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_iter_ipv6_route"
    )]
    pub(super) struct Ipv6Route;

    /// `DEFINE_BPF_ITER_FUNC(kmem_cache, struct bpf_iter_meta *meta, struct
    /// kmem_cache *s)` (`kernel/bpf/kmem_cache_iter.c:217`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_iter_kmem_cache"
    )]
    pub(super) struct KmemCache;

    /// `DEFINE_BPF_ITER_FUNC(ksym, struct bpf_iter_meta *meta, struct
    /// kallsym_iter *ksym)` (`kernel/kallsyms.c:852`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_iter_ksym"
    )]
    pub(super) struct Ksym;

    /// `DEFINE_BPF_ITER_FUNC(netlink, struct bpf_iter_meta *meta, struct
    /// netlink_sock *sk)` (`net/netlink/af_netlink.c:2762`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_iter_netlink"
    )]
    pub(super) struct Netlink;

    /// `DEFINE_BPF_ITER_FUNC(sockmap, struct bpf_iter_meta *meta, struct
    /// bpf_map *map, void *key, struct sock *sk)` (`net/core/sock_map.c:720`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_iter_sockmap"
    )]
    pub(super) struct Sockmap;

    /// `DEFINE_BPF_ITER_FUNC(task, struct bpf_iter_meta *meta, struct
    /// task_struct *task)` (`kernel/bpf/task_iter.c:175`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_iter_task"
    )]
    pub(super) struct Task;

    /// `DEFINE_BPF_ITER_FUNC(task_file, struct bpf_iter_meta *meta, struct
    /// task_struct *task, u32 fd, struct file *file)`
    /// (`kernel/bpf/task_iter.c:341`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_iter_task_file"
    )]
    pub(super) struct TaskFile;

    /// `DEFINE_BPF_ITER_FUNC(task_vma, struct bpf_iter_meta *meta, struct
    /// task_struct *task, struct vm_area_struct *vma)`
    /// (`kernel/bpf/task_iter.c:605`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_iter_task_vma"
    )]
    pub(super) struct TaskVma;

    /// `DEFINE_BPF_ITER_FUNC(tcp, struct bpf_iter_meta *meta, struct
    /// sock_common *sk_common, uid_t uid)` (`net/ipv4/tcp_ipv4.c:3578`), whose
    /// `bpf_iter_tcp_get_func_proto` (`net/ipv4/tcp_ipv4.c:3617`) admits
    /// `bpf_setsockopt` and `bpf_getsockopt`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_iter_tcp"
    )]
    pub(super) struct Tcp;

    /// `DEFINE_BPF_ITER_FUNC(udp, struct bpf_iter_meta *meta, struct udp_sock
    /// *udp_sk, uid_t uid, int bucket)` (`net/ipv4/udp.c:3863`).
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_iter_udp"
    )]
    pub(super) struct Udp;

    /// `DEFINE_BPF_ITER_FUNC(unix, struct bpf_iter_meta *meta, struct unix_sock
    /// *unix_sk, uid_t uid)` (`net/unix/af_unix.c:3874`), whose
    /// `bpf_iter_unix_get_func_proto` (`net/unix/af_unix.c:3913`) admits
    /// `bpf_setsockopt` and `bpf_getsockopt`.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_iter_unix"
    )]
    pub(super) struct Unix;
}

/// `struct bpf_nf_ctx` (`include/net/netfilter/nf_bpf_link.h`, 16 bytes): the
/// context of the `netfilter` programs, `state` and `skb` the 8 bytes of
/// their pointers.
///
/// `PROG_TYPE` holds the program type of the program the context belongs to
/// and `EXPECTED_ATTACH_TYPE` its expected attach type, which together fix
/// the fields the kernel admits (`is_valid_access` of the program type) and
/// the helpers it admits (`get_func_proto`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_context_bpf_nf_ctx"
)]
#[repr(C)]
struct BpfNfCtx<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32 = 0> {
    state: u64,
    skb: u64,
}

/// `struct trace_entry` (`include/linux/trace_events.h:85`, 8 bytes) and the
/// fields of the event past it: the record of a `tracepoint` program, the
/// 8192 bytes of `PERF_MAX_TRACE_SIZE` (`include/linux/trace_events.h:726`)
/// the kernel bounds each access to. `fields` stands for the fields of the
/// event (`struct trace_event_raw_<event>` past its `ent`), each at the
/// offset the format of the event gives it.
///
/// `tp_prog_is_valid_access` (`kernel/trace/bpf_trace.c:1486` to `:1499`)
/// admits a load alone (`BPF_READ`) of 1, 2, 4 or 8 bytes at an offset from
/// 8 (`sizeof(void *)`, past the common header) up to 8192, aligned to its
/// size (`off % size == 0`), and ends every other access: a load of the
/// common header, a store, a misaligned load (`invalid bpf_context
/// access`). `tracepoint_verifier_ops` (`:1501`) leaves `convert_ctx_access`
/// unset, so `check_ctx_access` (`kernel/bpf/verifier.c:4931`) admits the
/// context moved by a constant offset (`__check_ptr_off_reg`, `:4445`, with
/// `fixed_off_ok`), the access counted from the start of the record, and
/// ends a variable offset (`variable ctx access var_off=`) and a negative
/// one (`negative offset ctx ptr R1 off=-612 disallowed`). A helper or kfunc
/// argument of memory ends the context at any offset and size
/// (`check_helper_mem_access`, `:7015`, the `PTR_TO_CTX` of a program type
/// other than `syscall` falling to `R1 type=ctx expected=fp`), an argument
/// of the context (`ARG_PTR_TO_CTX`) takes it unmoved
/// (`check_func_arg_reg_off`, `:8490`: `dereference of modified ctx ptr`),
/// and an atomic on it ends wherever it stands (`BPF_ATOMIC stores into R1
/// ctx is not allowed`, `:6771`).
///
/// `PROG_TYPE` holds the program type of the program the context belongs to
/// and `EXPECTED_ATTACH_TYPE` its expected attach type, which together fix
/// the fields the kernel admits (`is_valid_access` of the program type) and
/// the helpers it admits (`get_func_proto`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_context_trace_entry"
)]
#[repr(C)]
struct TraceEntry<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32 = 0> {
    r#type: u16,
    flags: u8,
    preempt_count: u8,
    pid: i32,
    fields: [u8; 8184],
}

/// The context of a `syscall` program: the user buffer `ctx_in` of
/// `ctx_size_in` bytes `bpf_prog_test_run_syscall` copies in
/// (`net/bpf/test_run.c:1678`), the struct of arguments each program
/// defines for itself (`struct args`), read as the 65535 bytes of `U16_MAX`
/// the kernel bounds each access to.
///
/// `check_ctx_access` (`kernel/bpf/verifier.c:4931` to `:4953`) reads the
/// context of a `syscall` program (`is_var_ctx_off_allowed`, `:4893`) as a
/// region of `U16_MAX` bytes (`check_mem_region_access`, `:4357`): it admits
/// a load and a store of any size at a constant or a variable offset whose
/// bytes lie inside the 65535, aligned or unaligned
/// (`syscall_prog_is_valid_access`, `kernel/bpf/syscall.c:6509` to `:6518`,
/// admits every offset below `U16_MAX` and keeps no alignment), and ends an
/// access whose bytes reach past them (`outside of the allowed memory
/// range`), a variable offset whose minimum lies below zero (`min value is
/// negative`) and an unbounded one (`unbounded memory access`). A helper or
/// kfunc argument of memory takes the context the same way, moved or
/// unmoved, zero bytes among them (`check_helper_mem_access`, `:7080`;
/// `__check_func_arg_reg_off`, `:8562`), an argument of the context
/// (`ARG_PTR_TO_CTX`, the `__arg_ctx` of a global function) takes it unmoved,
/// and an atomic on it ends wherever it stands (`BPF_ATOMIC stores into R1
/// ctx is not allowed`, `:6771`). The kernel holds the bytes the program
/// reaches (`max_ctx_offset`) against `ctx_size_in` at the run alone
/// (`net/bpf/test_run.c:1695`).
///
/// `PROG_TYPE` holds the program type of the program the context belongs to
/// and `EXPECTED_ATTACH_TYPE` its expected attach type, which together fix
/// the fields the kernel admits (`is_valid_access` of the program type) and
/// the helpers it admits (`get_func_proto`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_context_syscall"
)]
#[repr(C)]
struct Syscall<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32 = 0> {
    bytes: [u8; 65535],
}

/// The context of a `lirc_mode2` program: the `__u32` sample the decoder
/// reads (`BPF_PROG_TYPE(BPF_PROG_TYPE_LIRC_MODE2, lirc_mode2, __u32, u32)`,
/// `include/linux/bpf_types.h:61`), the `bpf_sample` of `struct
/// ir_raw_event_ctrl` the kernel hands the program
/// (`drivers/media/rc/bpf-lirc.c`), 4 bytes.
///
/// `lirc_mode2_is_valid_access` (`drivers/media/rc/bpf-lirc.c:121` to
/// `:128`) admits a load (`BPF_READ`) of the 4 bytes at 0 alone and ends
/// every other access: a narrower or wider load, a load at another offset
/// and every store (`invalid bpf_context access`). `lirc_mode2_verifier_ops`
/// leaves `convert_ctx_access` unset, so the load reads the sample itself.
/// `lirc_mode2_func_proto` (`:83` to `:119`) admits `bpf_rc_repeat`,
/// `bpf_rc_keydown` and `bpf_rc_pointer_rel`, each taking the context
/// unmoved (`ARG_PTR_TO_CTX`), the map helpers (`lookup`, `update`,
/// `delete`, `push`, `pop`, `peek`), `bpf_ktime_get_ns`,
/// `bpf_ktime_get_boot_ns`, `bpf_tail_call`, `bpf_get_prandom_u32` and,
/// for a loader that holds `CAP_PERFMON`, `bpf_trace_printk`, and ends
/// every other helper.
///
/// `PROG_TYPE` holds the program type of the program the context belongs to
/// and `EXPECTED_ATTACH_TYPE` its expected attach type, which together fix
/// the fields the kernel admits (`is_valid_access` of the program type) and
/// the helpers it admits (`get_func_proto`).
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_context_lirc_mode2"
)]
#[repr(C)]
struct LircMode2<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32 = 0> {
    sample: u32,
}

/// The exit of a program type that bounds its return value: `r0` where its
/// signed value lies in `min..=max`, and the instruction every checker ends
/// where it lies outside.
#[inline(always)]
fn bounded(r0: u64, min: i64, max: i64) -> u64 {
    let value = r0.cast_signed();
    if value < min {
        return ended();
    }
    if value > max {
        return ended();
    }
    r0
}

/// A scalar the kernel bounds on its low 32 bits (`return_32bit`): `value`
/// where its low 32 bits, signed, lie in `min..=max`, and the instruction
/// every checker ends where they lie outside.
#[inline(always)]
fn bounded32(value: u64, min: i32, max: i32) -> u64 {
    let low = low32(value).cast_signed();
    if low < min {
        return ended();
    }
    if low > max {
        return ended();
    }
    value
}

/// `r0 = *(uN *)skb[off]` (`LD_ABS`) and `r0 = *(uN *)skb[src + off]`
/// (`LD_IND`): the `N` bytes at `off` of the packet slice in network order,
/// zero-extended into `r0`, or `None` where the packet ends before them, the
/// exit with `r0 = 0` the instruction carries. An offset from `SKF_LL_OFF`
/// (`-0x200000`) up to `SKF_NET_OFF` (`-0x100000`) addresses the link-layer
/// header the slice starts with, at `off - SKF_LL_OFF`.
#[inline(always)]
fn legacy_load<const N: usize>(packet: &[u8], off: i32) -> Option<u64> {
    let off = if (-0x200000..-0x100000).contains(&off) {
        off.wrapping_add(0x200000)
    } else {
        off
    };
    let start = usize::try_from(off).ok()?;
    let bytes = packet.get(start..start.checked_add(N)?)?;
    Some(
        bytes
            .iter()
            .fold(0, |value, &byte| (value << 8) | u64::from(byte)),
    )
}

/// A legacy packet load of `N` bytes (1, 2 or 4) at `off` in a function that
/// takes the context alone (a global function): the call
/// `bpf_gen_ld_abs` writes in place of the load, on the context the
/// function takes and the sign-extended offset, answering the bytes in
/// network order or `None` for the negative answer, the exit with `r0 = 0`
/// the rewrite carries.
#[inline(always)]
fn skb_load<const N: usize, C>(context: *const C, off: i32) -> Option<u64> {
    let skb = context.cast::<u8>();
    let off = i64::from(off).cast_unsigned();
    let r0 = match N {
        1 => bpf_skb_load_helper_8_no_cache(skb, off),
        2 => bpf_skb_load_helper_16_no_cache(skb, off),
        _ => bpf_skb_load_helper_32_no_cache(skb, off),
    };
    if r0.cast_signed() < 0 { None } else { Some(r0) }
}

/// The offset of a field of a kernel struct of [`kernel`], the field path
/// as the C source spells it: `field!(Sock, __sk_common.skc_family)` reads
/// `offsetof(struct sock, __sk_common.skc_family)`, the offset the loader
/// relocates the access to.
#[rustc_macro_transparency = "semiopaque"]
macro field($struct:ident, $($field:tt)+) {
    ::core::mem::offset_of!(kernel::$struct, $($field)+)
}

/// A `holds!` requirement the analysis leaves open: under the cfg
/// `polyasm_assert_pending`, each listed property of each body in the holding
/// sense, the way `holds!` requires it.
#[cfg(polyasm_assert_pending)]
#[rustc_macro_transparency = "semiopaque"]
pub(super) macro pending($($body:expr),+ $(,)? => $properties:tt) {
    holds!($($body),+ => $properties);
}

/// A `holds!` requirement the analysis leaves open: in the default build,
/// each body named as a used item of its block.
#[cfg(not(polyasm_assert_pending))]
#[rustc_macro_transparency = "semiopaque"]
pub(super) macro pending($($body:expr),+ $(,)? => $properties:tt) {
    $(let _ = $body;)+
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

/// The low 32 bits of a register, zero-extended: `(u32)v` of
/// `lib/test_bpf.c`.
const fn zext32(value: u64) -> u64 {
    value & 0xffff_ffff
}

/// The low 32 bits of a register, sign-extended: `(u64)(s32)v` of
/// `lib/test_bpf.c`.
const fn sext32(value: u64) -> u64 {
    let low = value & 0xffff_ffff;
    if low & 0x8000_0000 == 0 {
        low
    } else {
        low | 0xffff_ffff_0000_0000
    }
}

/// The shift amount a register holds, its low 32 bits.
const fn amount(value: u64) -> u32 {
    let [b0, b1, b2, b3, ..] = value.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

/// `__bpf_alu_result` of `lib/test_bpf.c:565`: the value the helper expects
/// of `v1 <op> v2`, both operands narrowed first under [`F_ALU32`] (by sign
/// extension under [`F_SIGNED`]), and `None` where the helper writes no
/// group: a zero divisor, and the divisor `-1` of a signed division, which
/// the verifier handles.
const fn alu_result(v1: u64, v2: u64, op: u8, flags: u32) -> Option<u64> {
    let signed = flags & F_SIGNED != 0;
    let (v1, v2) = if flags & F_ALU32 == 0 {
        (v1, v2)
    } else if signed {
        (sext32(v1), sext32(v2))
    } else {
        (zext32(v1), zext32(v2))
    };
    match op {
        BPF_MOV => Some(v2),
        BPF_AND => Some(v1 & v2),
        BPF_OR => Some(v1 | v2),
        BPF_XOR => Some(v1 ^ v2),
        BPF_LSH => Some(v1.wrapping_shl(amount(v2))),
        BPF_RSH => Some(v1.wrapping_shr(amount(v2))),
        BPF_ARSH => {
            Some(v1.cast_signed().wrapping_shr(amount(v2)).cast_unsigned())
        }
        BPF_ADD => Some(v1.wrapping_add(v2)),
        BPF_SUB => Some(v1.wrapping_sub(v2)),
        BPF_MUL => Some(v1.wrapping_mul(v2)),
        BPF_DIV if v2 == 0 || (signed && v2.cast_signed() == -1) => None,
        BPF_DIV if signed => Some(
            v1.cast_signed()
                .wrapping_div(v2.cast_signed())
                .cast_unsigned(),
        ),
        BPF_DIV => Some(v1.wrapping_div(v2)),
        BPF_MOD if v2 == 0 || (signed && v2.cast_signed() == -1) => None,
        BPF_MOD if signed => Some(
            v1.cast_signed()
                .wrapping_rem(v2.cast_signed())
                .cast_unsigned(),
        ),
        BPF_MOD => Some(v1.wrapping_rem(v2)),
        _ => Some(0),
    }
}

/// `__bpf_match_jmp_cond` of `lib/test_bpf.c:2388`: whether `v1 <op> v2`
/// holds, the unsigned comparisons on the 64 bits of each operand and the
/// signed ones on its signed value.
const fn jmp_match(v1: i64, v2: i64, op: u8) -> bool {
    match op {
        BPF_JSET => v1 & v2 != 0,
        BPF_JEQ => v1 == v2,
        BPF_JNE => v1 != v2,
        BPF_JGT => v1.cast_unsigned() > v2.cast_unsigned(),
        BPF_JGE => v1.cast_unsigned() >= v2.cast_unsigned(),
        BPF_JLT => v1.cast_unsigned() < v2.cast_unsigned(),
        BPF_JLE => v1.cast_unsigned() <= v2.cast_unsigned(),
        BPF_JSGT => v1 > v2,
        BPF_JSGE => v1 >= v2,
        BPF_JSLT => v1 < v2,
        BPF_JSLE => v1 <= v2,
        _ => false,
    }
}

/// `value(msb, delta, sign)` of `lib/test_bpf.c:867`: `sign * (1 << msb) +
/// delta`, the operand `__bpf_fill_pattern` draws.
const fn pattern_value(msb: u32, delta: i64, sign: i64) -> i64 {
    sign.wrapping_mul(1_i64.wrapping_shl(msb))
        .wrapping_add(delta)
}

/// The loop of `__bpf_fill_pattern` (`lib/test_bpf.c:872`): `$emit` once per
/// operand pair the helper draws, `$dst` and `$src` the two operands. The
/// first pattern runs every destination magnitude below `$dbits - 1`, every
/// source magnitude below `$sbits - 1` and the four sign pairs, each with a
/// block of `$block1` values around each magnitude; the second runs every
/// magnitude below the larger width minus one, the four sign pairs and a
/// block of `$block2` values around the magnitude, taken modulo the width of
/// each operand.
#[rustc_macro_transparency = "semiopaque"]
macro fill_pattern(
    $dbits:literal, $sbits:literal, $block1:literal, $block2:literal,
    |$dst:ident, $src:ident| $emit:block
) {
    let mut di = 0_u32;
    while di < $dbits - 1 {
        let mut si = 0_u32;
        while si < $sbits - 1 {
            let mut k = 0_u32;
            while k < 4 {
                let dst_sign: i64 = if k < 2 { 1 } else { -1 };
                let src_sign: i64 = if k & 1 == 0 { 1 } else { -1 };
                let mut db: i64 = -($block1 / 2);
                while db < ($block1 + 1) / 2 {
                    let mut sb: i64 = -($block1 / 2);
                    while sb < ($block1 + 1) / 2 {
                        let $dst = pattern_value(di, db, dst_sign);
                        let $src = pattern_value(si, sb, src_sign);
                        $emit
                        sb = sb.wrapping_add(1);
                    }
                    db = db.wrapping_add(1);
                }
                k = k.wrapping_add(1);
            }
            si = si.wrapping_add(1);
        }
        di = di.wrapping_add(1);
    }
    let magnitudes: u32 = if $dbits > $sbits { $dbits - 1 } else { $sbits - 1 };
    let mut bt = 0_u32;
    while bt < magnitudes {
        let mut k = 0_u32;
        while k < 4 {
            let dst_sign: i64 = if k < 2 { 1 } else { -1 };
            let src_sign: i64 = if k & 1 == 0 { 1 } else { -1 };
            let mut db: i64 = -($block2 / 2);
            while db < ($block2 + 1) / 2 {
                let mut sb: i64 = -($block2 / 2);
                while sb < ($block2 + 1) / 2 {
                    let $dst = pattern_value(bt % $dbits, db, dst_sign);
                    let $src = pattern_value(bt % $sbits, sb, src_sign);
                    $emit
                    sb = sb.wrapping_add(1);
                }
                db = db.wrapping_add(1);
            }
            k = k.wrapping_add(1);
        }
        bt = bt.wrapping_add(1);
    }
}

/// The groups of `__bpf_fill_alu_imm_regs` (`lib/test_bpf.c:1301`), one per
/// register `R0` to `R9`: `rd = $dst ll`, the instruction `$insn` on `rd`,
/// then `if wd == (s32)$res goto +2`, `rd >>= 32` and `if wd == $res >> 32
/// goto +2`, each with `r0 = __LINE__; exit` (1349 and 1354) on its fall
/// through, and `r0 = 1; exit` past the last group.
#[rustc_macro_transparency = "semiopaque"]
macro fill_registers {
    ($dst:expr, $res:expr, |$r:ident| $insn:expr) => {
        fill_registers!(@groups ($dst, $res, |$r| $insn) r0 r1 r2 r3 r4 r5 r6 r7 r8 r9)
    },
    (@groups ($dst:expr, $res:expr, |$r:ident| $insn:expr) $($rd:ident)+) => {{
        $(
            let $rd: u64 = const { $dst };
            let $rd = {
                let $r = $rd;
                $insn
            };
            if low32($rd) != low32(const { $res }) {
                return 1349;
            }
            let $rd = $rd >> 32;
            if low32($rd) != low32(const { $res >> 32 }) {
                return 1354;
            }
        )+
        let r0: u64 = 1;
        r0
    }},
}

/// The groups of `__bpf_fill_alu_reg_pairs` (`lib/test_bpf.c:1516`), one per
/// pair of `rd` and `rs`, each of `R0` to `R9`: `rd = $dst ll`, `rs = $src
/// ll` (which overwrites `rd` where the two name one register), the
/// instruction `$insn` on `rd` and `rs`, then the two 32-bit comparisons of
/// [`fill_registers`] with `$same` where the pair names one register and
/// `$res` for every other pair, with `r0 = __LINE__; exit` (1562 and 1567).
#[rustc_macro_transparency = "semiopaque"]
macro fill_pairs {
    ($dst:expr, $src:expr, $res:expr, $same:expr, |$x:ident, $y:ident| $insn:expr) => {{
        let mut r0: u64;
        let mut r1: u64;
        let mut r2: u64;
        let mut r3: u64;
        let mut r4: u64;
        let mut r5: u64;
        let mut r6: u64;
        let mut r7: u64;
        let mut r8: u64;
        let mut r9: u64;
        fill_pairs!(@rd ($dst, $src, $res, $same, |$x, $y| $insn)
            [r0 0 r1 1 r2 2 r3 3 r4 4 r5 5 r6 6 r7 7 r8 8 r9 9]
            [r0 0 r1 1 r2 2 r3 3 r4 4 r5 5 r6 6 r7 7 r8 8 r9 9]);
        r0 = 1;
        r0
    }},
    (@rd $row:tt [$($rd:ident $rdi:literal)+] $sources:tt) => {
        $(fill_pairs!(@rs $row $rd $rdi $sources);)+
    },
    (
        @rs ($dst:expr, $src:expr, $res:expr, $same:expr, |$x:ident, $y:ident| $insn:expr)
        $rd:ident $rdi:literal [$($rs:ident $rsi:literal)+]
    ) => {
        $(
            $rd = const { $dst };
            $rs = const { $src };
            $rd = {
                let $x = $rd;
                let $y = $rs;
                $insn
            };
            if low32($rd) != low32(const { if $rdi == $rsi { $same } else { $res } }) {
                return 1562;
            }
            $rd >>= 32;
            if low32($rd) != low32(const { (if $rdi == $rsi { $same } else { $res }) >> 32 }) {
                return 1567;
            }
        )+
    },
}

/// `may_goto`: the jump where the counter the kernel keeps in 8 hidden bytes
/// of the frame stands at zero, and one step down of the counter where it
/// falls through, so every loop the program closes through it ends.
#[inline(always)]
fn may_goto(count: &mut u64) -> bool {
    if *count == 0 {
        return true;
    }
    *count -= 1;
    false
}

/// The instruction every checker ends wherever it stands.
#[inline(always)]
fn ended() -> u64 {
    polyasm_assert_ebpf_ended()
}

/// The unprivileged loader of the body this call opens.
#[inline(always)]
fn unprivileged() {
    polyasm_assert_ebpf_unprivileged();
}

/// One capability the unprivileged loader of the body takes back.
#[inline(always)]
fn capable(capability: u32) {
    polyasm_assert_ebpf_capable(capability);
}

/// The kernel without a JIT of the body this call opens.
#[inline(always)]
fn interpreter() {
    polyasm_assert_ebpf_interpreter();
}

/// The sleepable loader of the body this call opens (`BPF_F_SLEEPABLE`).
#[inline(always)]
fn sleepable() {
    polyasm_assert_ebpf_sleepable();
}

/// The mark of the global function this call opens.
#[inline(always)]
fn global() {
    polyasm_assert_ebpf_global();
}

/// The guard of the instructions no edge of the instruction graph reaches:
/// the Kernel Safe and Express Data Path lanes end the program wherever it
/// stands, and the eBPF lane reads its answer as false.
#[inline(always)]
fn unreachable_instruction() -> bool {
    polyasm_assert_ebpf_unreachable_instruction()
}

/// `*(uN *)(address)` through an arena pointer: the `size` bytes the probe
/// load answers, zero where the arena holds no page there.
#[inline(always)]
fn arena_load(address: u64, size: u32) -> u64 {
    polyasm_assert_ebpf_arena_load(address, size)
}

/// `*(uN *)(address) = value` through an arena pointer: the probe store of
/// the low `size` bytes of `value`, dropped where the arena holds no page
/// there.
#[inline(always)]
fn arena_store(address: u64, size: u32, value: u64) {
    polyasm_assert_ebpf_arena_store(address, size, value);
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

/// `&object->field`: the address `off` bytes (a [`field`] offset) past the
/// start of the kernel object a BTF pointer addresses.
#[inline(always)]
fn field_of<T>(object: *const T, off: usize) -> *const u8 {
    object.cast::<u8>().wrapping_add(off)
}

/// The object a pointer field of a kernel struct addresses: the 8 bytes of
/// the field, read as the pointer they hold.
#[inline(always)]
fn kernel_pointer<T>(address: u64) -> *const T {
    core::ptr::with_exposed_provenance(offset(address))
}

/// `base->member`: the direct load the source spells of the member at the
/// [`field`] offset `off` of the struct `T` of [`kernel`], through a BTF
/// pointer the kernel holds untrusted (a pointer argument of an `fentry`,
/// `fexit` or `fmod_ret` program and of an `lsm` hook of
/// `untrusted_lsm_hooks`, and every pointer such a load or a socket cast of
/// it, `bpf_skc_to_unix_sock`, answers), answering
/// the member as `U`. `check_ptr_to_btf_access`
/// (`kernel/bpf/verifier.c:5986`) admits the load where `btf_struct_access`
/// (`kernel/bpf/btf.c:7432`) finds a member of the width of `U` at `off`, and
/// types the register by that member: the scalar of a scalar member, the
/// untrusted BTF pointer of the struct a pointer member names (`U` the
/// `*const` of that struct of [`kernel`], `sock->sk` reading
/// `btf_member::<kernel::Socket, *const kernel::Sock>(sock, field!(Socket,
/// sk))`), and the untrusted read-only memory a pointer to a scalar names
/// (`PTR_TO_MEM | MEM_RDONLY | PTR_UNTRUSTED`, `skb->head`, `U` the `*const`
/// of that scalar). The JIT turns the load into the probe load of its width
/// (`BPF_PROBE_MEM`), which answers zero where the address faults.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_btf_member"
)]
#[inline(always)]
fn btf_member<T, U: Member>(base: *const T, off: usize) -> U {
    let mut word = 0_u64;
    bpf_probe_read_kernel(
        core::ptr::from_mut(&mut word).cast(),
        u64::from(U::WIDTH),
        field_of(base, off),
    );
    U::from_word(word)
}

/// The type of a kernel member [`btf_member`] loads: an integer of the
/// width of the member, or the pointer the 8 bytes of a pointer member hold.
trait Member {
    /// The bytes of the member.
    const WIDTH: u32;

    /// The member the low [`Member::WIDTH`] bytes of `word` hold.
    fn from_word(word: u64) -> Self;
}

impl Member for u8 {
    const WIDTH: u32 = 1;

    #[inline(always)]
    fn from_word(word: u64) -> Self {
        low8(word)
    }
}

impl Member for u16 {
    const WIDTH: u32 = 2;

    #[inline(always)]
    fn from_word(word: u64) -> Self {
        low16(word)
    }
}

impl Member for u32 {
    const WIDTH: u32 = 4;

    #[inline(always)]
    fn from_word(word: u64) -> Self {
        low32(word)
    }
}

impl Member for u64 {
    const WIDTH: u32 = 8;

    #[inline(always)]
    fn from_word(word: u64) -> Self {
        word
    }
}

impl Member for i8 {
    const WIDTH: u32 = 1;

    #[inline(always)]
    fn from_word(word: u64) -> Self {
        low8(word).cast_signed()
    }
}

impl Member for i16 {
    const WIDTH: u32 = 2;

    #[inline(always)]
    fn from_word(word: u64) -> Self {
        low16(word).cast_signed()
    }
}

impl Member for i32 {
    const WIDTH: u32 = 4;

    #[inline(always)]
    fn from_word(word: u64) -> Self {
        low32(word).cast_signed()
    }
}

impl Member for i64 {
    const WIDTH: u32 = 8;

    #[inline(always)]
    fn from_word(word: u64) -> Self {
        word.cast_signed()
    }
}

impl<T> Member for *const T {
    const WIDTH: u32 = 8;

    #[inline(always)]
    fn from_word(word: u64) -> Self {
        kernel_pointer(word)
    }
}

/// `bpf_core_type_id_kernel(type)` (`tools/lib/bpf/bpf_core_read.h:230`): the
/// BTF id of the struct `T` of [`kernel`] in the kernel BTF, the constant the
/// loader writes into the `ld_imm64` of the program. The kernel reads it as a
/// known constant where a kfunc takes it in an argument of the suffix `__k`
/// (`is_kfunc_arg_constant`, `kernel/bpf/verifier.c:11421`), and
/// [`bpf_rdonly_cast`] answers an untrusted pointer to the struct it names
/// (`bpf_core_cast(ptr, type)`, `tools/lib/bpf/bpf_core_read.h:337`). The
/// compiler reads the struct from the identity `polyasm_ebpf_btf_<struct>` of
/// `T` (`polyasm_ebpf_btf_sock` for [`kernel::Sock`]), and the body answers 1,
/// a nonzero id, as the value of the constant.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_kernel_type_id"
)]
#[inline(always)]
const fn kernel_type_id<T>() -> u64 {
    1
}

/// The kernel object a raw pointer names, lent as the reference a kfunc
/// takes for an object argument: the program hands the register it holds,
/// whose trust and null-ness the kernel checks at the call (`Possibly NULL
/// pointer passed to trusted R1`, `R1 must be referenced or trusted`), so
/// the analysis reads them from the pointer the program hands.
#[inline(always)]
fn kernel_object<'a, T>(pointer: *const T) -> &'a T {
    // SAFETY: the reference stands for the register the program hands to
    // the kfunc, the object the kernel checks at the call.
    unsafe { &*pointer }
}

/// The kernel object a raw pointer names, lent as the `Option` a helper
/// takes for an argument the kernel admits null for
/// (`ARG_PTR_TO_BTF_ID_OR_NULL`): `None` for null, and otherwise the object of
/// the register the program hands, whose kind the kernel checks at the call.
#[inline(always)]
fn nullable_object<'a, T>(pointer: *const T) -> Option<&'a T> {
    // SAFETY: the pointer stands for the register the program hands to the
    // helper, null or the object the kernel checks at the call.
    unsafe { pointer.as_ref() }
}

/// A BTF pointer the kernel holds trusted (`PTR_TO_BTF_ID | PTR_TRUSTED`): a
/// pointer argument of a `tp_btf`, `iter` or `struct_ops` program and of an
/// `lsm` program outside the hooks of `untrusted_lsm_hooks`
/// (`prog_args_trusted`, `kernel/bpf/btf.c:6669`; `btf_ctx_access`,
/// `kernel/bpf/btf.c:7065`; `kernel/bpf/bpf_lsm.c:389`), and a field the
/// kernel keeps trusted past a trusted pointer (`type_is_trusted`,
/// `check_ptr_to_btf_access`, `kernel/bpf/verifier.c:5962`, `:5986`). The
/// pointer stays non-null, `is_trusted_reg` (`kernel/bpf/verifier.c:5122`)
/// admits it wherever a kfunc or helper takes a trusted argument, and a load
/// reads the field of `T` (a struct of [`kernel`]) at its offset, the kernel
/// ending a load past the struct (`access beyond struct`) and every store
/// (`only read is supported`). [`Trusted::get`] lends the reference a kfunc
/// or helper takes.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_trusted"
)]
#[repr(transparent)]
struct Trusted<'a, T>(core::ptr::NonNull<T>, core::marker::PhantomData<&'a T>);

impl<T> Clone for Trusted<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Trusted<'_, T> {}

impl<T> core::ops::Deref for Trusted<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: the pointer names the non-null object the kernel holds
        // alive for the program.
        unsafe { self.0.as_ref() }
    }
}

impl<'a, T> Trusted<'a, T> {
    /// The trusted object, as the reference a kfunc or helper takes.
    #[inline(always)]
    fn get(self) -> &'a T {
        // SAFETY: the pointer names the non-null object the kernel holds
        // alive for the program.
        unsafe { self.0.as_ref() }
    }

    /// The trusted object, as the raw pointer a kfunc or helper takes.
    #[inline(always)]
    fn as_ptr(self) -> *const T {
        self.0.as_ptr().cast_const()
    }
}

/// A BTF pointer the kernel holds trusted inside an RCU read region
/// (`PTR_TO_BTF_ID | MEM_RCU`): a field of a trusted or RCU pointer that
/// `BTF_TYPE_SAFE_RCU` lists (`kernel/bpf/verifier.c:5869` to `:5890`:
/// `task->cpus_ptr`, `task->cgroups`, `task->real_parent`,
/// `task->group_leader`, `cgroup->kn`, `css_set->dfl_cgrp`, `css->cgroup`),
/// loaded inside an RCU read region, which a program outside the sleepable
/// ones holds from its entry to its exit (`in_rcu_cs`):
/// `check_ptr_to_btf_access` marks the load `MEM_RCU`, non-null
/// (`kernel/bpf/verifier.c:6115`). `is_rcu_reg` admits it wherever a kfunc
/// takes an RCU argument (`KF_RCU`), and `bpf_rcu_read_unlock` turns it
/// untrusted (`PTR_UNTRUSTED`), so its use as a trusted argument past the
/// region ends the load.
#[cfg_attr(target_abi = "polyasm", rustc_diagnostic_item = "polyasm_ebpf_rcu")]
#[repr(transparent)]
struct Rcu<'a, T>(core::ptr::NonNull<T>, core::marker::PhantomData<&'a T>);

impl<T> Clone for Rcu<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Rcu<'_, T> {}

impl<T> core::ops::Deref for Rcu<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: the pointer names the non-null object the kernel holds
        // alive for the program.
        unsafe { self.0.as_ref() }
    }
}

impl<'a, T> Rcu<'a, T> {
    /// The RCU object, as the reference a kfunc or helper takes.
    #[inline(always)]
    fn get(self) -> &'a T {
        // SAFETY: the pointer names the non-null object the kernel holds
        // alive for the program.
        unsafe { self.0.as_ref() }
    }

    /// The RCU object, as the raw pointer a kfunc or helper takes.
    #[inline(always)]
    fn as_ptr(self) -> *const T {
        self.0.as_ptr().cast_const()
    }
}

/// A BTF object the program owns (`ref_obj_id`): an argument of a
/// `struct_ops` member that the kernel tags `__ref` (`skb__ref` of the
/// `enqueue` of `struct Qdisc_ops`, `task__ref` of
/// `bpf_testmod_ops.test_refcounted`), for which `do_check_common`
/// acquires a reference at the entry of the program
/// (`kernel/bpf/verifier.c:19624` to `:19633`, `ctx_arg_info.refcounted`),
/// handed to the program with `ref_obj_id` through `btf_ctx_access`
/// (`kernel/bpf/btf.c:7060`). The kernel holds it trusted (`is_trusted_reg`
/// counts a referenced register as trusted, `kernel/bpf/verifier.c:5125`) and
/// non-null, and the program releases it through a release kfunc or hands it
/// on (a kptr, a graph insertion, the return of a member that answers a
/// kptr) on every path: `check_reference_leak`
/// (`kernel/bpf/verifier.c:10593`) ends the load at an exit that still holds
/// it (`Unreleased reference`). [`Referenced::into_raw`] hands it on, once,
/// and [`Referenced::trusted`] lends it as a trusted pointer meanwhile.
#[cfg_attr(
    target_abi = "polyasm",
    rustc_diagnostic_item = "polyasm_ebpf_referenced"
)]
#[repr(transparent)]
struct Referenced<'a, T>(
    core::ptr::NonNull<T>,
    core::marker::PhantomData<&'a T>,
);

impl<T> core::ops::Deref for Referenced<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: the pointer names the non-null object the program owns.
        unsafe { self.0.as_ref() }
    }
}

impl<'a, T> Referenced<'a, T> {
    /// The owned object, lent as a trusted pointer that leaves the
    /// reference with the program.
    #[inline(always)]
    fn trusted(&self) -> Trusted<'a, T> {
        Trusted(self.0, core::marker::PhantomData)
    }

    /// The owned object, as the raw pointer a kfunc or helper takes, which
    /// leaves the reference with the program.
    #[inline(always)]
    fn as_ptr(&self) -> *const T {
        self.0.as_ptr().cast_const()
    }

    /// The owned object, handed on: the raw pointer a kptr exchange, a graph
    /// insertion or the return of the member takes, which ends the ownership
    /// of the program.
    #[inline(always)]
    fn into_raw(self) -> *mut T {
        self.0.as_ptr()
    }

    /// The owned object read as the struct `U` of the same object: the local
    /// struct the type id of an allocation names (`bpf_obj_new` answers its
    /// bytes, `Referenced<'static, u8>`), which a kptr field or a root of
    /// that struct takes, the reference staying with the program.
    #[inline(always)]
    fn cast<U>(self) -> Referenced<'a, U> {
        Referenced(self.0.cast(), core::marker::PhantomData)
    }

    /// The object a raw pointer holds, owned again: the reference a kptr
    /// exchange or a graph removal hands back, and the reference a program
    /// hands to a release kfunc a second time (the double release the
    /// kernel ends, `release kfunc expects referenced PTR_TO_BTF_ID`) or on
    /// a path past a release.
    #[inline(always)]
    fn from_raw(raw: *mut T) -> Self {
        // SAFETY: the program names the object the raw pointer holds, the
        // way the source hands the register to the call.
        Referenced(
            unsafe { core::ptr::NonNull::new_unchecked(raw) },
            core::marker::PhantomData,
        )
    }
}

/// The foreign declarations of the helper and the kfuncs that move an
/// object a field or a root types: [`bpf_kptr_xchg`], which swaps a kptr
/// field, and the graph kfuncs that link a node into a root
/// ([`bpf_list_push_front`], [`bpf_list_push_back`], [`bpf_rbtree_add`]),
/// take it out of the root ([`bpf_list_pop_front`],
/// [`bpf_list_pop_back`], [`bpf_list_del`], [`bpf_rbtree_remove`]) or peek
/// at it ([`bpf_list_front`], [`bpf_list_back`], [`bpf_rbtree_first`]). Each
/// declaration takes and answers the raw pointers of the kernel's prototype
/// (the field, the root, the `struct bpf_list_node` or `struct bpf_rb_node`
/// field of the object) under the kernel's own name and its compiler
/// identity. A body reads the call through the Rust function of the same
/// name in [`ebpf`](self), generic over the object, which calls the
/// declaration here; a body whose program does to the register what an owned
/// value leaves unspelled calls the declaration here itself (`raw::`).
mod raw {
    use super::*;

    unsafe extern "C" {
        /// `void *bpf_kptr_xchg(void *dst, void *ptr)`: the kernel takes `dst`
        /// as a referenced kptr field of a map value or of an allocated object
        /// at a constant offset (`ARG_KPTR_XCHG_DEST`) and `ptr` as null or a
        /// referenced pointer of the type the field names
        /// (`ARG_PTR_TO_BTF_ID_OR_NULL | OBJ_RELEASE`), moves the reference of
        /// `ptr` into the field and answers the pointer the field held, null or
        /// a reference the program releases on every path
        /// (`RET_PTR_TO_BTF_ID_OR_NULL`).
        ///
        /// The kernel types the call through `bpf_kptr_xchg_proto`
        /// (`RET_PTR_TO_BTF_ID_OR_NULL`, `ARG_KPTR_XCHG_DEST`,
        /// `ARG_PTR_TO_BTF_ID_OR_NULL | OBJ_RELEASE`): the answer first, then
        /// the arguments in order.
        #[cfg_attr(
            target_abi = "polyasm",
            rustc_diagnostic_item = "polyasm_ebpf_helper_kptr_xchg"
        )]
        pub(super) safe fn bpf_kptr_xchg(dst: *mut u8, ptr: *mut u8)
        -> *mut u8;

        /// `int bpf_rbtree_add(struct bpf_rb_root *root, struct bpf_rb_node
        /// *node, bool (less)(struct bpf_rb_node *a, const struct bpf_rb_node
        /// *b))`: under the `bpf_spin_lock` the BTF of `root` names
        /// (`bpf_spin_lock at off=16 must be held for bpf_rb_root`), the kfunc
        /// takes `node` as the `struct bpf_rb_node` field of an owning
        /// reference (`R2 expected pointer to allocated object`) and `less` as
        /// a local function, inside which the program keeps every lock and
        /// every tree as they stand, inserts the node and turns the reference
        /// into a non-owning one that the next unlock ends; it answers 0, or
        /// `-EINVAL` for a node a tree holds.
        ///
        /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS |
        /// KF_SPINLOCK_SAFE`.
        #[cfg_attr(
            target_abi = "polyasm",
            rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_rbtree_add"
        )]
        pub(super) safe fn bpf_rbtree_add(
            root: *mut u8,
            node: *mut u8,
            less: extern "C" fn(*mut u8, *const u8) -> bool,
        ) -> u64;

        /// `struct bpf_rb_node *bpf_rbtree_remove(struct bpf_rb_root *root,
        /// struct bpf_rb_node *node)`: under the lock of `root`, the kfunc
        /// takes `node` as a non-owning or refcounted owning reference
        /// (`bpf_rbtree_remove can only take non-owning or refcounted
        /// bpf_rb_node pointer`) and answers null or the removed node, an
        /// owning reference the program releases.
        ///
        /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL |
        /// KF_SPINLOCK_SAFE`.
        #[cfg_attr(
            target_abi = "polyasm",
            rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_rbtree_remove"
        )]
        pub(super) safe fn bpf_rbtree_remove(
            root: *mut u8,
            node: *mut u8,
        ) -> Option<Referenced<'static, BpfRbNode>>;

        /// `struct bpf_rb_node *bpf_rbtree_first(struct bpf_rb_root *root)`:
        /// under the lock of `root`, the kfunc answers null or the least node,
        /// a non-owning reference that the unlock ends.
        ///
        /// The kernel registers the kfunc with `KF_RET_NULL |
        /// KF_SPINLOCK_SAFE`.
        #[cfg_attr(
            target_abi = "polyasm",
            rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_rbtree_first"
        )]
        pub(super) safe fn bpf_rbtree_first(root: *mut u8) -> *mut u8;

        /// `int bpf_list_push_front(struct bpf_list_head *head, struct
        /// bpf_list_node *node)`: under the lock the BTF of `head` names
        /// (`bpf_spin_lock at off=32 must be held for bpf_list_head`), the
        /// kfunc takes `node` as the `struct bpf_list_node` field of an owning
        /// reference, links it first and turns the reference into a non-owning
        /// one; it answers 0, or `-EINVAL` for a node a list holds.
        ///
        /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS |
        /// KF_SPINLOCK_SAFE`.
        #[cfg_attr(
            target_abi = "polyasm",
            rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_list_push_front"
        )]
        pub(super) safe fn bpf_list_push_front(
            head: *mut u8,
            node: *mut u8,
        ) -> u64;

        /// `int bpf_list_push_back(struct bpf_list_head *head, struct
        /// bpf_list_node *node)`: [`bpf_list_push_front`] linking the node
        /// last.
        ///
        /// The kernel registers the kfunc with `KF_IMPLICIT_ARGS |
        /// KF_SPINLOCK_SAFE`.
        #[cfg_attr(
            target_abi = "polyasm",
            rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_list_push_back"
        )]
        pub(super) safe fn bpf_list_push_back(
            head: *mut u8,
            node: *mut u8,
        ) -> u64;

        /// `struct bpf_list_node *bpf_list_pop_front(struct bpf_list_head
        /// *head)`: under the lock of `head`, the kfunc unlinks the first node
        /// and answers null or it, an owning reference the program releases.
        ///
        /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL |
        /// KF_SPINLOCK_SAFE`.
        #[cfg_attr(
            target_abi = "polyasm",
            rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_list_pop_front"
        )]
        pub(super) safe fn bpf_list_pop_front(
            head: *mut u8,
        ) -> Option<Referenced<'static, BpfListNode>>;

        /// `struct bpf_list_node *bpf_list_pop_back(struct bpf_list_head
        /// *head)`: [`bpf_list_pop_front`] on the last node.
        ///
        /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL |
        /// KF_SPINLOCK_SAFE`.
        #[cfg_attr(
            target_abi = "polyasm",
            rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_list_pop_back"
        )]
        pub(super) safe fn bpf_list_pop_back(
            head: *mut u8,
        ) -> Option<Referenced<'static, BpfListNode>>;

        /// `struct bpf_list_node *bpf_list_del(struct bpf_list_head *head,
        /// struct bpf_list_node *node)`: under the lock of `head`, the kfunc
        /// unlinks the owning or non-owning `node` and answers null or it, an
        /// owning reference the program releases.
        ///
        /// The kernel registers the kfunc with `KF_ACQUIRE | KF_RET_NULL |
        /// KF_SPINLOCK_SAFE`.
        #[cfg_attr(
            target_abi = "polyasm",
            rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_list_del"
        )]
        pub(super) safe fn bpf_list_del(
            head: *mut u8,
            node: *mut u8,
        ) -> Option<Referenced<'static, BpfListNode>>;

        /// `struct bpf_list_node *bpf_list_front(struct bpf_list_head *head)`:
        /// under the lock of `head`, the kfunc answers null or the first node,
        /// a non-owning reference (`ptr_or_null_node_data(... non_own_ref`).
        ///
        /// The kernel registers the kfunc with `KF_RET_NULL |
        /// KF_SPINLOCK_SAFE`.
        #[cfg_attr(
            target_abi = "polyasm",
            rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_list_front"
        )]
        pub(super) safe fn bpf_list_front(head: *mut u8) -> *mut u8;

        /// `struct bpf_list_node *bpf_list_back(struct bpf_list_head *head)`:
        /// [`bpf_list_front`] on the last node.
        ///
        /// The kernel registers the kfunc with `KF_RET_NULL |
        /// KF_SPINLOCK_SAFE`.
        #[cfg_attr(
            target_abi = "polyasm",
            rustc_diagnostic_item = "polyasm_ebpf_kfunc_bpf_list_back"
        )]
        pub(super) safe fn bpf_list_back(head: *mut u8) -> *mut u8;
    }
}

/// A kptr field [`bpf_kptr_xchg`] swaps (`ARG_KPTR_XCHG_DEST`): a
/// referenced kptr ([`Kptr`]) or a per-CPU kptr ([`PercpuKptr`]) of a map
/// value or of an allocated object, holding null or an object of the type
/// the BTF of the field names.
trait Exchange {
    /// The type of the object the field holds.
    type Object;
}

impl<T> Exchange for Kptr<T> {
    type Object = T;
}

impl<T> Exchange for PercpuKptr<T> {
    type Object = T;
}

/// `&value->field`: the field of the `#[repr(C)]` struct `$struct` a raw
/// pointer to a map value or to an allocated object addresses
/// (`member!(v, MapValue, head)`), as a raw pointer of the type of the field,
/// the pointer moved by the offset of the field the way the instruction
/// moves it.
#[rustc_macro_transparency = "semiopaque"]
macro member($pointer:expr, $struct:ty, $($field:tt)+) {
    // SAFETY: the place stands for the register the program moves by the
    // offset of the field, the access the kernel checks at its use.
    unsafe { &raw mut (*$pointer.cast::<$struct>()).$($field)+ }
}

/// `void *bpf_kptr_xchg(void *dst, void *ptr)` read with the types the BTF
/// of the field gives: `dst` the kptr field at its constant offset in a map
/// value or an allocated object (`&raw mut value.field`, or [`member`] on the
/// raw pointer the program holds), `ptr` the reference the program moves
/// into the field (`Some` of the [`Referenced`] object of the type the field
/// names, `None` for the null the source passes), and the answer the
/// reference the field held, which the program owns again (`None` for null)
/// and releases or hands on on every path. It calls the declaration of
/// [`raw`], which the kernel types `RET_PTR_TO_BTF_ID_OR_NULL`,
/// `ARG_KPTR_XCHG_DEST` and `ARG_PTR_TO_BTF_ID_OR_NULL | OBJ_RELEASE`.
#[inline(always)]
fn bpf_kptr_xchg<F: Exchange>(
    dst: *mut F,
    ptr: Option<Referenced<'static, F::Object>>,
) -> Option<Referenced<'static, F::Object>> {
    let old = raw::bpf_kptr_xchg(
        dst.cast(),
        ptr.map_or(core::ptr::null_mut(), Referenced::into_raw)
            .cast(),
    );
    core::ptr::NonNull::new(old.cast())
        .map(|old| Referenced(old, core::marker::PhantomData))
}

/// The object of `T` whose node at `NODE` a graph kfunc answers, owned by
/// the program: the node moved back by `NODE` (`container_of(node, T,
/// node)`), the reference the kfunc answers.
#[inline(always)]
fn node_owner<N, T, const NODE: usize>(
    node: Referenced<'static, N>,
) -> Referenced<'static, T> {
    Referenced::from_raw(node.into_raw().cast::<u8>().wrapping_sub(NODE).cast())
}

/// The object of `T` whose node at `NODE` a graph kfunc answers as a
/// non-owning reference, null where the kfunc answers null.
#[inline(always)]
fn node_object<T, const NODE: usize>(node: *mut u8) -> *mut T {
    if node.is_null() {
        return core::ptr::null_mut();
    }
    node.wrapping_sub(NODE).cast()
}

/// `int bpf_list_push_front(struct bpf_list_head *head, struct bpf_list_node
/// *node)` read with the types the BTF of the head gives: `head` the
/// [`BpfListHead`] of `T` whose node stands at `NODE`, and `node` the owned
/// object the program links, moved into the call, the kernel taking its
/// `struct bpf_list_node` at `NODE` (`&f->node` of the source) and leaving
/// the program a non-owning reference that the unlock ends. It calls the
/// declaration of [`raw`].
#[inline(always)]
fn bpf_list_push_front<T, const NODE: usize>(
    head: *mut BpfListHead<T, NODE>,
    node: Referenced<'static, T>,
) -> u64 {
    raw::bpf_list_push_front(
        head.cast(),
        node.into_raw().cast::<u8>().wrapping_add(NODE),
    )
}

/// `int bpf_list_push_back(struct bpf_list_head *head, struct bpf_list_node
/// *node)`: [`bpf_list_push_front`] linking the object last.
#[inline(always)]
fn bpf_list_push_back<T, const NODE: usize>(
    head: *mut BpfListHead<T, NODE>,
    node: Referenced<'static, T>,
) -> u64 {
    raw::bpf_list_push_back(
        head.cast(),
        node.into_raw().cast::<u8>().wrapping_add(NODE),
    )
}

/// `int bpf_rbtree_add(struct bpf_rb_root *root, struct bpf_rb_node *node,
/// bool (less)(...))` read with the types the BTF of the root gives: `root`
/// the [`BpfRbRoot`] of `T` whose node stands at `NODE`, `node` the owned
/// object the program inserts, moved into the call, the kernel taking its
/// `struct bpf_rb_node` at `NODE` and leaving the program a non-owning
/// reference that the unlock ends, and `less` the local function that
/// orders two nodes. It calls the declaration of [`raw`].
#[inline(always)]
fn bpf_rbtree_add<T, const NODE: usize>(
    root: *mut BpfRbRoot<T, NODE>,
    node: Referenced<'static, T>,
    less: extern "C" fn(*mut u8, *const u8) -> bool,
) -> u64 {
    raw::bpf_rbtree_add(
        root.cast(),
        node.into_raw().cast::<u8>().wrapping_add(NODE),
        less,
    )
}

/// `struct bpf_list_node *bpf_list_pop_front(struct bpf_list_head *head)`
/// read with the types the BTF of the head gives: the object of `T` whose
/// first node the kfunc takes out, owned by the program (`None` for null),
/// its node moved back to the object by `NODE`. It calls the declaration of
/// [`raw`].
#[inline(always)]
fn bpf_list_pop_front<T, const NODE: usize>(
    head: *mut BpfListHead<T, NODE>,
) -> Option<Referenced<'static, T>> {
    raw::bpf_list_pop_front(head.cast()).map(node_owner::<_, T, NODE>)
}

/// `struct bpf_list_node *bpf_list_pop_back(struct bpf_list_head *head)`:
/// [`bpf_list_pop_front`] on the last node.
#[inline(always)]
fn bpf_list_pop_back<T, const NODE: usize>(
    head: *mut BpfListHead<T, NODE>,
) -> Option<Referenced<'static, T>> {
    raw::bpf_list_pop_back(head.cast()).map(node_owner::<_, T, NODE>)
}

/// `struct bpf_list_node *bpf_list_del(struct bpf_list_head *head, struct
/// bpf_list_node *node)` read with the types the BTF of the head gives:
/// `node` the owning or non-owning object of `T` the program names, whose
/// node at `NODE` the kfunc takes out, and the answer that object, owned by
/// the program (`None` for null). It calls the declaration of [`raw`].
#[inline(always)]
fn bpf_list_del<T, const NODE: usize>(
    head: *mut BpfListHead<T, NODE>,
    node: *mut T,
) -> Option<Referenced<'static, T>> {
    raw::bpf_list_del(head.cast(), node.cast::<u8>().wrapping_add(NODE))
        .map(node_owner::<_, T, NODE>)
}

/// `struct bpf_rb_node *bpf_rbtree_remove(struct bpf_rb_root *root, struct
/// bpf_rb_node *node)` read with the types the BTF of the root gives:
/// `node` the non-owning or refcounted owning object of `T` the program
/// names, whose node at `NODE` the kfunc takes out, and the answer that
/// object, owned by the program (`None` for null). It calls the declaration
/// of [`raw`].
#[inline(always)]
fn bpf_rbtree_remove<T, const NODE: usize>(
    root: *mut BpfRbRoot<T, NODE>,
    node: *mut T,
) -> Option<Referenced<'static, T>> {
    raw::bpf_rbtree_remove(root.cast(), node.cast::<u8>().wrapping_add(NODE))
        .map(node_owner::<_, T, NODE>)
}

/// `struct bpf_rb_node *bpf_rbtree_first(struct bpf_rb_root *root)` read
/// with the types the BTF of the root gives: null or the object of `T` whose
/// node stands least, a non-owning reference that the unlock ends. It calls
/// the declaration of [`raw`].
#[inline(always)]
fn bpf_rbtree_first<T, const NODE: usize>(
    root: *mut BpfRbRoot<T, NODE>,
) -> *mut T {
    node_object::<T, NODE>(raw::bpf_rbtree_first(root.cast()))
}

/// `struct bpf_list_node *bpf_list_front(struct bpf_list_head *head)` read
/// with the types the BTF of the head gives: null or the object of `T`
/// whose node stands first, a non-owning reference. It calls the
/// declaration of [`raw`].
#[inline(always)]
fn bpf_list_front<T, const NODE: usize>(
    head: *mut BpfListHead<T, NODE>,
) -> *mut T {
    node_object::<T, NODE>(raw::bpf_list_front(head.cast()))
}

/// `struct bpf_list_node *bpf_list_back(struct bpf_list_head *head)`:
/// [`bpf_list_front`] on the last node.
#[inline(always)]
fn bpf_list_back<T, const NODE: usize>(
    head: *mut BpfListHead<T, NODE>,
) -> *mut T {
    node_object::<T, NODE>(raw::bpf_list_back(head.cast()))
}

/// Argument `i` of a BTF program (the 8 bytes at `8 * i` of its context)
/// that the kernel types as a trusted pointer to `T`.
#[inline(always)]
fn trusted_argument<'a, T>(context: *const u8, i: isize) -> Trusted<'a, T> {
    let object = kernel_pointer::<T>(load64(context, 8 * i)).cast_mut();
    // SAFETY: the 8 bytes at `8 * i` of the context hold the trusted,
    // non-null object the kernel passes to the program.
    Trusted(
        unsafe { core::ptr::NonNull::new_unchecked(object) },
        core::marker::PhantomData,
    )
}

/// Argument `i` of a BTF program that the kernel types as a trusted pointer
/// to `T` that may hold null (`PTR_TRUSTED | PTR_MAYBE_NULL`: an argument
/// named with the suffix `__nullable`, and an argument `raw_tp_null_args`
/// marks for a `tp_btf` program, `kernel/bpf/btf.c:7069`, `:7090`): `None`
/// for null.
#[inline(always)]
fn nullable_argument<'a, T>(
    context: *const u8,
    i: isize,
) -> Option<Trusted<'a, T>> {
    let object = kernel_pointer::<T>(load64(context, 8 * i)).cast_mut();
    core::ptr::NonNull::new(object)
        .map(|object| Trusted(object, core::marker::PhantomData))
}

/// Field `i` of the context of an `iter` program that the kernel types
/// `PTR_TO_BUF | PTR_MAYBE_NULL | MEM_RDONLY` (the `key` of a map element
/// iterator, `bpf_iter_reg` `ctx_arg_info`): `None` for null, and otherwise
/// the `N` bytes of the key of the map the program attaches to, the size the
/// kernel holds the bytes the program reads against at attach
/// (`max_rdonly_access`, `bpf_iter_attach_map`, `kernel/bpf/map_iter.c:100`
/// to `:131`).
#[inline(always)]
fn buffer_argument<'a, const N: usize>(
    context: *const u8,
    i: isize,
) -> Option<&'a [u8; N]> {
    let buffer = core::ptr::with_exposed_provenance::<[u8; N]>(offset(load64(
        context,
        8 * i,
    )));
    // SAFETY: the 8 bytes at `8 * i` of the context hold null or the key of
    // the element the iterator stands at.
    unsafe { buffer.as_ref() }
}

/// Field `i` of the context of an `iter` program that the kernel types
/// `PTR_TO_BUF | PTR_MAYBE_NULL` (the `value` of a map element iterator):
/// `None` for null, and otherwise the `N` bytes of the value of the map the
/// program attaches to, which the program reads and writes, the size the
/// kernel holds the bytes the program reaches against at attach
/// (`max_rdwr_access`).
#[inline(always)]
fn buffer_argument_mut<'a, const N: usize>(
    context: *const u8,
    i: isize,
) -> Option<&'a mut [u8; N]> {
    let buffer = core::ptr::with_exposed_provenance_mut::<[u8; N]>(offset(
        load64(context, 8 * i),
    ));
    // SAFETY: the 8 bytes at `8 * i` of the context hold null or the value of
    // the element the iterator stands at.
    unsafe { buffer.as_mut() }
}

/// Argument `i` of a `struct_ops` program that the kernel tags `__ref`: the
/// object the program owns from its entry.
#[inline(always)]
fn referenced_argument<'a, T>(
    context: *const u8,
    i: isize,
) -> Referenced<'a, T> {
    let object = kernel_pointer::<T>(load64(context, 8 * i)).cast_mut();
    // SAFETY: the 8 bytes at `8 * i` of the context hold the non-null object
    // whose reference the kernel acquires for the program.
    Referenced(
        unsafe { core::ptr::NonNull::new_unchecked(object) },
        core::marker::PhantomData,
    )
}

/// The trusted pointer the 8 bytes of a field listed in
/// `BTF_TYPE_SAFE_TRUSTED` hold (`bprm->file`, `file->f_inode`, `meta->seq`,
/// `kernel/bpf/verifier.c:5909` to `:5924`), loaded through a trusted
/// pointer: `check_ptr_to_btf_access` keeps the load `PTR_TRUSTED` and
/// non-null outside any RCU read region.
#[inline(always)]
fn trusted_pointer<'a, T>(address: u64) -> Trusted<'a, T> {
    let object = kernel_pointer::<T>(address).cast_mut();
    // SAFETY: the field holds the non-null object the kernel keeps alive
    // past the trusted pointer the program loads it through.
    Trusted(
        unsafe { core::ptr::NonNull::new_unchecked(object) },
        core::marker::PhantomData,
    )
}

/// The RCU pointer the 8 bytes of a field listed in `BTF_TYPE_SAFE_RCU`
/// hold, loaded inside an RCU read region.
#[inline(always)]
fn rcu_pointer<'a, T>(address: u64) -> Rcu<'a, T> {
    let object = kernel_pointer::<T>(address).cast_mut();
    // SAFETY: the field holds the non-null object the kernel keeps alive
    // through the RCU read region.
    Rcu(
        unsafe { core::ptr::NonNull::new_unchecked(object) },
        core::marker::PhantomData,
    )
}

/// The trusted pointer the 8 bytes of a field listed in
/// `BTF_TYPE_SAFE_TRUSTED_OR_NULL` hold (`dentry->d_inode`, `socket->sk`,
/// `vma->vm_mm`, `vma->vm_file`, `kernel/bpf/verifier.c:5926` to `:5937`),
/// loaded through a trusted pointer: `check_ptr_to_btf_access` types the
/// load `PTR_TRUSTED | PTR_MAYBE_NULL` (`kernel/bpf/verifier.c:6111`), so
/// a null check settles it the way it settles [`nullable_argument`]: `None`
/// for null.
#[inline(always)]
fn nullable_pointer<'a, T>(address: u64) -> Option<Trusted<'a, T>> {
    let object = kernel_pointer::<T>(address).cast_mut();
    core::ptr::NonNull::new(object)
        .map(|object| Trusted(object, core::marker::PhantomData))
}

/// `*(u64 *)(base + off)` on a kptr field: the 8 bytes of the field, read
/// as the pointer they hold, null or the object.
#[inline(always)]
fn load_kptr(base: *const u8, off: isize) -> *mut u8 {
    core::ptr::with_exposed_provenance_mut(offset(load64(base, off)))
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
