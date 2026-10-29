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
//!   map pointer with zero takes it as `&u8`, the non-null reference the kernel
//!   holds it as.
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
//! - An encoding the kernel ends before it walks a path (`check_cfg`, the
//!   reserved fields of an instruction, the two halves of `ld_imm64`, the
//!   offset of a `BPF_PSEUDO_MAP_VALUE` load at or past `value_size`) reads as
//!   a body of [`ended`] alone, after the instructions that precede it.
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
//! - The context a program addresses through `r1` (`struct __sk_buff`, `struct
//!   sk_msg_md`, `struct bpf_sk_lookup`, `struct bpf_sock_addr`, the argument
//!   array of a tracing program) reads as the bytes of its struct, lent as
//!   `&[u8; N]`, or `&mut [u8; N]` where the program writes it, `N` the size of
//!   the struct; an access at a field reads [`load8`] to [`store64`] on
//!   `context.as_ptr()` at the value of the `offsetof` the source spells, the
//!   field named in the doc. The context of a `syscall` program reads as the
//!   65535 bytes (`U16_MAX`) the kernel bounds each of its accesses to, at any
//!   offset and alignment.
//! - An access at a constant offset of the unmoved context that the program
//!   type ends wherever it stands reads as [`ended`]: a field the type hides, a
//!   size or an offset inside a field outside the accesses the field admits,
//!   the padding and the bytes past the struct, a write to a field the type
//!   keeps read-only (`invalid bpf_context access`, `size 4 must be 8`), an
//!   access that breaks the alignment of its size under
//!   `BPF_F_STRICT_ALIGNMENT` (`misaligned context access`), and an access the
//!   program type admits for the privileged loader alone (`data` of a
//!   `cgroup/skb` program, which the unprivileged loader ends as `invalid
//!   bpf_context access`). An access through a context pointer the program
//!   moves spells the move, and so do an atomic on the context and a store of a
//!   pointer into it, whose [`address`] stands for the leak the unprivileged
//!   loader ends (`R1 leaks addr`).
//! - The packet of a program type that keeps it read-only (`lwt_in`, `lwt_out`)
//!   reads as `&[u8]`, so a store into it writes through a shared reference
//!   (`cannot write into packet`). A field of a kernel object the program
//!   reaches through a pointer of the context (`ctx->skb->len`,
//!   `ctx->state->pf` of a `netfilter` program) reads as a shared reference to
//!   the field, written the same way (`only read is supported`), and a pointer
//!   the kernel answers as untrusted memory (`ctx->skb->data`) reads as a raw
//!   pointer argument.
//! - `flow_keys` reads as `&mut [u8; 56]`, the bytes of `struct bpf_flow_keys`,
//!   and the buffer of a writable raw tracepoint reads as `&mut [u8; 8]`, the
//!   bytes of `struct bpf_testmod_test_writable_ctx`.
//! - The socket a pointer field of the context answers (`skb->sk`, the `sk` of
//!   `struct bpf_sock_ops`, `struct bpf_sk_lookup`, `struct sk_reuseport_md`
//!   and of the `iter/sockmap` context) reads as a raw pointer argument (`sk:
//!   *const u8`), null or a socket, and so does the socket a helper answers
//!   (`bpf_sk_fullsock`, `bpf_tcp_sock`, `bpf_skc_to_tcp_sock`, a lookup in a
//!   socket map), each checked with `is_null`; an access at a field reads
//!   [`load8`] to [`load64`] on the pointer at the value of the `offsetof` the
//!   source spells, in `struct bpf_sock` (80 bytes), `struct bpf_tcp_sock` (112
//!   bytes) or `struct bpf_xdp_sock` (4 bytes) as the kernel types the pointer.
//! - An access at a constant offset of a socket that the kernel ends from the
//!   type of the pointer wherever it stands reads as [`ended`]: a field of the
//!   full socket read through a `sock_common` pointer (`invalid sock_common
//!   access`), a size or an offset inside a field outside the accesses the
//!   field admits and the bytes past the struct (`invalid sock access`,
//!   `invalid tcp_sock access`), and a field the attach type of a `cgroup/sock`
//!   program hides (`invalid bpf_context access`). So does a helper call the
//!   program type ends wherever it stands (`cannot update sockmap in this
//!   context`).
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
//!   functions that return 'int'`) read as [`ended`].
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
//!   under the kernel's own name.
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
//!   the block, which the kernel checks once for every argument its prototype
//!   admits and whose calls it checks against that prototype alone: a pointer
//!   to a scalar or a struct reads as a raw pointer the kernel takes as null or
//!   as memory of the size of the pointee (a local `#[repr(C)]` struct of the
//!   fields the source names), a pointer of the context type of the program or
//!   `__arg_ctx` as the unmoved context, `__arg_nonnull` as a reference,
//!   `__arg_trusted` as a reference to the kernel object, `__arg_trusted
//!   __arg_nullable` as an `Option` of that reference, and `__arg_untrusted` as
//!   a raw pointer whose loads read [`bpf_probe_read_kernel`], the probe load
//!   the kernel translates them to. A global function the program calls on a
//!   dead path alone stays outside the check, the way the kernel leaves it
//!   unwalked.
//! - A global variable of `.rodata` (`const volatile`), which the loader
//!   freezes before the load, reads as a `const` of the value the program gives
//!   it, and as a shared reference argument where the program takes its
//!   address; a `.bss` or `.data` variable a global function reaches with no
//!   parameter reads as a `static mut` of the block.
//! - `struct task_struct` reads as [`TaskStruct`], the fields of it the
//!   programs read, and a trusted task pointer as a reference to it.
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
//!   and `None` stands for the empty slot the call falls through.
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
//!   it; a load through an untrusted pointer (a `__kptr_untrusted` field, a
//!   referenced kptr loaded outside an RCU region) reads
//!   [`bpf_probe_read_kernel`], the probe load the kernel translates it to.
//! - An object a program allocates (`bpf_obj_new`, `bpf_percpu_obj_new`) reads
//!   as the raw pointer the kfunc answers, an access of a field as [`load32`]
//!   to [`store64`] at the offset of the field in the struct the doc names, and
//!   `container_of(node, T, field)` as `wrapping_sub` of that offset; the
//!   constant `bpf_core_type_id_local(T)` the loader writes reads as an
//!   argument of the body (`local_type_id`, or `<t>_id` where the program
//!   allocates more than one type). A `struct bpf_spin_lock`, `struct
//!   bpf_rb_root` or `struct bpf_list_head` global of a `.data.*` or `.bss.*`
//!   section reads as a `&mut [u8; 4]` or `&mut [u8; 16]` argument under its
//!   own name, and a `static` function the compiler inlines into the program
//!   (`__always_inline`, the `static` helpers of a C program) as an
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
//! - An arena (`BPF_MAP_TYPE_ARENA`) reads as the raw pointer argument of a map
//!   (`arena: *const u8`) the program hands to [`bpf_arena_alloc_pages`],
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
//!   offset the x86-64 kernel BTF gives it, named in the doc of the body, and a
//!   load through a BTF pointer at such an offset reads
//!   [`bpf_probe_read_kernel`]. A map a callback or a global function reaches
//!   with no parameter reads as a `static` of the block for a callback and as a
//!   leading parameter of a global function, the map pointer its own `ld_imm64`
//!   loads.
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
//! - A pointer field of a trusted task the program loads (`task->real_parent`,
//!   `real_parent->real_parent`, `task->cgroups`) reads as an `Option` of a
//!   reference argument of the body under the name of the field (`None` for
//!   null), or as a raw pointer argument where the program reads fields past it
//!   through [`bpf_probe_read_kernel`]. Inside an RCU read region the kernel
//!   holds it as an RCU pointer; its use as a trusted argument outside the
//!   region that loaded it, or past a load outside any region in a sleepable
//!   program (`R2 type=untrusted_ptr_ expected=ptr_, trusted_ptr_, rcu_ptr_`),
//!   reads as [`ended`].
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
//!   `verifier/scale.c`; `prog_tests/global_data_init.c`; the global data and
//!   map objects whose load a `prog_tests/*.c` file states:
//!   `progs/test_mmap.c`, `progs/test_skeleton.c`, `progs/test_subskeleton.c`
//!   with its libraries, `progs/linked_vars*.c`, `progs/test_static_linked*.c`,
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
//!   `progs/arena_spin_lock.c`.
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
//!   `prog_tests/signal_pending.c`, `prog_tests/log_buf.c` with
//!   `progs/test_log_buf.c`, `prog_tests/token.c`,
//!   `prog_tests/unpriv_bpf_disabled.c`, `prog_tests/signed_loader.c`;
//!   `progs/test_custom_sec_handlers.c`, the token objects
//!   (`progs/token_lsm.c`, `progs/priv_prog.c`, `progs/priv_freplace_prog.c`,
//!   `progs/token_kallsyms.c` and the token loads of
//!   `progs/dummy_st_ops_success.c`), `progs/test_unpriv_bpf_disabled.c` and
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
//!   `progs/struct_ops_arena_attach.c`, `progs/dummy_st_ops_success.c`,
//!   `progs/trace_dummy_st_ops.c`; the congestion control objects of
//!   `prog_tests/bpf_tcp_ca.c` (`progs/bpf_cubic.c`, `progs/bpf_cc_cubic.c`,
//!   `progs/bpf_dctcp.c`, `progs/bpf_dctcp_release.c`,
//!   `progs/tcp_ca_incompl_cong_ops.c`, `progs/tcp_ca_kfunc.c`,
//!   `progs/tcp_ca_update.c`, `progs/tcp_ca_write_sk_pacing.c`), the qdisc
//!   objects of `prog_tests/bpf_qdisc.c` (`progs/bpf_qdisc_fifo.c`,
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

mod alignment;
mod arena;
mod arithmetic;
mod async_callback;
mod atomic;
mod attachment;
#[cfg(any())]
mod bounds;
mod btf;
mod byte_swap;
mod call;
mod checkers;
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
    safe fn bpf_ringbuf_reserve(
        ringbuf: *const u8,
        size: u64,
        flags: u64,
    ) -> *mut u8;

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
    /// region of `size` bytes (`ARG_PTR_TO_UNINIT_MEM`,
    /// `ARG_CONST_SIZE_OR_ZERO`), `flags` as 0 and `ptr` as an uninitialized
    /// 16-byte dynptr slot of the frame (`ARG_PTR_TO_DYNPTR | DYNPTR_TYPE_LOCAL
    /// | MEM_UNINIT`), which the call initializes over `data`.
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
    safe fn bpf_strtol(
        buf: *const u8,
        buf_len: u64,
        flags: u64,
        res: *mut i64,
    ) -> i64;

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
    safe fn bpf_copy_from_user(
        dst: *mut u8,
        size: u32,
        user_ptr: *const u8,
    ) -> i64;

    /// `s64 bpf_tcp_raw_check_syncookie_ipv4(struct iphdr *iph, struct
    /// tcphdr *th)`: the kernel takes `iph` and `th` as readable memory of
    /// 20 bytes each (`ARG_PTR_TO_FIXED_SIZE_MEM`).
    safe fn bpf_tcp_raw_check_syncookie_ipv4(
        iph: *const u8,
        th: *const u8,
    ) -> i64;

    /// `int bpf_dynptr_from_skb(struct __sk_buff *skb, u64 flags, struct
    /// bpf_dynptr *ptr__uninit)`: the kfunc initializes the 16-byte frame
    /// slot `ptr__uninit` as a dynptr over the packet of `skb`.
    safe fn bpf_dynptr_from_skb(
        skb: *const u8,
        flags: u64,
        ptr: *mut u8,
    ) -> i32;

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
    /// program at `index`, returning to the caller where the slot stands
    /// empty.
    safe fn bpf_tail_call(
        ctx: *const u8,
        prog_array_map: *const u8,
        index: u32,
    ) -> i64;

    /// `long bpf_ringbuf_reserve_dynptr(void *ringbuf, u32 size, u64 flags,
    /// struct bpf_dynptr *ptr)`: the kernel takes `ringbuf` as a ring buffer
    /// map and `ptr` as an uninitialized 16-byte dynptr slot of the frame,
    /// and initializes the slot as a reference the program releases through
    /// [`bpf_ringbuf_submit_dynptr`] on every path, whatever the reservation
    /// answers.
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

    /// `long bpf_timer_cancel(struct bpf_timer *timer)`: the kernel takes
    /// `timer` as the `struct bpf_timer` field of a map value
    /// (`ARG_PTR_TO_TIMER`) and cancels the timer, answering 1 for a timer
    /// that stood armed, 0 for an idle one, `-EINVAL` for a timer left
    /// uninitialized and `-EDEADLK` from the callback of the timer itself.
    safe fn bpf_timer_cancel(timer: *mut u8) -> i64;

    /// `int bpf_timer_cancel_async(struct bpf_timer *timer)`: the kfunc
    /// takes `timer` as the `struct bpf_timer` field of a map value and
    /// deactivates the timer without waiting for a running callback.
    safe fn bpf_timer_cancel_async(timer: *mut u8) -> i32;

    /// `u64 bpf_ktime_get_boot_ns(void)`: the helper answers the boot clock
    /// in nanoseconds, an unknown number.
    safe fn bpf_ktime_get_boot_ns() -> u64;

    /// `int bpf_wq_start(struct bpf_wq *wq, unsigned int flags)`: the kfunc
    /// takes `wq` as the `struct bpf_wq` field of a map value and queues the
    /// workqueue, answering 0 or `-EINVAL`.
    safe fn bpf_wq_start(wq: *mut u8, flags: u32) -> i32;

    /// `long bpf_rc_keydown(void *ctx, u32 protocol, u64 scancode, u32
    /// toggle)`: the helper of a `lirc_mode2` program takes `ctx` as the
    /// context and reports the key `scancode` of `protocol` as pressed.
    safe fn bpf_rc_keydown(
        ctx: *const u8,
        protocol: u32,
        scancode: u64,
        toggle: u32,
    ) -> i64;

    /// `long bpf_rc_pointer_rel(void *ctx, s32 rel_x, s32 rel_y)`: the helper
    /// of a `lirc_mode2` program takes `ctx` as the context and reports a
    /// relative pointer movement.
    safe fn bpf_rc_pointer_rel(ctx: *const u8, rel_x: i32, rel_y: i32) -> i64;

    /// `long bpf_snprintf_btf(char *str, u32 str_size, struct btf_ptr *ptr,
    /// u32 btf_ptr_size, u64 flags)`: the helper of a tracing program takes
    /// `str` as writable memory of `str_size` bytes and `ptr` as readable
    /// memory of `btf_ptr_size` bytes (`struct btf_ptr`: `ptr` 0, `type_id`
    /// 8, `flags` 12), and prints the object `ptr` points to as the type
    /// `type_id` names.
    safe fn bpf_snprintf_btf(
        str: *mut u8,
        str_size: u32,
        ptr: *const u8,
        btf_ptr_size: u32,
        flags: u64,
    ) -> i64;

    /// `struct bpf_ksock *bpf_ksock_create(const struct bpf_ksock_create_opts
    /// *opts, u32 opts__sz, int *err__uninit)`: the kfunc of a sleepable
    /// context (`KF_SLEEPABLE`) takes `opts` as readable memory of
    /// `opts__sz` bytes and `err` as writable memory of 4 bytes the program
    /// may leave unwritten, and answers null or a referenced kernel socket
    /// the program releases on every path (`KF_ACQUIRE | KF_RET_NULL`).
    safe fn bpf_ksock_create(
        opts: *const u8,
        opts_sz: u32,
        err: *mut i32,
    ) -> *mut u8;

    /// `void bpf_ksock_release(struct bpf_ksock *ks)`: the kfunc releases the
    /// reference `ks` holds (`KF_RELEASE`).
    safe fn bpf_ksock_release(ks: *mut u8);

    /// `int bpf_ksock_connect(struct bpf_ksock *ks, const union
    /// bpf_ksock_addr *addr, u32 addr__sz)`: the kfunc of a sleepable context
    /// (`KF_SLEEPABLE`) takes `ks` as a kernel socket and `addr` as readable
    /// memory of `addr__sz` bytes, and connects the socket.
    safe fn bpf_ksock_connect(
        ks: *mut u8,
        addr: *const u8,
        addr_sz: u32,
    ) -> i32;

    /// `struct bpf_ksock *bpf_ksock_acquire(struct bpf_ksock *ks)`: the kfunc
    /// takes `ks` as an RCU or trusted kernel socket (`KF_RCU`) and answers
    /// null or a new reference to it (`KF_ACQUIRE | KF_RET_NULL`).
    safe fn bpf_ksock_acquire(ks: *mut u8) -> *mut u8;

    /// `int bpf_ksock_send(struct bpf_ksock *ks, const void *data, u32
    /// data__sz)`: the kfunc of a sleepable context (`KF_SLEEPABLE`) takes
    /// `ks` as a kernel socket and `data` as readable memory of `data__sz`
    /// bytes, and sends the bytes.
    safe fn bpf_ksock_send(ks: *mut u8, data: *const u8, data_sz: u32) -> i32;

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

    /// `s64 bpf_csum_update(struct sk_buff *skb, __wsum csum)`: the kernel
    /// takes `skb` as the unmoved context (`ARG_PTR_TO_CTX`) and `csum` as
    /// any value, and folds `csum` into the checksum of the packet.
    safe fn bpf_csum_update(skb: *const u8, csum: u32) -> i64;

    /// `u64 bpf_get_socket_cookie(void *ctx)`: the kernel takes `ctx` as the
    /// unmoved context (`ARG_PTR_TO_CTX`) and answers the cookie of its
    /// socket.
    safe fn bpf_get_socket_cookie(ctx: *const u8) -> u64;

    /// `u64 bpf_get_netns_cookie(void *ctx)`: the kernel takes `ctx` as the
    /// unmoved context or null (`ARG_PTR_TO_CTX_OR_NULL`) and answers the
    /// cookie of the network namespace, of the initial namespace for null.
    safe fn bpf_get_netns_cookie(ctx: *const u8) -> u64;

    /// `void bpf_kfunc_call_test_mem_len_pass1(void *mem, int mem__sz)`: the
    /// `bpf_testmod` kfunc takes `mem` as memory of `mem__sz` bytes, a frame,
    /// map value or `syscall` context region the kernel bounds on both sides.
    safe fn bpf_kfunc_call_test_mem_len_pass1(mem: *mut u8, mem_sz: i32);

    /// `long bpf_skb_change_head(struct sk_buff *skb, u32 len, u64 flags)`:
    /// the kernel takes `skb` as the context and grows the headroom of the
    /// packet by `len` bytes, which ends every packet pointer the program
    /// holds.
    safe fn bpf_skb_change_head(skb: *const u8, len: u32, flags: u64) -> i64;

    /// `long bpf_lwt_push_encap(struct sk_buff *skb, u32 type, void *hdr, u32
    /// len)`: the kernel takes `skb` as the context and `hdr` as readable
    /// memory of `len` bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_CONST_SIZE`), and pushes the header in front of the packet.
    safe fn bpf_lwt_push_encap(
        skb: *const u8,
        r#type: u32,
        hdr: *const u8,
        len: u32,
    ) -> i64;

    /// `long bpf_dynptr_write(const struct bpf_dynptr *dst, u32 offset, void
    /// *src, u32 len, u64 flags)`: the kernel takes `dst` as an initialized
    /// dynptr and `src` as readable memory of `len` bytes, and answers an
    /// error for a dynptr over read-only data.
    safe fn bpf_dynptr_write(
        dst: *const u8,
        offset: u32,
        src: *const u8,
        len: u32,
        flags: u64,
    ) -> i64;

    /// `void *bpf_dynptr_slice_rdwr(const struct bpf_dynptr *p, u64 offset,
    /// void *buffer__opt, u64 buffer__szk)`: the kfunc takes the arguments of
    /// [`bpf_dynptr_slice`] and answers null or a pointer to `buffer__szk`
    /// writable bytes, in a program type that writes its packet data.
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
    safe fn bpf_sk_fullsock(sk: *const u8) -> *const u8;

    /// `struct bpf_tcp_sock *bpf_tcp_sock(struct bpf_sock *sk)`: the kernel
    /// takes `sk` as a non-null socket (`ARG_PTR_TO_SOCK_COMMON`) and
    /// answers null or the TCP socket (`RET_PTR_TO_TCP_SOCK_OR_NULL`), whose
    /// 112 bytes of `struct bpf_tcp_sock` the program reads per field.
    safe fn bpf_tcp_sock(sk: *const u8) -> *const u8;

    /// `long bpf_sk_release(void *sock)`: the kernel takes `sock` as a
    /// socket the program holds a reference to (`ARG_PTR_TO_BTF_ID_SOCK_COMMON
    /// | OBJ_RELEASE`, the answer of a lookup that acquires one), which a
    /// socket of the context or of `bpf_sk_fullsock` and `bpf_tcp_sock` fails
    /// (`release helper bpf_sk_release expects referenced PTR_TO_BTF_ID passed
    /// to R1`), and releases the reference.
    safe fn bpf_sk_release(sock: *const u8) -> i64;

    /// `void *bpf_sk_storage_get(struct bpf_map *map, void *sk, void *value,
    /// u64 flags)`: the kernel takes `map` as a socket storage map, `sk` as a
    /// non-null socket (`ARG_PTR_TO_BTF_ID_SOCK_COMMON`), `value` as null or a
    /// frame or map value region of the value size of the map
    /// (`ARG_PTR_TO_MAP_VALUE_OR_NULL`, which a scalar fails: `R3
    /// type=scalar expected=fp`) and `flags` as any value, and answers null
    /// or the storage of `sk` (`RET_PTR_TO_MAP_VALUE_OR_NULL`).
    safe fn bpf_sk_storage_get(
        map: *const u8,
        sk: *const u8,
        value: *mut u8,
        flags: u64,
    ) -> *mut u8;

    /// `long bpf_sk_select_reuseport(struct sk_reuseport_md *reuse, struct
    /// bpf_map *map, void *key, u64 flags)`: the kernel takes `reuse` as the
    /// unmoved context, `map` as a reuseport array, socket map or
    /// `BPF_MAP_TYPE_SOCKHASH` map and `key` as readable memory of the key size
    /// of the map (`ARG_PTR_TO_MAP_KEY`), and selects the socket at `key`.
    safe fn bpf_sk_select_reuseport(
        reuse: *const u8,
        map: *const u8,
        key: *mut u8,
        flags: u64,
    ) -> i64;

    /// `struct tcp_sock *bpf_skc_to_tcp_sock(void *sk)`: the kernel takes
    /// `sk` as a non-null socket (`ARG_PTR_TO_BTF_ID_SOCK_COMMON`) and
    /// answers null or the `struct tcp_sock` of `sk`
    /// (`RET_PTR_TO_BTF_ID_OR_NULL`), which the program reads after its
    /// null check alone.
    safe fn bpf_skc_to_tcp_sock(sk: *const u8) -> *const u8;

    /// `struct tcp_request_sock *bpf_skc_to_tcp_request_sock(void *sk)`: the
    /// kernel takes `sk` the way [`bpf_skc_to_tcp_sock`] takes it and answers
    /// null or the `struct tcp_request_sock` of `sk`.
    safe fn bpf_skc_to_tcp_request_sock(sk: *const u8) -> *const u8;

    /// `struct tcp_timewait_sock *bpf_skc_to_tcp_timewait_sock(void *sk)`:
    /// the kernel takes `sk` the way [`bpf_skc_to_tcp_sock`] takes it and
    /// answers null or the `struct tcp_timewait_sock` of `sk`.
    safe fn bpf_skc_to_tcp_timewait_sock(sk: *const u8) -> *const u8;

    /// `struct tcp6_sock *bpf_skc_to_tcp6_sock(void *sk)`: the kernel takes
    /// `sk` the way [`bpf_skc_to_tcp_sock`] takes it and answers null or the
    /// `struct tcp6_sock` of `sk`.
    safe fn bpf_skc_to_tcp6_sock(sk: *const u8) -> *const u8;

    /// `struct udp6_sock *bpf_skc_to_udp6_sock(void *sk)`: the kernel takes
    /// `sk` the way [`bpf_skc_to_tcp_sock`] takes it and answers null or the
    /// `struct udp6_sock` of `sk`.
    safe fn bpf_skc_to_udp6_sock(sk: *const u8) -> *const u8;

    /// `struct socket *bpf_sock_from_file(struct file *file)`: the kernel
    /// takes `file` as a trusted `struct file` and answers null or its
    /// `struct socket` (`RET_PTR_TO_BTF_ID_OR_NULL`).
    safe fn bpf_sock_from_file(file: *const u8) -> *const u8;

    /// `struct mem_cgroup *bpf_get_mem_cgroup(struct cgroup_subsys_state
    /// *css)`: the kfunc (`KF_ACQUIRE | KF_RET_NULL | KF_RCU`) takes `css` as
    /// a trusted or RCU pointer and answers null or a reference to the memory
    /// cgroup of `css`, which the program releases through
    /// [`bpf_put_mem_cgroup`] on every path.
    safe fn bpf_get_mem_cgroup(css: *const u8) -> *mut u8;

    /// `void bpf_put_mem_cgroup(struct mem_cgroup *memcg)`: the kfunc
    /// (`KF_RELEASE`) releases the reference [`bpf_get_mem_cgroup`] answers.
    safe fn bpf_put_mem_cgroup(memcg: *mut u8);

    /// `void bpf_mem_cgroup_flush_stats(struct mem_cgroup *memcg)`: the
    /// kfunc (`KF_TRUSTED_ARGS | KF_SLEEPABLE`) takes `memcg` as a trusted
    /// memory cgroup and flushes its statistics.
    safe fn bpf_mem_cgroup_flush_stats(memcg: *mut u8);

    /// `unsigned long bpf_mem_cgroup_page_state(struct mem_cgroup *memcg, int
    /// idx)`: the kfunc takes `memcg` as a trusted memory cgroup and answers
    /// the page state counter `idx` names.
    safe fn bpf_mem_cgroup_page_state(memcg: *mut u8, idx: i32) -> u64;

    /// `unsigned long bpf_mem_cgroup_vm_events(struct mem_cgroup *memcg, enum
    /// vm_event_item event)`: the kfunc takes `memcg` as a trusted memory
    /// cgroup and answers the event counter `event` names.
    safe fn bpf_mem_cgroup_vm_events(memcg: *mut u8, event: u32) -> u64;

    /// `int bpf_iter_kmem_cache_new(struct bpf_iter_kmem_cache *it)`: the
    /// kfunc takes `it` as an uninitialized 8-byte iterator slot of the frame
    /// and starts it over the slab caches; the kernel requires
    /// [`bpf_iter_kmem_cache_destroy`] on every path that leaves the slot.
    safe fn bpf_iter_kmem_cache_new(it: *mut u8) -> i32;

    /// `struct kmem_cache *bpf_iter_kmem_cache_next(struct
    /// bpf_iter_kmem_cache *it)`: the kfunc answers null or the next slab
    /// cache as a trusted pointer.
    safe fn bpf_iter_kmem_cache_next(it: *mut u8) -> *const u8;

    /// `void bpf_iter_kmem_cache_destroy(struct bpf_iter_kmem_cache *it)`:
    /// the kfunc ends the iterator `it` holds.
    safe fn bpf_iter_kmem_cache_destroy(it: *mut u8);

    /// `int bpf_iter_dmabuf_new(struct bpf_iter_dmabuf *it)`: the kfunc
    /// (`KF_SLEEPABLE`) takes `it` as an uninitialized 8-byte iterator slot
    /// of the frame and starts it over the DMA buffers; the kernel requires
    /// [`bpf_iter_dmabuf_destroy`] on every path that leaves the slot.
    safe fn bpf_iter_dmabuf_new(it: *mut u8) -> i32;

    /// `struct dma_buf *bpf_iter_dmabuf_next(struct bpf_iter_dmabuf *it)`:
    /// the kfunc answers null or the next DMA buffer as a trusted pointer.
    safe fn bpf_iter_dmabuf_next(it: *mut u8) -> *const u8;

    /// `void bpf_iter_dmabuf_destroy(struct bpf_iter_dmabuf *it)`: the kfunc
    /// ends the iterator `it` holds.
    safe fn bpf_iter_dmabuf_destroy(it: *mut u8);

    /// `int bpf_sock_destroy(struct sock_common *sock)`: the kfunc
    /// (`KF_TRUSTED_ARGS`), which the kernel admits for the `iter/tcp` and
    /// `iter/udp` programs alone, takes `sock` as a trusted socket and
    /// aborts it.
    safe fn bpf_sock_destroy(sock: *const u8) -> i32;

    /// `void *bpf_inode_storage_get(struct bpf_map *map, void *inode, void
    /// *value, u64 flags)`: the kernel takes `map` as an inode storage map
    /// and `inode` as a trusted `struct inode` or null, and answers null or
    /// the storage of the inode, created on `BPF_LOCAL_STORAGE_GET_F_CREATE`
    /// (1).
    safe fn bpf_inode_storage_get(
        map: *const u8,
        inode: *const u8,
        value: *mut u8,
        flags: u64,
    ) -> *mut u8;

    /// `long bpf_inode_storage_delete(struct bpf_map *map, void *inode)`: the
    /// kernel takes `map` as an inode storage map and `inode` as null or a
    /// `struct inode` pointer (`ARG_PTR_TO_BTF_ID_OR_NULL`), and deletes the
    /// storage of the inode, answering 0 or `-ENOENT`.
    safe fn bpf_inode_storage_delete(map: *const u8, inode: *const u8) -> i64;

    /// `int bpf_kfunc_call_test_call_rcu_tasks_trace(int *done)`: the
    /// `bpf_testmod` kfunc takes `done` as writable memory of 4 bytes and
    /// queues an RCU tasks trace callback that writes it.
    safe fn bpf_kfunc_call_test_call_rcu_tasks_trace(done: *mut i32) -> i32;

    /// `long bpf_task_storage_delete(struct bpf_map *map, struct task_struct
    /// *task)`: the kernel takes `map` as a task storage map and `task` as a
    /// trusted task, and deletes the storage of the task, answering 0 or
    /// `-ENOENT`.
    safe fn bpf_task_storage_delete(map: *const u8, task: &TaskStruct) -> i64;

    /// `int bpf_dynptr_copy(const struct bpf_dynptr *dst_ptr, u64 dst_off,
    /// const struct bpf_dynptr *src_ptr, u64 src_off, u64 size)`: the kfunc
    /// takes two initialized dynptrs of the frame and copies `size` bytes,
    /// answering `-E2BIG` where a range passes its dynptr.
    safe fn bpf_dynptr_copy(
        dst_ptr: *const u8,
        dst_off: u64,
        src_ptr: *const u8,
        src_off: u64,
        size: u64,
    ) -> i32;

    /// `int bpf_dynptr_memset(const struct bpf_dynptr *p, u64 offset, u64
    /// size, u8 val)`: the kfunc takes an initialized dynptr of the frame and
    /// fills `size` bytes at `offset` with `val`, answering `-E2BIG` where
    /// the range passes the dynptr and `-EINVAL` for a read-only dynptr.
    safe fn bpf_dynptr_memset(
        p: *const u8,
        offset: u64,
        size: u64,
        val: u8,
    ) -> i32;

    /// `int bpf_probe_read_user_dynptr(const struct bpf_dynptr *dptr, u64
    /// off, u64 size, const void __user *unsafe_ptr__ign)`: the kfunc takes
    /// an initialized dynptr of the frame and copies `size` bytes of user
    /// memory at `unsafe_ptr` into it at `off`.
    safe fn bpf_probe_read_user_dynptr(
        dptr: *const u8,
        off: u64,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> i32;

    /// `int bpf_probe_read_user_str_dynptr(const struct bpf_dynptr *dptr,
    /// u64 off, u64 size, const void __user *unsafe_ptr__ign)`: the kfunc
    /// copies the string at `unsafe_ptr` the way
    /// [`bpf_probe_read_user_dynptr`] copies its bytes, answering the length
    /// with the terminating zero.
    safe fn bpf_probe_read_user_str_dynptr(
        dptr: *const u8,
        off: u64,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> i32;

    /// `int bpf_probe_read_kernel_str_dynptr(const struct bpf_dynptr *dptr,
    /// u64 off, u64 size, const void *unsafe_ptr__ign)`: the kfunc copies the
    /// kernel string at `unsafe_ptr` the way
    /// [`bpf_probe_read_user_str_dynptr`] copies a user string.
    safe fn bpf_probe_read_kernel_str_dynptr(
        dptr: *const u8,
        off: u64,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> i32;

    /// `int bpf_copy_from_user_dynptr(const struct bpf_dynptr *dptr, u64 off,
    /// u64 size, const void __user *unsafe_ptr__ign)`: the sleepable kfunc
    /// (`KF_SLEEPABLE`) copies user memory the way
    /// [`bpf_probe_read_user_dynptr`] does.
    safe fn bpf_copy_from_user_dynptr(
        dptr: *const u8,
        off: u64,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> i32;

    /// `int bpf_copy_from_user_str_dynptr(const struct bpf_dynptr *dptr, u64
    /// off, u64 size, const void __user *unsafe_ptr__ign)`: the sleepable
    /// kfunc copies a user string the way
    /// [`bpf_probe_read_user_str_dynptr`] does.
    safe fn bpf_copy_from_user_str_dynptr(
        dptr: *const u8,
        off: u64,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> i32;

    /// `int bpf_copy_from_user_task_dynptr(const struct bpf_dynptr *dptr, u64
    /// off, u64 size, const void __user *unsafe_ptr__ign, struct task_struct
    /// *tsk)`: the sleepable kfunc copies memory of the trusted task `tsk`
    /// the way [`bpf_copy_from_user_dynptr`] copies the current task's.
    safe fn bpf_copy_from_user_task_dynptr(
        dptr: *const u8,
        off: u64,
        size: u64,
        unsafe_ptr: *const u8,
        tsk: &TaskStruct,
    ) -> i32;

    /// `int bpf_copy_from_user_task_str_dynptr(const struct bpf_dynptr
    /// *dptr, u64 off, u64 size, const void __user *unsafe_ptr__ign, struct
    /// task_struct *tsk)`: the sleepable kfunc copies a string of the trusted
    /// task `tsk` the way [`bpf_copy_from_user_str_dynptr`] does.
    safe fn bpf_copy_from_user_task_str_dynptr(
        dptr: *const u8,
        off: u64,
        size: u64,
        unsafe_ptr: *const u8,
        tsk: &TaskStruct,
    ) -> i32;

    /// `void bpf_testmod_ops3_call_test_1(void)`: the `bpf_testmod` kfunc
    /// calls the `test_1` member of the attached `struct bpf_testmod_ops3`.
    safe fn bpf_testmod_ops3_call_test_1();

    /// `void bpf_testmod_ops3_call_test_2(void)`: the `bpf_testmod` kfunc
    /// calls the `test_2` member of the attached `struct bpf_testmod_ops3`.
    safe fn bpf_testmod_ops3_call_test_2();

    /// `int bpf_kfunc_multi_st_ops_test_1(struct st_ops_args *args, u32 id)`:
    /// the `bpf_testmod` kfunc takes `args` as 8 bytes of readable memory and
    /// calls `test_1` of the `struct bpf_testmod_multi_st_ops` map whose id
    /// `id` names, answering its return value.
    safe fn bpf_kfunc_multi_st_ops_test_1(args: *mut u8, id: u32) -> i32;

    /// `int bpf_kfunc_multi_st_ops_test_1_assoc(struct st_ops_args *args)`:
    /// the `bpf_testmod` kfunc (`KF_IMPLICIT_ARGS`, the kernel passing the
    /// `struct bpf_prog_aux` of the caller) takes `args` as 8 bytes of
    /// readable memory and calls `test_1` of the `struct_ops` map the caller
    /// is associated with, answering its return value or -1.
    safe fn bpf_kfunc_multi_st_ops_test_1_assoc(args: *mut u8) -> i32;

    /// `int bpf_test_modorder_retx(void)`: the kfunc of the module
    /// `bpf_test_modorder_x` answers `'x'`.
    safe fn bpf_test_modorder_retx() -> i32;

    /// `int bpf_test_modorder_rety(void)`: the kfunc of the module
    /// `bpf_test_modorder_y` answers `'y'`.
    safe fn bpf_test_modorder_rety() -> i32;

    /// `int bpf_task_work_schedule_signal(struct task_struct *task, struct
    /// bpf_task_work *tw, void *map__map, bpf_task_work_callback_t
    /// callback)`: the kernel takes its arguments the way
    /// [`bpf_task_work_schedule_resume`] takes them, and the kfunc runs
    /// `callback`, which the kernel checks as a sleepable function, through a
    /// signal to `task`.
    safe fn bpf_task_work_schedule_signal(
        task: &TaskStruct,
        tw: *mut u8,
        map: *const u8,
        callback: extern "C" fn(*const u8, *mut u8, *mut u8) -> i32,
    ) -> i32;

    /// `long bpf_skb_pull_data(struct sk_buff *skb, u32 len)`: the kernel
    /// takes `skb` as the context, pulls `len` bytes of the packet into its
    /// linear data and ends every packet pointer the program holds, in the
    /// frame of the call and in each frame of a local function that reaches
    /// it.
    safe fn bpf_skb_pull_data(skb: *const u8, len: u32) -> i64;

    /// `int bpf_xdp_pull_data(struct xdp_md *x, u32 len)`: the kfunc pulls
    /// `len` bytes of the XDP packet into its linear data, and the kernel
    /// ends every packet pointer the program holds.
    safe fn bpf_xdp_pull_data(x: *const u8, len: u32) -> i32;

    /// `long bpf_map_update_elem(struct bpf_map *map, const void *key, const
    /// void *value, u64 flags)`: the kernel takes `map` as a map pointer,
    /// `key` and `value` as readable memory of the key size and the value
    /// size of the map (`ARG_PTR_TO_MAP_KEY`, `ARG_PTR_TO_MAP_VALUE`, a socket
    /// for a socket map) and `flags` as any value, and writes the value at
    /// `key`; the program types the kernel admits for a socket map are
    /// `iter/sockmap`, `sk_reuseport` and `sk_lookup`.
    safe fn bpf_map_update_elem(
        map: *const u8,
        key: *const u8,
        value: *const u8,
        flags: u64,
    ) -> i64;

    /// `long bpf_sock_map_update(struct bpf_sock_ops *skops, struct bpf_map
    /// *map, void *key, u64 flags)`: the kernel takes `skops` as the unmoved
    /// context of a `sockops` program, `map` as a socket map and `key` as
    /// readable memory of its key size, and adds the socket of `skops` at
    /// `key`.
    safe fn bpf_sock_map_update(
        skops: *const u8,
        map: *const u8,
        key: *const u8,
        flags: u64,
    ) -> i64;

    /// `long bpf_sock_hash_update(struct bpf_sock_ops *skops, struct bpf_map
    /// *map, void *key, u64 flags)`: the kernel takes the arguments of
    /// [`bpf_sock_map_update`] for a `BPF_MAP_TYPE_SOCKHASH` map.
    safe fn bpf_sock_hash_update(
        skops: *const u8,
        map: *const u8,
        key: *const u8,
        flags: u64,
    ) -> i64;

    /// `long bpf_xdp_adjust_meta(struct xdp_buff *xdp_md, int delta)`: the
    /// kernel takes `xdp_md` as the unmoved context, moves `data_meta` by
    /// `delta` and ends every packet pointer the program holds; the call
    /// leaves `r1` to `r5` unwritten.
    safe fn bpf_xdp_adjust_meta(xdp_md: *const u8, delta: i32) -> i64;

    /// `long bpf_xdp_store_bytes(struct xdp_buff *xdp_md, u32 offset, void
    /// *buf, u32 len)`: the kernel takes `xdp_md` as the unmoved context and
    /// `buf` as readable memory of `len` bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE`), a read-only map value among them, and writes the bytes
    /// into the packet at `offset`.
    safe fn bpf_xdp_store_bytes(
        xdp_md: *const u8,
        offset: u32,
        buf: *const u8,
        len: u32,
    ) -> i64;

    /// `long bpf_skb_vlan_push(struct sk_buff *skb, __be16 vlan_proto, u16
    /// vlan_tci)`: the kernel takes `skb` as the context, pushes a VLAN tag
    /// and ends every packet pointer the program holds.
    safe fn bpf_skb_vlan_push(
        skb: *const u8,
        vlan_proto: u16,
        vlan_tci: u16,
    ) -> i64;

    /// `long bpf_skb_vlan_pop(struct sk_buff *skb)`: the kernel takes `skb`
    /// as the context, pops the VLAN tag and ends every packet pointer the
    /// program holds.
    safe fn bpf_skb_vlan_pop(skb: *const u8) -> i64;

    /// `int bpf_set_retval(int retval)`: the kernel takes `retval` as a
    /// scalar whose low 32 bits lie in the return range of the hook,
    /// `[-4095, 0]` (`-MAX_ERRNO` to 0) for `cgroup/dev` and for an
    /// `lsm_cgroup` hook that returns an error number (`At bpf_set_retval the
    /// register R1 has smin=1 smax=1 should have been in [-4095, 0]`), and
    /// sets the value the hook returns.
    safe fn bpf_set_retval(retval: i32) -> i32;

    /// `long bpf_ringbuf_output(void *ringbuf, void *data, u64 size, u64
    /// flags)`: the kernel takes `ringbuf` as a ring buffer map, `data` as
    /// initialized readable memory of `size` bytes (`ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_CONST_SIZE_OR_ZERO`), a frame region the
    /// unprivileged loader writes in full before the call (`invalid read
    /// from stack`), and copies the bytes into the ring buffer.
    safe fn bpf_ringbuf_output(
        ringbuf: *const u8,
        data: *const u8,
        size: u64,
        flags: u64,
    ) -> i64;

    /// `long bpf_get_stack(void *ctx, void *buf, u32 size, u64 flags)`: the
    /// kernel takes `ctx` as the unmoved context and `buf` as writable memory
    /// of `size` bytes (`ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE_OR_ZERO`), and
    /// answers a negative error or the number of bytes it writes, at most
    /// `size`.
    safe fn bpf_get_stack(
        ctx: *const u8,
        buf: *mut u8,
        size: u32,
        flags: u64,
    ) -> i64;

    /// `long bpf_get_task_stack(struct task_struct *task, void *buf, u32
    /// size, u64 flags)`: the kernel takes `task` as a non-null task
    /// (`ARG_PTR_TO_BTF_ID`) and `buf` and `size` the way [`bpf_get_stack`]
    /// takes them, and answers the same way.
    safe fn bpf_get_task_stack(
        task: *const u8,
        buf: *mut u8,
        size: u32,
        flags: u64,
    ) -> i64;

    /// `long bpf_seq_write(struct seq_file *m, const void *data, u32 len)`:
    /// the kernel takes `m` as the `struct seq_file` of an iterator and
    /// `data` as readable memory of `len` bytes (`ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`), and writes the bytes.
    safe fn bpf_seq_write(m: *const u8, data: *const u8, len: u32) -> i64;

    /// `long bpf_seq_printf(struct seq_file *m, const char *fmt, u32
    /// fmt_size, const void *data, u32 data_len)`: the kernel takes `m` as the
    /// `struct seq_file` of an iterator, `fmt` as a constant string of
    /// read-only map memory of `fmt_size` bytes (`ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_CONST_SIZE`), and `data` as null or readable memory
    /// of `data_len` bytes, a multiple of 8 (`ARG_PTR_TO_MEM_OR_NULL |
    /// MEM_RDONLY`, `ARG_CONST_SIZE_OR_ZERO`), and prints the format with
    /// the 8-byte arguments of `data`.
    safe fn bpf_seq_printf(
        m: *const u8,
        fmt: *const u8,
        fmt_size: u32,
        data: *const u8,
        data_len: u32,
    ) -> i64;

    /// `long bpf_seq_printf_btf(struct seq_file *m, struct btf_ptr *ptr, u32
    /// ptr_size, u64 flags)`: the kernel takes `m` as the `struct seq_file`
    /// of an iterator and `ptr` as readable memory of `ptr_size` bytes, the
    /// `struct btf_ptr` naming a kernel object and its BTF type, and prints
    /// the object.
    safe fn bpf_seq_printf_btf(
        m: *const u8,
        ptr: *const u8,
        ptr_size: u32,
        flags: u64,
    ) -> i64;

    /// `long bpf_fib_lookup(void *ctx, struct bpf_fib_lookup *params, int
    /// plen, u32 flags)`: the kernel takes `ctx` as the unmoved context and
    /// `params` as writable memory of `plen` bytes (`ARG_PTR_TO_MEM |
    /// MEM_WRITE`, `ARG_MEM_SIZE`), ring buffer memory among them.
    safe fn bpf_fib_lookup(
        ctx: *const u8,
        params: *mut u8,
        plen: i32,
        flags: u32,
    ) -> i64;

    /// `long bpf_strtoul(const char *buf, size_t buf_len, u64 flags,
    /// unsigned long *res)`: the kernel takes `buf` as readable memory of
    /// `buf_len` bytes and `res` as 8 writable bytes on an 8-byte boundary
    /// (`ARG_PTR_TO_FIXED_SIZE_MEM | MEM_UNINIT | MEM_WRITE | MEM_ALIGNED`),
    /// which the frame may hold unwritten.
    safe fn bpf_strtoul(
        buf: *const u8,
        buf_len: u64,
        flags: u64,
        res: *mut u64,
    ) -> i64;

    /// `long bpf_sysctl_get_name(struct bpf_sysctl *ctx, char *buf, size_t
    /// buf_len, u64 flags)`: the kernel takes `ctx` as the unmoved context of
    /// a `cgroup/sysctl` program (`ARG_PTR_TO_CTX`), `buf` as writable memory
    /// of `buf_len` bytes (`ARG_PTR_TO_MEM | MEM_WRITE`) and `buf_len` as its
    /// size, 1 and above (`ARG_MEM_SIZE`), and writes the name of the sysctl
    /// into `buf` with its terminating zero, the base name alone for
    /// `BPF_F_SYSCTL_BASE_NAME`, answering the length of the name or
    /// `-E2BIG` where `buf_len` truncates it.
    safe fn bpf_sysctl_get_name(
        ctx: *const u8,
        buf: *mut u8,
        buf_len: u64,
        flags: u64,
    ) -> i64;

    /// `long bpf_sysctl_get_current_value(struct bpf_sysctl *ctx, char *buf,
    /// size_t buf_len)`: the kernel takes `ctx` as the unmoved context of a
    /// `cgroup/sysctl` program, `buf` as writable memory of `buf_len` bytes
    /// the frame may hold unwritten (`ARG_PTR_TO_UNINIT_MEM`) and `buf_len`
    /// as its size, 1 and above (`ARG_MEM_SIZE`), writes the `buf_len` bytes
    /// (the value of the sysctl, its terminating zero and zeros past it) and
    /// answers the length of the value, `-E2BIG` where `buf_len` truncates it
    /// or `-EINVAL` where the sysctl holds no readable value.
    safe fn bpf_sysctl_get_current_value(
        ctx: *const u8,
        buf: *mut u8,
        buf_len: u64,
    ) -> i64;

    /// `long bpf_sysctl_get_new_value(struct bpf_sysctl *ctx, char *buf,
    /// size_t buf_len)`: the kernel takes `ctx`, `buf` and `buf_len` the way
    /// [`bpf_sysctl_get_current_value`] takes them, writes the `buf_len`
    /// bytes from the value a write to the sysctl carries, and answers its
    /// length, `-E2BIG` where `buf_len` truncates it or `-EINVAL` for a read.
    safe fn bpf_sysctl_get_new_value(
        ctx: *const u8,
        buf: *mut u8,
        buf_len: u64,
    ) -> i64;

    /// `long bpf_sysctl_set_new_value(struct bpf_sysctl *ctx, const char
    /// *buf, size_t buf_len)`: the kernel takes `ctx` as the unmoved context
    /// of a `cgroup/sysctl` program, `buf` as readable memory of `buf_len`
    /// bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`) and `buf_len` as its size, 1 and
    /// above (`ARG_MEM_SIZE`), and answers 0 where it replaces the value a
    /// write carries, or `-EINVAL` for a read.
    safe fn bpf_sysctl_set_new_value(
        ctx: *const u8,
        buf: *const u8,
        buf_len: u64,
    ) -> i64;

    /// `u64 bpf_get_current_task(void)`: the kernel answers the address of
    /// the running task, a call the JIT inlines.
    safe fn bpf_get_current_task() -> u64;

    /// `u64 bpf_get_current_uid_gid(void)`: the kernel answers the group id
    /// of the running task in the high 32 bits and its user id in the low 32
    /// bits.
    safe fn bpf_get_current_uid_gid() -> u64;

    /// `void *bpf_get_local_storage(void *map, u64 flags)`: the kernel takes
    /// `map` as a cgroup storage or per-CPU cgroup storage map
    /// (`ARG_CONST_MAP_PTR`) and `flags` as the known scalar 0
    /// (`get_local_storage() doesn't support non-zero flags`), and answers
    /// the non-null value of the map (`RET_PTR_TO_MAP_VALUE`).
    safe fn bpf_get_local_storage(map: *const u8, flags: u64) -> *mut u8;

    /// `long bpf_perf_event_output(void *ctx, struct bpf_map *map, u64
    /// flags, void *data, u64 size)`: the kernel takes `ctx` as the unmoved
    /// context, `map` as a perf event array and `data` as readable memory of
    /// `size` bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`),
    /// and outputs the bytes.
    safe fn bpf_perf_event_output(
        ctx: *const u8,
        map: *const u8,
        flags: u64,
        data: *const u8,
        size: u64,
    ) -> i64;

    /// `long bpf_skb_output(void *ctx, struct bpf_map *map, u64 flags, void
    /// *data, u64 size)`: the tracing form of `bpf_skb_event_output`; the
    /// kernel takes `ctx` as a `struct sk_buff` pointer (`ARG_PTR_TO_BTF_ID`
    /// of `bpf_skb_output_btf_ids`), `map` as a perf event array and `data`
    /// as readable memory of `size` bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE_OR_ZERO`), and outputs
    /// the bytes followed by the first `flags >> 32` bytes of the packet.
    safe fn bpf_skb_output(
        ctx: *const u8,
        map: *const u8,
        flags: u64,
        data: *const u8,
        size: u64,
    ) -> i64;

    /// `long bpf_ima_inode_hash(struct inode *inode, void *dst, u32 size)`:
    /// the helper of sleepable `lsm` programs alone
    /// (`bpf_ima_inode_hash_allowed`); the kernel takes `inode` as a `struct
    /// inode` pointer (`ARG_PTR_TO_BTF_ID`) and `dst` as writable memory of
    /// `size` bytes (`ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`), and writes the
    /// IMA hash of the inode into it.
    safe fn bpf_ima_inode_hash(
        inode: *const u8,
        dst: *mut u8,
        size: u32,
    ) -> i64;

    /// `long bpf_ima_file_hash(struct file *file, void *dst, u32 size)`: the
    /// helper of sleepable `lsm` programs alone; the kernel takes `file` as a
    /// `struct file` pointer and `dst` and `size` the way
    /// [`bpf_ima_inode_hash`] takes them, and writes the IMA hash of the file
    /// into `dst`.
    safe fn bpf_ima_file_hash(file: *const u8, dst: *mut u8, size: u32) -> i64;

    /// `long bpf_bprm_opts_set(struct linux_binprm *bprm, u64 flags)`: the
    /// kernel takes `bprm` as a `struct linux_binprm` pointer
    /// (`ARG_PTR_TO_BTF_ID`) and `flags` as any value, and sets the
    /// `secureexec` bit of the exec for `BPF_F_BPRM_SECUREEXEC` (1).
    safe fn bpf_bprm_opts_set(bprm: *const u8, flags: u64) -> i64;

    /// `long bpf_get_numa_node_id(void)`: the kernel answers the NUMA node of
    /// the running processor; a program that calls it in a loop reads each
    /// call through this declaration.
    safe fn bpf_get_numa_node_id() -> i64;

    /// `int bpf_modify_return_test_tp(int nonce)`: the kfunc of the
    /// `bpf_test_run` tracepoint `bpf_trigger_tp`, which fires the
    /// tracepoint and answers `nonce`.
    safe fn bpf_modify_return_test_tp(nonce: i32) -> i32;

    /// `struct bpf_sock *bpf_sk_lookup_tcp(void *ctx, struct bpf_sock_tuple
    /// *tuple, u32 tuple_size, u64 netns, u64 flags)`: the kernel takes `ctx`
    /// as the unmoved context and `tuple` as readable memory of `tuple_size`
    /// bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_CONST_SIZE`), and answers
    /// null or a full socket the program holds a reference to
    /// (`RET_PTR_TO_SOCKET_OR_NULL`, an acquired reference), which the
    /// program releases through [`bpf_sk_release`] on every path
    /// (`Unreleased reference`).
    safe fn bpf_sk_lookup_tcp(
        ctx: *const u8,
        tuple: *const u8,
        tuple_size: u32,
        netns: u64,
        flags: u64,
    ) -> *const u8;

    /// `u32 bpf_get_hash_recalc(struct sk_buff *skb)`: the kernel takes
    /// `skb` as the unmoved context (`ARG_PTR_TO_CTX`, which a frame pointer
    /// or a scalar fails: `R1 type=fp expected=ctx`) and answers
    /// `skb->hash`, recomputed for the packet.
    safe fn bpf_get_hash_recalc(skb: *const u8) -> u32;

    /// `long bpf_skb_load_bytes_relative(const void *skb, u32 offset, void
    /// *to, u32 len, u32 start_header)`: the kernel takes `skb` as the
    /// context and `to` as writable memory of `len` bytes
    /// (`ARG_PTR_TO_UNINIT_MEM`, `ARG_CONST_SIZE`), and copies the packet
    /// bytes at `offset` from the header `start_header` names into it.
    safe fn bpf_skb_load_bytes_relative(
        skb: *const u8,
        offset: u32,
        to: *mut u8,
        len: u32,
        start_header: u32,
    ) -> i64;

    /// `long bpf_for_each_map_elem(struct bpf_map *map, void *callback_fn,
    /// void *callback_ctx, u64 flags)`: the kernel takes `map` as a map
    /// pointer, `callback_fn` as a local function of the program
    /// (`ARG_PTR_TO_FUNC`), `callback_ctx` as any pointer and `flags` as 0,
    /// and calls `callback_fn(map, key, value, callback_ctx)` for each
    /// element until it returns 1; the callback returns 0 or 1.
    safe fn bpf_for_each_map_elem(
        map: *const u8,
        callback_fn: extern "C" fn(
            *const u8,
            *const u8,
            *mut u8,
            *mut u8,
        ) -> i64,
        callback_ctx: *mut u8,
        flags: u64,
    ) -> i64;

    /// `void *bpf_cast_to_kern_ctx(void *obj)`: the kfunc takes `obj` as the
    /// unmoved context and answers it as a trusted pointer to the kernel
    /// struct of the context, a call the kernel rewrites to a move.
    safe fn bpf_cast_to_kern_ctx(obj: *const u8) -> *const u8;

    /// `struct prog_test_ref_kfunc *bpf_kfunc_call_test_acquire(unsigned long
    /// *scalar_ptr)`: the kfunc (`KF_ACQUIRE | KF_RET_NULL`) takes
    /// `scalar_ptr` as 8 readable bytes and answers null or a reference to a
    /// `struct prog_test_ref_kfunc` (`a` 0, `b` 4, `memb` 8, `next` 16),
    /// which the program releases through [`bpf_kfunc_call_test_release`]
    /// on every path (`Unreleased reference`); a trusted argument fails the
    /// answer before its null check (`Possibly NULL pointer passed to
    /// trusted R1`).
    safe fn bpf_kfunc_call_test_acquire(scalar_ptr: *mut u64) -> *mut u8;

    /// `void bpf_kfunc_call_test_release(struct prog_test_ref_kfunc *p)`: the
    /// kfunc (`KF_RELEASE`) takes `p` as the unmoved, non-null reference of
    /// [`bpf_kfunc_call_test_acquire`] (`R1 must have zero offset when
    /// passed to release func or trusted arg to kfunc`) and releases it.
    safe fn bpf_kfunc_call_test_release(p: *mut u8);

    /// `struct prog_test_member *bpf_kfunc_call_memb_acquire(void)`: the
    /// kfunc (`KF_ACQUIRE | KF_RET_NULL`) answers null or a reference to a
    /// `struct prog_test_member`.
    safe fn bpf_kfunc_call_memb_acquire() -> *mut u8;

    /// `void bpf_kfunc_call_memb_release(struct prog_test_member *p)`: the
    /// kfunc (`KF_RELEASE`) takes `p` as an unmoved reference to a `struct
    /// prog_test_member` (`R1 must have zero offset when passed to release
    /// func`) and releases it.
    safe fn bpf_kfunc_call_memb_release(p: *mut u8);

    /// `void bpf_kfunc_call_memb1_release(struct prog_test_member1 *p)`: the
    /// kfunc (`KF_RELEASE`) takes `p` as a reference to a `struct
    /// prog_test_member1`, which a `struct prog_test_member` fails (`kernel
    /// function bpf_kfunc_call_memb1_release R1 expected pointer to STRUCT
    /// prog_test_member1`).
    safe fn bpf_kfunc_call_memb1_release(p: *mut u8);

    /// `void bpf_kfunc_call_test_offset(struct prog_test_ref_kfunc *p)`: the
    /// kfunc takes `p` as a `struct prog_test_ref_kfunc` pointer at an offset
    /// of 0 and above (`ptr R1 off=-4 disallowed`).
    safe fn bpf_kfunc_call_test_offset(p: *mut u8);

    /// `void bpf_kfunc_call_test_ref(struct prog_test_ref_kfunc *p)`: the
    /// kfunc (`KF_RCU`) takes `p` as a referenced or trusted pointer, which a
    /// pointer loaded from a field of the struct (`next`) fails (`R1 must be
    /// referenced or trusted`).
    safe fn bpf_kfunc_call_test_ref(p: *mut u8);

    /// `void bpf_kfunc_call_test_fail1(struct prog_test_fail1 *p)`,
    /// `bpf_kfunc_call_test_fail2` and `bpf_kfunc_call_test_fail3`: the
    /// kfuncs take `p` as a struct that holds a pointer, nests past depth 4
    /// or ends in a flexible array, a type whose every argument the kernel
    /// ends (`R1 is fp expected STRUCT prog_test_fail1`).
    safe fn bpf_kfunc_call_test_fail1(p: *mut u8);

    /// See [`bpf_kfunc_call_test_fail1`].
    safe fn bpf_kfunc_call_test_fail2(p: *mut u8);

    /// See [`bpf_kfunc_call_test_fail1`].
    safe fn bpf_kfunc_call_test_fail3(p: *mut u8);

    /// `void bpf_kfunc_call_test_pass_ctx(struct __sk_buff *skb)`: the kfunc
    /// takes `skb` as the unmoved context (`R1 expected pointer to ctx, but
    /// got fp`).
    safe fn bpf_kfunc_call_test_pass_ctx(skb: *const u8);

    /// `void bpf_kfunc_call_test_mem_len_fail1(void *mem, int len)`: the
    /// kfunc takes `mem` as `void *` followed by a plain `int`, a sizeless
    /// memory parameter whose every argument the kernel ends (`R1 pointer
    /// type UNKNOWN  must point to scalar`).
    safe fn bpf_kfunc_call_test_mem_len_fail1(mem: *mut u8, len: i32);

    /// `long bpf_xdp_adjust_head(struct xdp_buff *xdp_md, int delta)`: the
    /// kernel takes `xdp_md` as the unmoved context, moves `data` by `delta`
    /// and ends every packet pointer the program holds, in the frame of the
    /// call and in each frame of the chain that reaches it.
    safe fn bpf_xdp_adjust_head(xdp_md: *const u8, delta: i32) -> i64;

    /// `struct task_struct *bpf_get_current_task_btf(void)`: the kernel
    /// answers the running task as a trusted, non-null pointer
    /// (`RET_PTR_TO_BTF_ID_TRUSTED`).
    safe fn bpf_get_current_task_btf() -> &'static TaskStruct;

    /// `struct task_struct *bpf_task_acquire(struct task_struct *p)`: the
    /// kfunc (`KF_ACQUIRE | KF_RCU | KF_RET_NULL`) takes `p` as a trusted
    /// task and answers null or a reference to it, which the program
    /// releases through [`bpf_task_release`] on every path.
    safe fn bpf_task_acquire(p: &TaskStruct) -> *mut TaskStruct;

    /// `void bpf_task_release(struct task_struct *p)`: the kfunc
    /// (`KF_RELEASE`) takes `p` as a reference the program acquires, which
    /// a trusted task the program receives fails (`release kfunc
    /// bpf_task_release expects referenced PTR_TO_BTF_ID passed to R1`),
    /// and releases it.
    safe fn bpf_task_release(p: *mut TaskStruct);

    /// `long bpf_copy_from_user_task(void *dst, u32 size, const void
    /// *user_ptr, struct task_struct *tsk, u64 flags)`: the kernel takes
    /// `dst` as writable memory of `size` bytes (`ARG_PTR_TO_UNINIT_MEM`,
    /// `ARG_CONST_SIZE_OR_ZERO`) and `tsk` as a trusted task, and admits the
    /// call in a sleepable program alone.
    safe fn bpf_copy_from_user_task(
        dst: *mut u8,
        size: u32,
        user_ptr: *const u8,
        tsk: &TaskStruct,
        flags: u64,
    ) -> i64;

    /// `int bpf_dynptr_from_xdp(struct xdp_md *x, u64 flags, struct
    /// bpf_dynptr *ptr__uninit)`: the kfunc initializes the 16-byte frame
    /// slot `ptr__uninit` as a dynptr over the packet of `x`.
    safe fn bpf_dynptr_from_xdp(x: *const u8, flags: u64, ptr: *mut u8) -> i32;

    /// `long bpf_user_ringbuf_drain(struct bpf_map *map, void *callback_fn,
    /// void *ctx, u64 flags)`: the kernel takes `map` as a user ring buffer
    /// map and `callback_fn` as a local function of the program
    /// (`ARG_PTR_TO_FUNC`), and calls `callback_fn(dynptr, ctx)` for each
    /// sample until it returns 1, any number of times.
    safe fn bpf_user_ringbuf_drain(
        map: *const u8,
        callback_fn: extern "C" fn(*const u8, *mut u8) -> i64,
        ctx: *mut u8,
        flags: u64,
    ) -> i64;

    /// `long bpf_find_vma(struct task_struct *task, u64 addr, void
    /// *callback_fn, void *callback_ctx, u64 flags)`: the kernel takes `task`
    /// as a trusted task and `callback_fn` as a local function of the
    /// program, and calls `callback_fn(task, vma, callback_ctx)` at most once,
    /// for the memory area that holds `addr`.
    safe fn bpf_find_vma(
        task: &TaskStruct,
        addr: u64,
        callback_fn: extern "C" fn(*const u8, *const u8, *mut u8) -> i64,
        callback_ctx: *mut u8,
        flags: u64,
    ) -> i64;

    /// `u64 bpf_jiffies64(void)`: the kernel answers the jiffies counter.
    safe fn bpf_jiffies64() -> u64;

    /// `struct bpf_sock *bpf_skc_lookup_tcp(void *ctx, struct bpf_sock_tuple
    /// *tuple, u32 tuple_size, u64 netns, u64 flags)`: the kernel takes the
    /// arguments of [`bpf_sk_lookup_tcp`] and answers null or a `sock_common`
    /// the program holds a reference to (`RET_PTR_TO_SOCK_COMMON_OR_NULL`),
    /// which it releases through [`bpf_sk_release`] on every path.
    safe fn bpf_skc_lookup_tcp(
        ctx: *const u8,
        tuple: *const u8,
        tuple_size: u32,
        netns: u64,
        flags: u64,
    ) -> *const u8;

    /// `struct bpf_sock *bpf_get_listener_sock(struct bpf_sock *sk)`: the
    /// kernel takes `sk` as a non-null socket (`ARG_PTR_TO_SOCK_COMMON`) and
    /// answers null or its listening socket (`RET_PTR_TO_SOCKET_OR_NULL`), a
    /// pointer it holds apart from any reference, which [`bpf_sk_release`]
    /// fails.
    safe fn bpf_get_listener_sock(sk: *const u8) -> *const u8;

    /// `struct bpf_key *bpf_lookup_user_key(s32 serial, u64 flags)`: the
    /// kfunc (`KF_ACQUIRE | KF_RET_NULL | KF_SLEEPABLE`) answers null or a
    /// reference to the key `serial` names, which the program releases
    /// through [`bpf_key_put`] on every path.
    safe fn bpf_lookup_user_key(serial: i32, flags: u64) -> *mut u8;

    /// `struct bpf_key *bpf_lookup_system_key(u64 id)`: the kfunc
    /// (`KF_ACQUIRE | KF_RET_NULL`) answers null or a reference to the
    /// system keyring `id` names, released the way [`bpf_lookup_user_key`]
    /// answers are.
    safe fn bpf_lookup_system_key(id: u64) -> *mut u8;

    /// `void bpf_key_put(struct bpf_key *bkey)`: the kfunc (`KF_RELEASE`)
    /// takes `bkey` as a non-null key reference (`Possibly NULL pointer
    /// passed to trusted R1`) and releases it.
    safe fn bpf_key_put(bkey: *mut u8);

    /// `struct sk_buff *bpf_kfunc_nested_acquire_nonzero_offset_test(struct
    /// sk_buff_head *ptr)`: the `bpf_testmod` kfunc (`KF_ACQUIRE`) takes
    /// `ptr` as a trusted pointer into a kernel object, at any offset of it,
    /// and answers a non-null reference the program releases through
    /// [`bpf_kfunc_nested_release_test`].
    safe fn bpf_kfunc_nested_acquire_nonzero_offset_test(
        ptr: *mut u8,
    ) -> *mut u8;

    /// `struct sk_buff *bpf_kfunc_nested_acquire_zero_offset_test(struct
    /// sock_common *ptr)`: the `bpf_testmod` kfunc (`KF_ACQUIRE`) takes `ptr`
    /// as a trusted pointer and answers a non-null reference the program
    /// releases through [`bpf_kfunc_nested_release_test`].
    safe fn bpf_kfunc_nested_acquire_zero_offset_test(ptr: *mut u8) -> *mut u8;

    /// `void bpf_kfunc_nested_release_test(struct sk_buff *ptr)`: the
    /// `bpf_testmod` kfunc (`KF_RELEASE`) releases the reference `ptr` holds.
    safe fn bpf_kfunc_nested_release_test(ptr: *mut u8);

    /// `void bpf_kfunc_dynptr_test(struct bpf_dynptr *ptr, struct bpf_dynptr
    /// *ptr__nullable)`: the `bpf_testmod` kfunc takes `ptr` as an initialized
    /// dynptr of the frame, which null fails (`Possibly NULL pointer passed to
    /// trusted R1`), and `ptr__nullable` as null or such a dynptr.
    safe fn bpf_kfunc_dynptr_test(ptr: *mut u8, ptr_nullable: *mut u8);

    /// `long bpf_spin_lock(struct bpf_spin_lock *lock)`: the kernel takes
    /// `lock` as the `struct bpf_spin_lock` field of a map value or an
    /// allocated object at its constant offset (`ARG_PTR_TO_SPIN_LOCK`), and
    /// opens a region the program closes through [`bpf_spin_unlock`] of the
    /// same lock on every path before `exit`, holding one lock at a time and
    /// making no call, legacy packet load or access to the lock field inside
    /// it.
    safe fn bpf_spin_lock(lock: *mut u8) -> i64;

    /// `long bpf_spin_unlock(struct bpf_spin_lock *lock)`: the kernel takes
    /// `lock` as the lock the region [`bpf_spin_lock`] opens (`unlock of
    /// different lock`, `without taking a lock`) and closes it.
    safe fn bpf_spin_unlock(lock: *mut u8) -> i64;

    /// `int bpf_res_spin_lock(struct bpf_res_spin_lock *lock)`: the kfunc
    /// takes `lock` as a `struct bpf_res_spin_lock` of a map value or an
    /// allocated object at its constant offset (`point to map value or
    /// allocated object`), and answers 0 where it opens a region the program
    /// closes through [`bpf_res_spin_unlock`], in the reverse order of
    /// opening, and an error where it times out; a lock the program holds
    /// fails (`AA deadlock detected`).
    safe fn bpf_res_spin_lock(lock: *mut u8) -> i32;

    /// `void bpf_res_spin_unlock(struct bpf_res_spin_lock *lock)`: the kfunc
    /// closes the region the last [`bpf_res_spin_lock`] of `lock` opens.
    safe fn bpf_res_spin_unlock(lock: *mut u8);

    /// `int bpf_res_spin_lock_irqsave(struct bpf_res_spin_lock *lock,
    /// unsigned long *flags__irq_flag)`: the kfunc takes the arguments of
    /// [`bpf_res_spin_lock`] and a flag slot of the frame, and opens a region
    /// the program closes through [`bpf_res_spin_unlock_irqrestore`] of the
    /// same lock and slot.
    safe fn bpf_res_spin_lock_irqsave(lock: *mut u8, flags: *mut u64) -> i32;

    /// `void bpf_res_spin_unlock_irqrestore(struct bpf_res_spin_lock *lock,
    /// unsigned long *flags__irq_flag)`: the kfunc closes the region
    /// [`bpf_res_spin_lock_irqsave`] opens on `lock` and `flags`.
    safe fn bpf_res_spin_unlock_irqrestore(lock: *mut u8, flags: *mut u64);

    /// `void bpf_local_irq_save(unsigned long *flags__irq_flag)`: the kfunc
    /// takes `flags` as an unwritten flag slot of the frame (`doesn't point
    /// to an irq flag on stack`, `expected uninitialized`) and opens a region
    /// the program closes through [`bpf_local_irq_restore`] of the slot on
    /// every path before `exit`, in the reverse order of opening, with no
    /// sleepable call inside it.
    safe fn bpf_local_irq_save(flags: *mut u64);

    /// `void bpf_local_irq_restore(unsigned long *flags__irq_flag)`: the
    /// kfunc takes `flags` as the slot of the last open save, untouched since
    /// (`expected an initialized`, `cannot restore irq state out of order`),
    /// and closes its region.
    safe fn bpf_local_irq_restore(flags: *mut u64);

    /// `void bpf_preempt_disable(void)`: the kfunc opens a region the program
    /// closes through [`bpf_preempt_enable`] on every path before `exit`,
    /// with no sleepable call inside it.
    safe fn bpf_preempt_disable();

    /// `void bpf_preempt_enable(void)`: the kfunc closes the region of the
    /// last open [`bpf_preempt_disable`].
    safe fn bpf_preempt_enable();

    /// `int bpf_copy_from_user_str(void *dst, u32 dst__sz, const void
    /// *unsafe_ptr__ign, u64 flags)`: the sleepable kfunc takes `dst` as
    /// writable memory of `dst__sz` bytes and copies a string of user memory
    /// into it.
    safe fn bpf_copy_from_user_str(
        dst: *mut u8,
        dst_sz: u32,
        unsafe_ptr: *const u8,
        flags: u64,
    ) -> i32;

    /// `void *bpf_obj_new_impl(u64 local_type_id__k, void *meta__ign)`: the
    /// kfunc (`KF_ACQUIRE | KF_RET_NULL`) answers null or a new object of the
    /// program type `local_type_id__k` names, which the program releases
    /// through [`bpf_obj_drop_impl`] or hands on.
    safe fn bpf_obj_new_impl(local_type_id: u64, meta: *mut u8) -> *mut u8;

    /// `void bpf_obj_drop_impl(void *p__alloc, void *meta__ign)`: the kfunc
    /// (`KF_RELEASE`) frees the object [`bpf_obj_new_impl`] answers.
    safe fn bpf_obj_drop_impl(p: *mut u8, meta: *mut u8);

    /// `u64 bpf_kfunc_call_stack_arg_mem(u64 a, u64 b, u64 c, u64 d, u64 e,
    /// void *mem, int mem__sz)`: the `bpf_testmod` kfunc takes its sixth and
    /// seventh arguments in the outgoing slots, `mem` as readable memory of
    /// `mem__sz` bytes, a size the kernel tracks exactly, and answers the sum
    /// of `a` to `e` and of the bytes of `mem`.
    safe fn bpf_kfunc_call_stack_arg_mem(
        a: u64,
        b: u64,
        c: u64,
        d: u64,
        e: u64,
        mem: *mut u8,
        mem_sz: i32,
    ) -> u64;

    /// `u64 bpf_kfunc_call_stack_arg(u64 a, ..., u64 j)`: the `bpf_testmod`
    /// kfunc takes its sixth to tenth arguments in the outgoing slots and
    /// answers the sum of its ten arguments.
    #[allow(clippy::too_many_arguments)]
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

    /// `void *bpf_kptr_xchg(void *dst, void *ptr)`: the kernel takes `dst`
    /// as a referenced kptr field of a map value or of an allocated object at
    /// a constant offset (`ARG_KPTR_XCHG_DEST`) and `ptr` as null or a
    /// referenced pointer of the type the field names
    /// (`ARG_PTR_TO_BTF_ID_OR_NULL | OBJ_RELEASE`), moves the reference of
    /// `ptr` into the field and answers the pointer the field held, null or
    /// a reference the program releases on every path
    /// (`RET_PTR_TO_BTF_ID_OR_NULL`).
    safe fn bpf_kptr_xchg(dst: *mut u8, ptr: *mut u8) -> *mut u8;

    /// `void *bpf_this_cpu_ptr(const void *percpu_ptr)`: the kernel takes
    /// `percpu_ptr` as a per-CPU pointer (`ARG_PTR_TO_PERCPU_BTF_ID`, a
    /// `percpu_ptr_`, `percpu_rcu_ptr_` or `percpu_trusted_ptr_`) and
    /// answers the copy of the current CPU.
    safe fn bpf_this_cpu_ptr(percpu_ptr: *const u8) -> *mut u8;

    /// `long bpf_get_current_comm(void *buf, u32 size_of_buf)`: the kernel
    /// takes `buf` as writable memory of `size_of_buf` bytes
    /// (`ARG_PTR_TO_UNINIT_MEM`, `ARG_CONST_SIZE`) and writes the name of
    /// the current task into it.
    safe fn bpf_get_current_comm(buf: *mut u8, size_of_buf: u32) -> i64;

    /// `void *bpf_task_storage_get(struct bpf_map *map, struct task_struct
    /// *task, void *value, u64 flags)`: the kernel takes `map` as a task
    /// storage map and `task` as a trusted task, and answers null or the
    /// storage of the task, created on `BPF_LOCAL_STORAGE_GET_F_CREATE`
    /// (1).
    safe fn bpf_task_storage_get(
        map: *const u8,
        task: &TaskStruct,
        value: *mut u8,
        flags: u64,
    ) -> *mut u8;

    /// `void *bpf_map_lookup_percpu_elem(struct bpf_map *map, const void
    /// *key, u32 cpu)`: the kernel takes `map` and `key` the way
    /// [`bpf_map_lookup_elem`] takes them and answers null or the value of
    /// the CPU `cpu`.
    safe fn bpf_map_lookup_percpu_elem(
        map: *const u8,
        key: *const u8,
        cpu: u32,
    ) -> *mut u8;

    /// `struct task_struct *bpf_task_from_pid(s32 pid)`: the kfunc
    /// (`KF_ACQUIRE | KF_RET_NULL`) answers null or a reference to the task
    /// of `pid`, which the program releases through [`bpf_task_release`].
    safe fn bpf_task_from_pid(pid: i32) -> *mut TaskStruct;

    /// `void *bpf_obj_new(u64 local_type_id__k)`: the kfunc (`KF_ACQUIRE |
    /// KF_RET_NULL`) takes the constant local BTF id of a program struct and
    /// answers null or a new object of it, an owning reference the program
    /// releases through [`bpf_obj_drop`] or hands to a graph or a kptr field
    /// on every path.
    safe fn bpf_obj_new(local_type_id: u64) -> *mut u8;

    /// `void bpf_obj_drop(void *p__alloc)`: the kfunc (`KF_RELEASE`) takes
    /// the unmoved owning reference [`bpf_obj_new`] or
    /// [`bpf_refcount_acquire`] answers (`R1 expected for bpf_obj_drop()`)
    /// and frees the object once its last reference drops.
    safe fn bpf_obj_drop(p: *mut u8);

    /// `void *bpf_percpu_obj_new(u64 local_type_id__k)`: the kfunc
    /// (`KF_ACQUIRE | KF_RET_NULL`) takes the constant local BTF id of a
    /// program struct of scalars of at most 512 bytes and answers null or a
    /// new per-CPU object of it, which the program releases through
    /// [`bpf_percpu_obj_drop`] or hands to a `__percpu_kptr` field.
    safe fn bpf_percpu_obj_new(local_type_id: u64) -> *mut u8;

    /// `void bpf_percpu_obj_drop(void *p__alloc)`: the kfunc (`KF_RELEASE`)
    /// takes the unmoved reference [`bpf_percpu_obj_new`] answers (`R1
    /// expected for bpf_percpu_obj_drop()`) and frees the object.
    safe fn bpf_percpu_obj_drop(p: *mut u8);

    /// `void *bpf_refcount_acquire(void *p__refcounted_kptr)`: the kfunc
    /// (`KF_ACQUIRE | KF_RET_NULL`) takes a non-null owning or non-owning
    /// reference to an object with a `struct bpf_refcount` field (`R1 is
    /// neither owning or non-owning ref`) and answers null or one more owning
    /// reference to it.
    safe fn bpf_refcount_acquire(p: *mut u8) -> *mut u8;

    /// `void bpf_rcu_read_lock(void)`: the kfunc opens an RCU read region,
    /// inside which the kernel holds the RCU pointers the program loads.
    safe fn bpf_rcu_read_lock();

    /// `void bpf_rcu_read_unlock(void)`: the kfunc closes the RCU read region
    /// [`bpf_rcu_read_lock`] opens and ends every RCU pointer the region
    /// holds.
    safe fn bpf_rcu_read_unlock();

    /// `int bpf_rbtree_add(struct bpf_rb_root *root, struct bpf_rb_node
    /// *node, bool (less)(struct bpf_rb_node *a, const struct bpf_rb_node
    /// *b))`: under the `bpf_spin_lock` the BTF of `root` names (`bpf_spin_lock
    /// at off=16 must be held for bpf_rb_root`), the kfunc takes `node` as the
    /// `struct bpf_rb_node` field of an owning reference (`R2 expected pointer
    /// to allocated object`) and `less` as a local function, inside which the
    /// program keeps every lock and every tree as they stand, inserts the node
    /// and turns the reference into a non-owning one that the next unlock ends;
    /// it answers 0, or `-EINVAL` for a node a tree holds.
    safe fn bpf_rbtree_add(
        root: *mut u8,
        node: *mut u8,
        less: extern "C" fn(*mut u8, *const u8) -> bool,
    ) -> i32;

    /// `struct bpf_rb_node *bpf_rbtree_remove(struct bpf_rb_root *root,
    /// struct bpf_rb_node *node)`: under the lock of `root`, the kfunc takes
    /// `node` as a non-owning or refcounted owning reference
    /// (`bpf_rbtree_remove can only take non-owning or refcounted bpf_rb_node
    /// pointer`) and answers null or the removed node, an owning reference the
    /// program releases.
    safe fn bpf_rbtree_remove(root: *mut u8, node: *mut u8) -> *mut u8;

    /// `struct bpf_rb_node *bpf_rbtree_first(struct bpf_rb_root *root)`:
    /// under the lock of `root`, the kfunc answers null or the least node, a
    /// non-owning reference that the unlock ends.
    safe fn bpf_rbtree_first(root: *mut u8) -> *mut u8;

    /// `struct bpf_rb_node *bpf_rbtree_root(struct bpf_rb_root *root)`:
    /// under the lock of `root`, the kfunc answers null or the root node, a
    /// non-owning reference (`rcu_ptr_or_null_ ... non_own_ref`).
    safe fn bpf_rbtree_root(root: *mut u8) -> *mut u8;

    /// `struct bpf_rb_node *bpf_rbtree_left(struct bpf_rb_root *root, struct
    /// bpf_rb_node *node)`: under the lock of `root`, the kfunc answers null
    /// or the left child of `node`, a non-owning reference.
    safe fn bpf_rbtree_left(root: *mut u8, node: *mut u8) -> *mut u8;

    /// `struct bpf_rb_node *bpf_rbtree_right(struct bpf_rb_root *root,
    /// struct bpf_rb_node *node)`: under the lock of `root`, the kfunc
    /// answers null or the right child of `node`, a non-owning reference.
    safe fn bpf_rbtree_right(root: *mut u8, node: *mut u8) -> *mut u8;

    /// `int bpf_list_push_front(struct bpf_list_head *head, struct
    /// bpf_list_node *node)`: under the lock the BTF of `head` names
    /// (`bpf_spin_lock at off=32 must be held for bpf_list_head`), the kfunc
    /// takes `node` as the `struct bpf_list_node` field of an owning
    /// reference, links it first and turns the reference into a non-owning
    /// one; it answers 0, or `-EINVAL` for a node a list holds.
    safe fn bpf_list_push_front(head: *mut u8, node: *mut u8) -> i32;

    /// `int bpf_list_push_back(struct bpf_list_head *head, struct
    /// bpf_list_node *node)`: [`bpf_list_push_front`] linking the node last.
    safe fn bpf_list_push_back(head: *mut u8, node: *mut u8) -> i32;

    /// `int bpf_list_add(struct bpf_list_head *head, struct bpf_list_node
    /// *new, struct bpf_list_node *prev__nonown_allowed)`: under the lock of
    /// `head`, the kfunc links the owning `new` past `prev`, an owning or
    /// non-owning node of the list, and turns `new` into a non-owning
    /// reference; it answers 0 or `-EINVAL`.
    safe fn bpf_list_add(head: *mut u8, new: *mut u8, prev: *mut u8) -> i32;

    /// `struct bpf_list_node *bpf_list_pop_front(struct bpf_list_head
    /// *head)`: under the lock of `head`, the kfunc unlinks the first node
    /// and answers null or it, an owning reference the program releases.
    safe fn bpf_list_pop_front(head: *mut u8) -> *mut u8;

    /// `struct bpf_list_node *bpf_list_pop_back(struct bpf_list_head
    /// *head)`: [`bpf_list_pop_front`] on the last node.
    safe fn bpf_list_pop_back(head: *mut u8) -> *mut u8;

    /// `struct bpf_list_node *bpf_list_del(struct bpf_list_head *head, struct
    /// bpf_list_node *node)`: under the lock of `head`, the kfunc unlinks the
    /// owning or non-owning `node` and answers null or it, an owning
    /// reference the program releases.
    safe fn bpf_list_del(head: *mut u8, node: *mut u8) -> *mut u8;

    /// `struct bpf_list_node *bpf_list_front(struct bpf_list_head *head)`:
    /// under the lock of `head`, the kfunc answers null or the first node, a
    /// non-owning reference (`ptr_or_null_node_data(... non_own_ref`).
    safe fn bpf_list_front(head: *mut u8) -> *mut u8;

    /// `struct bpf_list_node *bpf_list_back(struct bpf_list_head *head)`:
    /// [`bpf_list_front`] on the last node.
    safe fn bpf_list_back(head: *mut u8) -> *mut u8;

    /// `bool bpf_list_is_first(struct bpf_list_head *head, struct
    /// bpf_list_node *node)`: under the lock of `head`, the kfunc answers
    /// whether the owning or non-owning `node` stands first.
    safe fn bpf_list_is_first(head: *mut u8, node: *mut u8) -> bool;

    /// `bool bpf_list_is_last(struct bpf_list_head *head, struct
    /// bpf_list_node *node)`: [`bpf_list_is_first`] on the last place.
    safe fn bpf_list_is_last(head: *mut u8, node: *mut u8) -> bool;

    /// `bool bpf_list_empty(struct bpf_list_head *head)`: under the lock of
    /// `head`, the kfunc answers whether the list stands empty.
    safe fn bpf_list_empty(head: *mut u8) -> bool;

    /// `void bpf_ringbuf_discard_dynptr(struct bpf_dynptr *ptr, u64 flags)`:
    /// the kernel takes `ptr` as the initialized ring buffer dynptr of the
    /// frame [`bpf_ringbuf_reserve_dynptr`] answers (`ARG_PTR_TO_DYNPTR |
    /// DYNPTR_TYPE_RINGBUF | OBJ_RELEASE`, `Expected an initialized dynptr`,
    /// `CONST_PTR_TO_DYNPTR cannot be released`), releases its reference and
    /// ends the dynptr, every clone of it and every slice of them.
    safe fn bpf_ringbuf_discard_dynptr(ptr: *mut u8, flags: u64);

    /// `long bpf_dynptr_read(void *dst, u32 len, const struct bpf_dynptr
    /// *src, u32 offset, u64 flags)`: the kernel takes `dst` as writable
    /// memory of `len` bytes (`ARG_PTR_TO_UNINIT_MEM`,
    /// `ARG_CONST_SIZE_OR_ZERO`) and `src` as an initialized dynptr at the
    /// start of its object, and copies `len` bytes of the dynptr at `offset`
    /// into `dst`.
    safe fn bpf_dynptr_read(
        dst: *mut u8,
        len: u32,
        src: *const u8,
        offset: u32,
        flags: u64,
    ) -> i64;

    /// `int bpf_dynptr_from_skb_meta(struct __sk_buff *skb, u64 flags, struct
    /// bpf_dynptr *meta__uninit)`: the kfunc of the `tc` programs initializes
    /// the uninitialized 16-byte dynptr slot `meta` over the metadata of
    /// `skb`, whose slices every write to the packet or the metadata ends.
    safe fn bpf_dynptr_from_skb_meta(
        skb: *const u8,
        flags: u64,
        meta: *mut u8,
    ) -> i32;

    /// `int bpf_dynptr_adjust(const struct bpf_dynptr *p, u64 start, u64
    /// end)`: the kfunc narrows the initialized dynptr `p` to its bytes
    /// `start` to `end`.
    safe fn bpf_dynptr_adjust(p: *mut u8, start: u64, end: u64) -> i32;

    /// `bool bpf_dynptr_is_null(const struct bpf_dynptr *p)`: the kfunc
    /// answers whether the initialized dynptr `p` is the null dynptr.
    safe fn bpf_dynptr_is_null(p: *const u8) -> bool;

    /// `bool bpf_dynptr_is_rdonly(const struct bpf_dynptr *p)`: the kfunc
    /// answers whether the initialized dynptr `p` is read-only.
    safe fn bpf_dynptr_is_rdonly(p: *const u8) -> bool;

    /// `u64 bpf_dynptr_size(const struct bpf_dynptr *p)`: the kfunc answers
    /// the size of the initialized dynptr `p`.
    safe fn bpf_dynptr_size(p: *const u8) -> u64;

    /// `int bpf_dynptr_clone(const struct bpf_dynptr *p, struct bpf_dynptr
    /// *clone__uninit)`: the kfunc copies the initialized dynptr `p` into the
    /// uninitialized slot `clone`, which shares the reference of `p`; the
    /// kernel ends the clones and their slices with the dynptr.
    safe fn bpf_dynptr_clone(p: *const u8, clone: *mut u8) -> i32;

    /// `int bpf_verify_pkcs7_signature(struct bpf_dynptr *data_p, struct
    /// bpf_dynptr *sig_p, struct bpf_key *trusted_keyring)`: the sleepable
    /// kfunc takes `data_p` and `sig_p` as initialized dynptrs (a frame slot
    /// or a `CONST_PTR_TO_DYNPTR`) and `trusted_keyring` as a key reference.
    safe fn bpf_verify_pkcs7_signature(
        data_p: *const u8,
        sig_p: *const u8,
        trusted_keyring: *mut u8,
    ) -> i32;

    /// `struct file *bpf_get_task_exe_file(struct task_struct *task)`: the
    /// kfunc (`KF_ACQUIRE | KF_RET_NULL`) answers null or a reference to the
    /// executable file of `task`, which the program releases through
    /// [`bpf_put_file`].
    safe fn bpf_get_task_exe_file(task: &TaskStruct) -> *mut u8;

    /// `void bpf_put_file(struct file *file)`: the kfunc (`KF_RELEASE`)
    /// releases the file reference, which the kernel ends while a file
    /// dynptr over it stands (`Leaking reference`).
    safe fn bpf_put_file(file: *mut u8);

    /// `int bpf_dynptr_from_file(struct file *file, u32 flags, struct
    /// bpf_dynptr *ptr__uninit)`: the kfunc initializes the uninitialized
    /// slot `ptr` as a file dynptr over `file`, a reference the program
    /// releases through [`bpf_dynptr_file_discard`].
    safe fn bpf_dynptr_from_file(
        file: *mut u8,
        flags: u32,
        ptr: *mut u8,
    ) -> i32;

    /// `int bpf_dynptr_file_discard(struct bpf_dynptr *dynptr)`: the kfunc
    /// takes `dynptr` as an initialized file dynptr (`Expected a dynptr of
    /// type file`) and releases it.
    safe fn bpf_dynptr_file_discard(dynptr: *mut u8) -> i32;

    /// `void bpf_qdisc_skb_drop(struct sk_buff *skb, struct bpf_sk_buff_ptr
    /// *to_free)`: the kfunc (`KF_RELEASE`) of the qdisc `struct_ops`
    /// programs releases the referenced `skb`, and the kernel ends every
    /// dynptr and slice over it.
    safe fn bpf_qdisc_skb_drop(skb: *mut u8, to_free: *mut u8);

    /// `void bpf_kfree_skb(struct sk_buff *skb)`: the kfunc (`KF_RELEASE`)
    /// frees the referenced `skb`.
    safe fn bpf_kfree_skb(skb: *mut u8);

    /// `int bpf_iter_bits_new(struct bpf_iter_bits *it, const u64
    /// *unsafe_ptr__ign, u32 nr_words)`: the kfunc takes `it` as an
    /// uninitialized 16-byte iterator slot of the frame and starts it over
    /// the set bits of the `nr_words` words it copies from `unsafe_ptr`
    /// (`-EINVAL` for a null pointer, `-EFAULT` where the copy faults, `-E2BIG`
    /// past 511 words, which it walks through the pointer); the kernel
    /// requires [`bpf_iter_bits_destroy`] on every path that leaves the slot.
    safe fn bpf_iter_bits_new(
        it: *mut u8,
        unsafe_ptr: *const u8,
        nr_words: u32,
    ) -> i32;

    /// `int *bpf_iter_bits_next(struct bpf_iter_bits *it)`: the kfunc takes
    /// `it` as an initialized bits iterator (`expected an initialized
    /// iter_bits`) and answers a pointer to the index of the next set bit, or
    /// null past the last.
    safe fn bpf_iter_bits_next(it: *mut u8) -> *const u8;

    /// `void bpf_iter_bits_destroy(struct bpf_iter_bits *it)`: the kfunc
    /// ends the initialized bits iterator `it`.
    safe fn bpf_iter_bits_destroy(it: *mut u8);

    /// `int bpf_iter_task_vma_new(struct bpf_iter_task_vma *it, struct
    /// task_struct *task, u64 addr)`: the kfunc starts the uninitialized
    /// 8-byte slot `it` over the memory areas of the trusted `task` from
    /// `addr`.
    safe fn bpf_iter_task_vma_new(
        it: *mut u8,
        task: &TaskStruct,
        addr: u64,
    ) -> i32;

    /// `struct vm_area_struct *bpf_iter_task_vma_next(struct
    /// bpf_iter_task_vma *it)`: the kfunc answers null or the next memory
    /// area, a trusted pointer while the iterator stands.
    safe fn bpf_iter_task_vma_next(it: *mut u8) -> *mut u8;

    /// `void bpf_iter_task_vma_destroy(struct bpf_iter_task_vma *it)`: the
    /// kfunc ends the task memory area iterator `it`.
    safe fn bpf_iter_task_vma_destroy(it: *mut u8);

    /// `int bpf_iter_task_new(struct bpf_iter_task *it, struct task_struct
    /// *task__nullable, unsigned int flags)`: inside an RCU read region
    /// (`kernel func bpf_iter_task_new requires RCU critical section
    /// protection`), the kfunc starts the uninitialized 24-byte slot `it`
    /// over the tasks `flags` selects (`BPF_TASK_ITER_ALL_PROCS` 0).
    safe fn bpf_iter_task_new(
        it: *mut u8,
        task: *const TaskStruct,
        flags: u32,
    ) -> i32;

    /// `struct task_struct *bpf_iter_task_next(struct bpf_iter_task *it)`:
    /// inside the RCU read region the iterator started in (`expected an RCU
    /// CS when using bpf_iter_task_next`), the kfunc answers null or the next
    /// task, an RCU pointer.
    safe fn bpf_iter_task_next(it: *mut u8) -> *mut u8;

    /// `void bpf_iter_task_destroy(struct bpf_iter_task *it)`: the kfunc ends
    /// the task iterator `it`.
    safe fn bpf_iter_task_destroy(it: *mut u8);

    /// `int bpf_iter_css_new(struct bpf_iter_css *it, struct
    /// cgroup_subsys_state *start, unsigned int flags)`: inside an RCU read
    /// region, the kfunc starts the uninitialized 24-byte slot `it` over the
    /// cgroup states under `start` in the order `flags` names
    /// (`BPF_CGROUP_ITER_DESCENDANTS_POST` 3).
    safe fn bpf_iter_css_new(it: *mut u8, start: *mut u8, flags: u32) -> i32;

    /// `struct cgroup_subsys_state *bpf_iter_css_next(struct bpf_iter_css
    /// *it)`: inside the RCU read region the iterator started in, the kfunc
    /// answers null or the next cgroup state.
    safe fn bpf_iter_css_next(it: *mut u8) -> *mut u8;

    /// `void bpf_iter_css_destroy(struct bpf_iter_css *it)`: the kfunc ends
    /// the cgroup state iterator `it`.
    safe fn bpf_iter_css_destroy(it: *mut u8);

    /// `int bpf_iter_css_task_new(struct bpf_iter_css_task *it, struct
    /// cgroup_subsys_state *css, unsigned int flags)`: in a `bpf_lsm`,
    /// `bpf_iter` or sleepable program alone, the kfunc starts the
    /// uninitialized 8-byte slot `it` over the tasks of `css`
    /// (`CSS_TASK_ITER_PROCS` 1).
    safe fn bpf_iter_css_task_new(it: *mut u8, css: *mut u8, flags: u32)
    -> i32;

    /// `struct task_struct *bpf_iter_css_task_next(struct bpf_iter_css_task
    /// *it)`: the kfunc answers null or the next task of the cgroup state.
    safe fn bpf_iter_css_task_next(it: *mut u8) -> *mut u8;

    /// `void bpf_iter_css_task_destroy(struct bpf_iter_css_task *it)`: the
    /// kfunc ends the cgroup task iterator `it`.
    safe fn bpf_iter_css_task_destroy(it: *mut u8);

    /// `struct cgroup *bpf_cgroup_from_id(u64 cgid)`: the kfunc
    /// (`KF_ACQUIRE | KF_RET_NULL`) answers null or a reference to the
    /// cgroup of `cgid`, which the program releases through
    /// [`bpf_cgroup_release`].
    safe fn bpf_cgroup_from_id(cgid: u64) -> *mut u8;

    /// `void bpf_cgroup_release(struct cgroup *cgrp)`: the kfunc
    /// (`KF_RELEASE`) releases the cgroup reference.
    safe fn bpf_cgroup_release(cgrp: *mut u8);

    /// `void bpf_kfunc_trusted_vma_test(struct vm_area_struct *ptr)`: the
    /// `bpf_testmod` kfunc takes `ptr` as a non-null trusted memory area
    /// (`KF_TRUSTED_ARGS`, `Possibly NULL pointer passed to trusted R1`).
    safe fn bpf_kfunc_trusted_vma_test(ptr: *mut u8);

    /// `void bpf_kfunc_rcu_task_test(struct task_struct *ptr)`: the
    /// `bpf_testmod` kfunc takes `ptr` as a non-null RCU task (`KF_RCU`).
    safe fn bpf_kfunc_rcu_task_test(ptr: *mut u8);

    /// `void bpf_kfunc_trusted_task_test(struct task_struct *ptr)`: the
    /// `bpf_testmod` kfunc takes `ptr` as a referenced or trusted task (`R1
    /// must be referenced or trusted`).
    safe fn bpf_kfunc_trusted_task_test(ptr: *mut u8);

    /// `void bpf_kfunc_trusted_num_test(int *ptr)`: the `bpf_testmod` kfunc
    /// takes `ptr` as writable trusted memory of 4 bytes.
    safe fn bpf_kfunc_trusted_num_test(ptr: *const u8);

    /// `struct task_struct *bpf_kfunc_ret_rcu_test(void)`: inside an RCU read
    /// region (`requires RCU critical section protection`), the
    /// `bpf_testmod` kfunc answers null or an RCU task (`rcu_ptr_or_null_`).
    safe fn bpf_kfunc_ret_rcu_test() -> *const TaskStruct;

    /// `int *bpf_kfunc_ret_rcu_test_nostruct(int rdonly_buf_size)`: inside an
    /// RCU read region, the `bpf_testmod` kfunc answers null or
    /// `rdonly_buf_size` bytes of read-only RCU memory
    /// (`rdonly_rcu_mem_or_null`).
    safe fn bpf_kfunc_ret_rcu_test_nostruct(rdonly_buf_size: i32) -> *const u8;

    /// `int bpf_iter_testmod_seq_new(struct bpf_iter_testmod_seq *it, s64
    /// value, int cnt)`: the `bpf_testmod` kfunc starts the uninitialized
    /// 16-byte slot `it` over `cnt` copies of `value`.
    safe fn bpf_iter_testmod_seq_new(it: *mut u8, value: i64, cnt: i32) -> i32;

    /// `s64 *bpf_iter_testmod_seq_next(struct bpf_iter_testmod_seq *it)`:
    /// the kfunc answers null or a pointer to the next copy.
    safe fn bpf_iter_testmod_seq_next(it: *mut u8) -> *const u8;

    /// `s64 bpf_iter_testmod_seq_value(int blah, struct bpf_iter_testmod_seq
    /// *it)`: the kfunc takes `it` as an initialized iterator (`expected an
    /// initialized iter_testmod_seq as R2`) and answers its value.
    safe fn bpf_iter_testmod_seq_value(blah: i32, it: *mut u8) -> i64;

    /// `void bpf_iter_testmod_seq_destroy(struct bpf_iter_testmod_seq *it)`:
    /// the kfunc ends the iterator `it`.
    safe fn bpf_iter_testmod_seq_destroy(it: *mut u8);

    /// A load of `size` bytes through an arena pointer: the probe load
    /// (`BPF_PROBE_MEM32`) the JIT turns it into, at the kernel mapping of
    /// the arena plus the low 32 bits of `address`, which answers the bytes
    /// zero-extended into the register, or zero where the arena holds no
    /// page there.
    safe fn polyasm_assert_ebpf_arena_load(address: u64, size: u32) -> u64;

    /// A store of the low `size` bytes of `value` through an arena pointer:
    /// the probe store the JIT turns it into, at the kernel mapping of the
    /// arena plus the low 32 bits of `address`, which the arena drops where
    /// it holds no page there.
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
    safe fn polyasm_assert_ebpf_arena_fetch_add(
        address: u64,
        size: u32,
        value: u64,
    ) -> u64;

    /// [`polyasm_assert_ebpf_arena_fetch_add`] of `BPF_AND`.
    safe fn polyasm_assert_ebpf_arena_fetch_and(
        address: u64,
        size: u32,
        value: u64,
    ) -> u64;

    /// [`polyasm_assert_ebpf_arena_fetch_add`] of `BPF_OR`.
    safe fn polyasm_assert_ebpf_arena_fetch_or(
        address: u64,
        size: u32,
        value: u64,
    ) -> u64;

    /// [`polyasm_assert_ebpf_arena_fetch_add`] of `BPF_XOR`.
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
    safe fn bpf_arena_alloc_pages(
        map: *const u8,
        addr: u64,
        page_cnt: u32,
        node_id: i32,
        flags: u64,
    ) -> u64;

    /// `void bpf_arena_free_pages(void *p__map, void __arena *ptr__ign, u32
    /// page_cnt)`: the kernel takes `map` and `ptr` the way
    /// [`bpf_arena_alloc_pages`] takes them, and the kfunc frees or
    /// unreserves the `page_cnt` pages at `ptr`.
    safe fn bpf_arena_free_pages(map: *const u8, ptr: u64, page_cnt: u32);

    /// `int bpf_arena_reserve_pages(void *p__map, void __arena *ptr__ign, u32
    /// page_cnt)`: the kernel takes `map` and `ptr` the way
    /// [`bpf_arena_alloc_pages`] takes them, and the kfunc reserves the
    /// `page_cnt` pages at `ptr`, answering 0, `-EBUSY` where a page of them
    /// stands allocated or reserved, and `-EINVAL` where they reach outside
    /// the arena or `map` holds no arena.
    safe fn bpf_arena_reserve_pages(
        map: *const u8,
        ptr: u64,
        page_cnt: u32,
    ) -> i32;

    /// `u64 bpf_kfunc_arena_arg_test(u64 *val__arena)`: the kernel takes
    /// `val` as an arena pointer or a scalar (`is not a pointer to arena or
    /// scalar`) in a register (`arena pointer cannot be a stack argument`)
    /// of a program that addresses an arena (`arena pointer requires a
    /// program with an associated arena`), and hands the kfunc the kernel
    /// mapping of the arena plus the low 32 bits of `val`; the `bpf_testmod`
    /// kfunc answers the 8 bytes there and adds 1 to them.
    safe fn bpf_kfunc_arena_arg_test(val: u64) -> u64;

    /// `u64 bpf_kfunc_arena_cap_test(u64 *val__arena)`: the kernel takes
    /// `val` the way [`bpf_kfunc_arena_arg_test`] takes it, and the
    /// `bpf_testmod` kfunc answers the kernel address it receives.
    safe fn bpf_kfunc_arena_cap_test(val: u64) -> u64;

    /// `u64 bpf_kfunc_arena_cap_nullable_test(u64 *val__arena__nullable)`:
    /// the kernel takes `val` the way [`bpf_kfunc_arena_arg_test`] takes it
    /// and hands the kfunc null where the low 32 bits of `val` are zero; the
    /// `bpf_testmod` kfunc answers the kernel address it receives.
    safe fn bpf_kfunc_arena_cap_nullable_test(val: u64) -> u64;

    /// `u64 bpf_kfunc_arena_args5_test(u64 *a__arena, u64 *b__arena, u64
    /// *c__arena, u64 *d__arena, u64 *e__arena__nullable)`: the kernel takes
    /// each argument the way [`bpf_kfunc_arena_arg_test`] takes it, and the
    /// `bpf_testmod` kfunc answers the sum of the 8 bytes at each nonnull
    /// one.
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
    safe fn bpf_kfunc_arena_mixed_test(a: u64, b: u64) -> u64;

    /// `struct cgroup *bpf_cgroup_acquire(struct cgroup *cgrp)`: the kernel
    /// takes `cgrp` as a trusted or RCU cgroup pointer, nonnull (`Possibly
    /// NULL pointer passed to trusted R1`) and of the type the parameter
    /// names (`R1 is fp expected STRUCT cgroup`), in a program type that
    /// admits the kfunc (`calling kernel function bpf_cgroup_acquire is not
    /// allowed`), and the kfunc answers null or a reference the program
    /// releases through [`bpf_cgroup_release`] on every path (`Unreleased
    /// reference`).
    safe fn bpf_cgroup_acquire(cgrp: *mut u8) -> *mut u8;

    /// `struct cgroup *bpf_cgroup_ancestor(struct cgroup *cgrp, int
    /// level)`: the kernel takes `cgrp` the way [`bpf_cgroup_acquire`] takes
    /// it, and the kfunc answers null or a reference to the ancestor of
    /// `cgrp` at `level`, which the program releases.
    safe fn bpf_cgroup_ancestor(cgrp: *mut u8, level: i32) -> *mut u8;

    /// `int bpf_cgroup_read_xattr(struct cgroup *cgroup, const char
    /// *name__str, struct bpf_dynptr *value_p)`: the kernel takes `cgroup`
    /// as a trusted or RCU cgroup pointer, `name` as a constant string and
    /// `value_p` as an initialized dynptr, and the kfunc reads the extended
    /// attribute `name` of the cgroup into the dynptr.
    safe fn bpf_cgroup_read_xattr(
        cgroup: *mut u8,
        name: *const u8,
        value_p: *mut u8,
    ) -> i32;

    /// `int bpf_sock_read_xattr(struct socket *sock, const char *name__str,
    /// struct bpf_dynptr *value_p)`: the kernel takes `sock` as a trusted
    /// socket pointer, `name` as a constant string and `value_p` as an
    /// initialized dynptr, and the kfunc reads the extended attribute `name`
    /// of the socket inode into the dynptr.
    safe fn bpf_sock_read_xattr(
        sock: *mut u8,
        name: *const u8,
        value_p: *mut u8,
    ) -> i32;

    /// `struct task_struct *bpf_task_from_vpid(s32 vpid)`: the kfunc answers
    /// null or a reference to the task of `vpid` in the pid namespace of the
    /// current task, which the program releases through
    /// [`bpf_task_release`].
    safe fn bpf_task_from_vpid(vpid: i32) -> *mut TaskStruct;

    /// `struct bpf_cpumask *bpf_cpumask_create(void)`: the kfunc answers
    /// null or a reference to a fresh empty cpumask, which the program
    /// releases through [`bpf_cpumask_release`] on every path or hands to a
    /// kptr field (`Unreleased reference`).
    safe fn bpf_cpumask_create() -> *mut u8;

    /// `void bpf_cpumask_release(struct bpf_cpumask *cpumask)`: the kernel
    /// takes `cpumask` as a nonnull (`NULL pointer passed to trusted R1`)
    /// reference the program holds, and the kfunc releases it.
    safe fn bpf_cpumask_release(cpumask: *mut u8);

    /// `struct bpf_cpumask *bpf_cpumask_acquire(struct bpf_cpumask
    /// *cpumask)`: the kernel takes `cpumask` as a nonnull referenced or
    /// trusted `struct bpf_cpumask` (`must be referenced`), and the kfunc
    /// answers a new reference to it.
    safe fn bpf_cpumask_acquire(cpumask: *mut u8) -> *mut u8;

    /// `void bpf_cpumask_set_cpu(u32 cpu, struct bpf_cpumask *cpumask)`: the
    /// kernel takes `cpumask` as a nonnull trusted `struct bpf_cpumask`
    /// (`R2 expected pointer to STRUCT bpf_cpumask`), and the kfunc sets the
    /// bit `cpu`.
    safe fn bpf_cpumask_set_cpu(cpu: u32, cpumask: *mut u8);

    /// `bool bpf_cpumask_test_cpu(u32 cpu, const struct cpumask
    /// *cpumask)`: the kernel takes `cpumask` as a nonnull trusted or RCU
    /// cpumask (`NULL pointer passed to trusted R2`, `R2 must be a rcu
    /// pointer`), and the kfunc answers the bit `cpu`.
    safe fn bpf_cpumask_test_cpu(cpu: u32, cpumask: *const u8) -> bool;

    /// `bool bpf_cpumask_empty(const struct cpumask *cpumask)`: the kernel
    /// takes `cpumask` as a nonnull trusted cpumask (`NULL pointer passed to
    /// trusted R1`), and the kfunc answers whether no bit stands set.
    safe fn bpf_cpumask_empty(cpumask: *const u8) -> bool;

    /// `int bpf_cpumask_populate(struct bpf_cpumask *cpumask, void *src,
    /// size_t src__sz)`: the kernel takes `cpumask` as a nonnull referenced
    /// `struct bpf_cpumask` held in a register (`type=scalar expected=fp`,
    /// `expected pointer to STRUCT bpf_cpumask but R1 has a pointer to
    /// STRUCT cpumask`) and `src` as `src__sz` bytes of readable memory
    /// (`leads to invalid memory access`), and the kfunc copies them into
    /// the mask.
    safe fn bpf_cpumask_populate(
        cpumask: *mut u8,
        src: *mut u8,
        src_sz: u64,
    ) -> i32;

    /// `int bpf_probe_read_kernel_dynptr(const struct bpf_dynptr *dptr, u64
    /// off, u64 size, const void *unsafe_ptr__ign)`: a kfunc of the loader
    /// that holds `CAP_PERFMON` (`is allowed only to CAP_PERFMON and
    /// CAP_SYS_ADMIN`), which probes `size` bytes of kernel memory into the
    /// dynptr at `off`.
    safe fn bpf_probe_read_kernel_dynptr(
        dptr: *const u8,
        off: u64,
        size: u64,
        unsafe_ptr: *const u8,
    ) -> i32;

    /// `struct kmem_cache *bpf_get_kmem_cache(u64 addr)`: a kfunc of the
    /// loader that holds `CAP_PERFMON`, which answers null or the slab cache
    /// of the object at `addr`.
    safe fn bpf_get_kmem_cache(addr: u64) -> *mut u8;

    /// `int bpf_stream_vprintk(int stream_id, const char *fmt__str, const
    /// void *args, u32 len__sz)`: a kfunc of the loader that holds
    /// `CAP_PERFMON`, which takes `fmt` as a constant string (`R2 doesn't
    /// point to a const string`) and `args` as nonnull (`Possibly NULL
    /// pointer passed`) memory of `len` bytes (`R3 type=scalar expected=`),
    /// and prints the format to the stream `stream_id` (`BPF_STDOUT` 1,
    /// `BPF_STDERR` 2), answering `-ENOSPC` where the stream is full.
    safe fn bpf_stream_vprintk(
        stream_id: i32,
        fmt: *const u8,
        args: *const u8,
        len: u32,
    ) -> i32;

    /// `int bpf_stream_print_stack(int stream_id)`: the kfunc prints the
    /// stack of the program to the stream `stream_id`, answering `-ENOENT`
    /// for a stream the kernel lacks.
    safe fn bpf_stream_print_stack(stream_id: i32) -> i32;

    /// `struct bpf_crypto_ctx *bpf_crypto_ctx_create(const struct
    /// bpf_crypto_params *params, u32 params__sz, int *err)`: the kfunc
    /// answers null, with the error in `err`, or a reference to a crypto
    /// context the program releases through [`bpf_crypto_ctx_release`] on
    /// every path (`Unreleased reference`).
    safe fn bpf_crypto_ctx_create(
        params: *const u8,
        params_sz: u32,
        err: *mut i32,
    ) -> *mut u8;

    /// `struct bpf_crypto_ctx *bpf_crypto_ctx_acquire(struct bpf_crypto_ctx
    /// *ctx)`: the kfunc answers null or a new reference to the context,
    /// which the program releases.
    safe fn bpf_crypto_ctx_acquire(ctx: *mut u8) -> *mut u8;

    /// `void bpf_crypto_ctx_release(struct bpf_crypto_ctx *ctx)`: the kfunc
    /// releases the reference `ctx`.
    safe fn bpf_crypto_ctx_release(ctx: *mut u8);

    /// `int bpf_kfunc_implicit_arg(int a)`: the `bpf_testmod` kfunc, whose
    /// `struct bpf_prog_aux *aux` the kernel fills, answers `a`.
    safe fn bpf_kfunc_implicit_arg(a: i32) -> i32;

    /// `int bpf_kfunc_implicit_arg_legacy(int a, int b)`: the `bpf_testmod`
    /// kfunc, whose `aux` the kernel fills, answers `a + b`.
    safe fn bpf_kfunc_implicit_arg_legacy(a: i32, b: i32) -> i32;

    /// `int bpf_kfunc_implicit_arg_legacy_impl(int a, int b, struct
    /// bpf_prog_aux *aux)`: the `_impl` form the program spells with `NULL`
    /// for `aux`, which the kernel fills; the `bpf_testmod` kfunc answers `a
    /// + b`.
    safe fn bpf_kfunc_implicit_arg_legacy_impl(
        a: i32,
        b: i32,
        aux: *mut u8,
    ) -> i32;

    /// `struct nf_conn *bpf_skb_ct_alloc(struct __sk_buff *skb_ctx, struct
    /// bpf_sock_tuple *bpf_tuple, u32 tuple__sz, struct bpf_ct_opts *opts,
    /// u32 opts__sz)`: the kernel takes `bpf_tuple` and `opts` as nonnull
    /// memory (`Possibly NULL pointer passed to trusted R2`), and the kfunc
    /// answers null or a reference to an allocated `struct nf_conn___init`,
    /// which the program inserts or releases.
    safe fn bpf_skb_ct_alloc(
        skb_ctx: *const u8,
        bpf_tuple: *mut u8,
        tuple_sz: u32,
        opts: *mut u8,
        opts_sz: u32,
    ) -> *mut u8;

    /// `struct nf_conn *bpf_skb_ct_lookup(struct __sk_buff *skb_ctx, struct
    /// bpf_sock_tuple *bpf_tuple, u32 tuple__sz, struct bpf_ct_opts *opts,
    /// u32 opts__sz)`: the kernel takes `bpf_tuple` and `opts` as nonnull
    /// memory (`Possibly NULL pointer passed to trusted R2`, `R4`), and the
    /// kfunc answers null or a reference to a `struct nf_conn` of the
    /// conntrack table, which the program releases through
    /// [`bpf_ct_release`].
    safe fn bpf_skb_ct_lookup(
        skb_ctx: *const u8,
        bpf_tuple: *mut u8,
        tuple_sz: u32,
        opts: *mut u8,
        opts_sz: u32,
    ) -> *mut u8;

    /// `struct nf_conn *bpf_ct_insert_entry(struct nf_conn___init
    /// *nfct_i)`: the kernel takes `nfct_i` as a reference to an allocated
    /// `struct nf_conn___init` (`R1 expected pointer to STRUCT
    /// nf_conn___init`), which the kfunc inserts and releases, answering
    /// null or a reference to the inserted `struct nf_conn`.
    safe fn bpf_ct_insert_entry(nfct_i: *mut u8) -> *mut u8;

    /// `struct nf_conn *bpf_xdp_ct_lookup(struct xdp_md *xdp_ctx, struct
    /// bpf_sock_tuple *bpf_tuple, u32 tuple__sz, struct bpf_ct_opts *opts,
    /// u32 opts__sz)`: the XDP form of [`bpf_skb_ct_lookup`], with the same
    /// terms.
    safe fn bpf_xdp_ct_lookup(
        xdp_ctx: *const u8,
        bpf_tuple: *mut u8,
        tuple_sz: u32,
        opts: *mut u8,
        opts_sz: u32,
    ) -> *mut u8;

    /// `void bpf_ct_release(struct nf_conn *nfct)`: the kernel takes `nfct`
    /// as a reference to a `struct nf_conn` (`R1 expected pointer to STRUCT
    /// nf_conn`), which the kfunc releases.
    safe fn bpf_ct_release(nfct: *mut u8);

    /// `int bpf_strcmp(const char *s1__ign, const char *s2__ign)`: the
    /// kfunc compares the two strings through probe loads, answering 0, 1
    /// or -1, or a negative error where a load faults or a string reaches
    /// past `XATTR_SIZE_MAX` bytes.
    safe fn bpf_strcmp(s1: *const u8, s2: *const u8) -> i32;

    /// `int bpf_strcasecmp(const char *s1__ign, const char *s2__ign)`: the
    /// form of [`bpf_strcmp`] that compares letters regardless of case.
    safe fn bpf_strcasecmp(s1: *const u8, s2: *const u8) -> i32;

    /// `int bpf_strncasecmp(const char *s1__ign, const char *s2__ign,
    /// size_t len)`: the form of [`bpf_strcasecmp`] that compares the first
    /// `len` bytes alone.
    safe fn bpf_strncasecmp(s1: *const u8, s2: *const u8, len: u64) -> i32;

    /// `int bpf_strchr(const char *s__ign, char c)`: the index of the first
    /// `c` in `s`, `-ENOENT` where `s` holds none.
    safe fn bpf_strchr(s: *const u8, c: u8) -> i32;

    /// `int bpf_strchrnul(const char *s__ign, char c)`: the index of the
    /// first `c` in `s`, or of its terminating zero.
    safe fn bpf_strchrnul(s: *const u8, c: u8) -> i32;

    /// `int bpf_strnchr(const char *s__ign, size_t count, char c)`: the
    /// index of the first `c` in the first `count` bytes of `s`, `-ENOENT`
    /// where they hold none.
    safe fn bpf_strnchr(s: *const u8, count: u64, c: u8) -> i32;

    /// `int bpf_strrchr(const char *s__ign, int c)`: the index of the last
    /// `c` in `s`, `-ENOENT` where `s` holds none.
    safe fn bpf_strrchr(s: *const u8, c: i32) -> i32;

    /// `int bpf_strlen(const char *s__ign)`: the length of `s`.
    safe fn bpf_strlen(s: *const u8) -> i32;

    /// `int bpf_strnlen(const char *s__ign, size_t count)`: the length of
    /// `s`, at most `count`.
    safe fn bpf_strnlen(s: *const u8, count: u64) -> i32;

    /// `int bpf_strspn(const char *s__ign, const char *accept__ign)`: the
    /// length of the prefix of `s` made of bytes of `accept`.
    safe fn bpf_strspn(s: *const u8, accept: *const u8) -> i32;

    /// `int bpf_strcspn(const char *s__ign, const char *reject__ign)`: the
    /// length of the prefix of `s` made of bytes outside `reject`.
    safe fn bpf_strcspn(s: *const u8, reject: *const u8) -> i32;

    /// `int bpf_strstr(const char *s1__ign, const char *s2__ign)`: the index
    /// of the first `s2` in `s1`, `-ENOENT` where `s1` holds none.
    safe fn bpf_strstr(s1: *const u8, s2: *const u8) -> i32;

    /// `int bpf_strcasestr(const char *s1__ign, const char *s2__ign)`: the
    /// form of [`bpf_strstr`] that compares letters regardless of case.
    safe fn bpf_strcasestr(s1: *const u8, s2: *const u8) -> i32;

    /// `int bpf_strnstr(const char *s1__ign, const char *s2__ign, size_t
    /// len)`: the index of the first `s2` in the first `len` bytes of `s1`,
    /// `-ENOENT` where they hold none.
    safe fn bpf_strnstr(s1: *const u8, s2: *const u8, len: u64) -> i32;

    /// `int bpf_strncasestr(const char *s1__ign, const char *s2__ign, size_t
    /// len)`: the form of [`bpf_strnstr`] that compares letters regardless
    /// of case.
    safe fn bpf_strncasestr(s1: *const u8, s2: *const u8, len: u64) -> i32;

    /// `struct bpf_ws_lock *bpf_wakeup_sources_read_lock(void)`: the kfunc
    /// answers null or a reference to the read lock of the wakeup sources,
    /// an opaque object the program loads nothing from (`access beyond
    /// struct`) and releases through [`bpf_wakeup_sources_read_unlock`] on
    /// every path (`BPF_EXIT instruction in main prog would lead to
    /// reference leak`).
    safe fn bpf_wakeup_sources_read_lock() -> *mut u8;

    /// `void bpf_wakeup_sources_read_unlock(struct bpf_ws_lock *lock)`: the
    /// kernel takes `lock` as a nonnull reference from
    /// [`bpf_wakeup_sources_read_lock`] (`Possibly NULL pointer passed to
    /// trusted`, `expects referenced PTR_TO_BTF_ID passed to R1`).
    safe fn bpf_wakeup_sources_read_unlock(lock: *mut u8);

    /// `void *bpf_wakeup_sources_get_head(void)`: the kfunc answers the
    /// address of the list head of the wakeup sources as a scalar the
    /// program reads through probe loads alone (`R0 invalid mem access
    /// 'scalar'`).
    safe fn bpf_wakeup_sources_get_head() -> u64;

    /// `u32 bpf_cpumask_first_zero(const struct cpumask *cpumask)`: the
    /// kernel takes `cpumask` as a nonnull trusted cpumask, and the kfunc
    /// answers the index of its first clear bit.
    safe fn bpf_cpumask_first_zero(cpumask: *const u8) -> u32;

    /// `u32 bpf_cpumask_first(const struct cpumask *cpumask)`: the kernel
    /// takes `cpumask` as a nonnull trusted cpumask, and the kfunc answers
    /// the index of its first set bit, or a number at or past `nr_cpu_ids`.
    safe fn bpf_cpumask_first(cpumask: *const u8) -> u32;

    /// `u32 bpf_cpumask_first_and(const struct cpumask *src1, const struct
    /// cpumask *src2)`: the kernel takes both as nonnull trusted cpumasks,
    /// and the kfunc answers the first bit set in both.
    safe fn bpf_cpumask_first_and(src1: *const u8, src2: *const u8) -> u32;

    /// `void bpf_cpumask_clear_cpu(u32 cpu, struct bpf_cpumask *cpumask)`:
    /// the kernel takes `cpumask` the way [`bpf_cpumask_set_cpu`] takes it,
    /// and the kfunc clears the bit `cpu`.
    safe fn bpf_cpumask_clear_cpu(cpu: u32, cpumask: *mut u8);

    /// `bool bpf_cpumask_test_and_set_cpu(u32 cpu, struct bpf_cpumask
    /// *cpumask)`: the kfunc sets the bit `cpu` of the trusted mask and
    /// answers its previous value.
    safe fn bpf_cpumask_test_and_set_cpu(cpu: u32, cpumask: *mut u8) -> bool;

    /// `bool bpf_cpumask_test_and_clear_cpu(u32 cpu, struct bpf_cpumask
    /// *cpumask)`: the kfunc clears the bit `cpu` of the trusted mask and
    /// answers its previous value.
    safe fn bpf_cpumask_test_and_clear_cpu(cpu: u32, cpumask: *mut u8) -> bool;

    /// `void bpf_cpumask_setall(struct bpf_cpumask *cpumask)`: the kfunc
    /// sets every bit of the trusted mask.
    safe fn bpf_cpumask_setall(cpumask: *mut u8);

    /// `void bpf_cpumask_clear(struct bpf_cpumask *cpumask)`: the kfunc
    /// clears every bit of the trusted mask.
    safe fn bpf_cpumask_clear(cpumask: *mut u8);

    /// `bool bpf_cpumask_and(struct bpf_cpumask *cpumask, const struct
    /// cpumask *src1, const struct cpumask *src2)`: the kfunc stores the
    /// intersection of the trusted masks into `cpumask` and answers whether
    /// it holds a bit.
    safe fn bpf_cpumask_and(
        cpumask: *mut u8,
        src1: *const u8,
        src2: *const u8,
    ) -> bool;

    /// `void bpf_cpumask_or(struct bpf_cpumask *cpumask, const struct cpumask
    /// *src1, const struct cpumask *src2)`: the kfunc stores the union of the
    /// trusted masks into `cpumask`.
    safe fn bpf_cpumask_or(cpumask: *mut u8, src1: *const u8, src2: *const u8);

    /// `void bpf_cpumask_xor(struct bpf_cpumask *cpumask, const struct
    /// cpumask *src1, const struct cpumask *src2)`: the kfunc stores the
    /// symmetric difference of the trusted masks into `cpumask`.
    safe fn bpf_cpumask_xor(cpumask: *mut u8, src1: *const u8, src2: *const u8);

    /// `bool bpf_cpumask_equal(const struct cpumask *src1, const struct
    /// cpumask *src2)`: the kfunc answers whether the trusted masks match.
    safe fn bpf_cpumask_equal(src1: *const u8, src2: *const u8) -> bool;

    /// `bool bpf_cpumask_intersects(const struct cpumask *src1, const struct
    /// cpumask *src2)`: the kfunc answers whether the trusted masks share a
    /// bit.
    safe fn bpf_cpumask_intersects(src1: *const u8, src2: *const u8) -> bool;

    /// `bool bpf_cpumask_subset(const struct cpumask *src1, const struct
    /// cpumask *src2)`: the kfunc answers whether every bit of `src1` stands
    /// set in `src2`.
    safe fn bpf_cpumask_subset(src1: *const u8, src2: *const u8) -> bool;

    /// `bool bpf_cpumask_full(const struct cpumask *cpumask)`: the kfunc
    /// answers whether every bit of the trusted mask stands set.
    safe fn bpf_cpumask_full(cpumask: *const u8) -> bool;

    /// `void bpf_cpumask_copy(struct bpf_cpumask *dst, const struct cpumask
    /// *src)`: the kfunc copies the trusted mask `src` into `dst`.
    safe fn bpf_cpumask_copy(dst: *mut u8, src: *const u8);

    /// `u32 bpf_cpumask_any_distribute(const struct cpumask *src)`: the kfunc
    /// answers a set bit of the trusted mask, or a number at or past
    /// `nr_cpu_ids`.
    safe fn bpf_cpumask_any_distribute(src: *const u8) -> u32;

    /// `u32 bpf_cpumask_any_and_distribute(const struct cpumask *src1, const
    /// struct cpumask *src2)`: the kfunc answers a bit set in both trusted
    /// masks, or a number at or past `nr_cpu_ids`.
    safe fn bpf_cpumask_any_and_distribute(
        src1: *const u8,
        src2: *const u8,
    ) -> u32;

    /// `u32 bpf_cpumask_weight(const struct cpumask *cpumask)`: the kfunc
    /// answers the count of set bits of the trusted mask.
    safe fn bpf_cpumask_weight(cpumask: *const u8) -> u32;

    /// `struct prog_test_member *bpf_kfunc_get_default_trusted_ptr_test(void)`:
    /// the `bpf_testmod` kfunc answers a trusted pointer (`PTR_TO_BTF_ID |
    /// PTR_TRUSTED`) to a static object.
    safe fn bpf_kfunc_get_default_trusted_ptr_test() -> *mut u8;

    /// `void bpf_kfunc_put_default_trusted_ptr_test(struct prog_test_member
    /// *trusted_ptr)`: the `bpf_testmod` kfunc takes `trusted_ptr` as a
    /// trusted pointer.
    safe fn bpf_kfunc_put_default_trusted_ptr_test(trusted_ptr: *mut u8);

    /// `int bpf_path_d_path(const struct path *path, char *buf, size_t
    /// buf__sz)`: a kfunc of the `lsm` programs (`calling kernel function
    /// bpf_path_d_path is not allowed`), which takes `path` as a nonnull
    /// trusted `struct path` (`Possibly NULL pointer passed to trusted R1`,
    /// `dereference of modified untrusted_ptr_`, `R1 expected pointer to
    /// STRUCT path`) and `buf` as `buf__sz` bytes of writable memory
    /// (`invalid access to map value, value_size=4096 off=0 size=8192`), and
    /// writes the path into `buf`.
    safe fn bpf_path_d_path(path: *const u8, buf: *mut u8, buf_sz: u64) -> i32;

    /// `long bpf_d_path(const struct path *path, char *buf, u32 sz)`: a
    /// helper of the tracing programs attached to the functions of its
    /// allowlist (`helper call is not allowed in probe`), which takes `path`
    /// as a trusted `struct path` and `buf` as `sz` bytes of writable
    /// memory, and writes the path into `buf`.
    safe fn bpf_d_path(path: *const u8, buf: *mut u8, sz: u32) -> i64;

    /// `long bpf_sys_bpf(u32 cmd, union bpf_attr *attr, u32 attr_size)`: a
    /// sleepable helper of the `syscall` programs (`sleepable helper
    /// bpf_sys_bpf in non-sleepable prog`), which runs the `bpf` command
    /// `cmd` (`BPF_MAP_FREEZE` 22) on `attr_size` bytes at `attr`.
    safe fn bpf_sys_bpf(cmd: u32, attr: *mut u8, attr_size: u32) -> i64;

    /// `long bpf_sys_close(u32 fd)`: a sleepable helper of the `syscall`
    /// programs, which closes `fd`.
    safe fn bpf_sys_close(fd: u32) -> i64;

    /// `long bpf_btf_find_by_name_kind(char *name, int name_sz, u32 kind,
    /// int flags)`: a sleepable helper of the `syscall` programs, which
    /// answers the BTF id of the type `name` of kind `kind`
    /// (`BTF_KIND_STRUCT` 4).
    safe fn bpf_btf_find_by_name_kind(
        name: *const u8,
        name_sz: i32,
        kind: u32,
        flags: i32,
    ) -> i64;

    /// `int bpf_wq_init(struct bpf_wq *wq, void *p__map, unsigned int
    /// flags)`: the kernel takes `wq` as the `struct bpf_wq` field of a map
    /// value at a constant offset (`R1 doesn't have constant offset. bpf_wq
    /// has to be at the constant offset`) and `map` as the map that holds
    /// that value (`pointer in R2 isn't map pointer`, `workqueue pointer in
    /// R1 map_uid=0 doesn't match map pointer in R2 map_uid=0`), and the
    /// kfunc initializes the workqueue.
    safe fn bpf_wq_init(wq: *mut u8, map: *const u8, flags: u32) -> i32;

    /// `int bpf_wq_set_callback(struct bpf_wq *wq, int (callback_fn)(void
    /// *map, int *key, void *value), unsigned int flags)`: the kernel takes
    /// `wq` as the start of a `struct bpf_wq` field of a map value (`R1
    /// doesn't point to a map value`, `off 1 doesn't point to 'struct
    /// bpf_wq' that is at 0`), and the kfunc arms `callback_fn`, which the
    /// kernel checks as a sleepable function.
    safe fn bpf_wq_set_callback(
        wq: *mut u8,
        callback_fn: extern "C" fn(*const u8, *mut i32, *mut u8) -> i32,
        flags: u32,
    ) -> i32;

    /// `int bpf_task_work_schedule_resume(struct task_struct *task, struct
    /// bpf_task_work *tw, void *map__map, bpf_task_work_callback_t
    /// callback)`: the kernel takes `tw` as the nonnull `struct
    /// bpf_task_work` field of a map value (`R2 doesn't point to a map
    /// value`, `Possibly NULL pointer passed to trusted R2`) and `map` as
    /// the nonnull map that holds it (`doesn't match map pointer in R3`,
    /// `Possibly NULL pointer passed to trusted R3`), and the kfunc runs
    /// `callback`, which the kernel checks as a sleepable function, when
    /// `task` returns to user space.
    safe fn bpf_task_work_schedule_resume(
        task: &TaskStruct,
        tw: *mut u8,
        map: *const u8,
        callback: extern "C" fn(*const u8, *mut u8, *mut u8) -> i32,
    ) -> i32;

    /// `void bpf_kfunc_common_test(void)`: the `bpf_testmod` kfunc of every
    /// program type, which does nothing.
    safe fn bpf_kfunc_common_test();

    /// `void bpf_kfunc_call_test_sleepable(void)`: the sleepable
    /// `bpf_testmod` kfunc, which does nothing.
    safe fn bpf_kfunc_call_test_sleepable();

    /// `void bpf_kfunc_st_ops_inc10(struct st_ops_args *args)`: the
    /// `bpf_testmod` kfunc adds 10 to `a`, the 8 bytes at 0 of `args`.
    safe fn bpf_kfunc_st_ops_inc10(args: *mut u8);

    /// `int bpf_kfunc_st_ops_test_prologue(struct st_ops_args *args)`: the
    /// `bpf_testmod` kfunc runs the `test_prologue` operator of the attached
    /// `struct bpf_testmod_st_ops` on `args` and answers its return value.
    safe fn bpf_kfunc_st_ops_test_prologue(args: *mut u8) -> i32;

    /// `int bpf_kfunc_st_ops_test_epilogue(struct st_ops_args *args)`: the
    /// `bpf_testmod` kfunc runs the `test_epilogue` operator on `args` and
    /// answers its return value.
    safe fn bpf_kfunc_st_ops_test_epilogue(args: *mut u8) -> i32;

    /// `int bpf_kfunc_st_ops_test_pro_epilogue(struct st_ops_args *args)`:
    /// the `bpf_testmod` kfunc runs the `test_pro_epilogue` operator on
    /// `args` and answers its return value.
    safe fn bpf_kfunc_st_ops_test_pro_epilogue(args: *mut u8) -> i32;

    /// `u64 bpf_ktime_get_ns(void)`: the helper answers the monotonic clock
    /// in nanoseconds, an unknown number.
    safe fn bpf_ktime_get_ns() -> u64;

    /// `long bpf_probe_read_kernel_str(void *dst, u32 size, const void
    /// *unsafe_ptr)`: the kernel takes `dst` as `size` bytes of writable
    /// memory, and the helper copies the string at `unsafe_ptr` into it,
    /// answering its length or a negative error.
    safe fn bpf_probe_read_kernel_str(
        dst: *mut u8,
        size: u32,
        unsafe_ptr: *const u8,
    ) -> i64;

    /// `void *bpf_per_cpu_ptr(const void *percpu_ptr, u32 cpu)`: the kernel
    /// takes `percpu_ptr` as a per-CPU pointer (`ARG_PTR_TO_PERCPU_BTF_ID`,
    /// a `__percpu` field or a `.percpu` global) and answers null or the
    /// copy of `cpu` (`RET_PTR_TO_MEM_OR_BTF_ID | PTR_MAYBE_NULL`), which the
    /// program reads after its null check.
    safe fn bpf_per_cpu_ptr(percpu_ptr: *const u8, cpu: u32) -> *mut u8;

    /// `void bpf_kfunc_trigger_ctx_check(void)`: the `bpf_testmod` kfunc,
    /// registered without `KF_SPINLOCK_SAFE`, which the kernel ends inside a
    /// region of `bpf_spin_lock` (`function calls are not allowed while
    /// holding a lock`).
    safe fn bpf_kfunc_trigger_ctx_check();

    /// `void bpf_testmod_test_mod_kfunc(int i)`: the `bpf_testmod` kfunc
    /// registered with `KF_SPINLOCK_SAFE`, which the kernel admits inside a
    /// region of `bpf_spin_lock`.
    safe fn bpf_testmod_test_mod_kfunc(i: i32);

    /// `int *bpf_kfunc_call_test_get_rdwr_mem(struct prog_test_ref_kfunc *p,
    /// const int rdwr_buf_size)`: the kfunc (`KF_RET_NULL`) takes `p` as the
    /// reference [`bpf_kfunc_call_test_acquire`] answers and `rdwr_buf_size`
    /// as a known constant (`is not a const`) of at most `U32_MAX`
    /// (`allocation size exceeds u32 max`), and answers null or writable
    /// memory of `rdwr_buf_size` bytes inside the object, which the release
    /// of `p` ends.
    safe fn bpf_kfunc_call_test_get_rdwr_mem(
        p: *mut u8,
        rdwr_buf_size: i32,
    ) -> *mut i32;

    /// `int *bpf_kfunc_call_test_get_rdonly_mem(struct prog_test_ref_kfunc
    /// *p, const int rdonly_buf_size)`: [`bpf_kfunc_call_test_get_rdwr_mem`]
    /// answering read-only memory (`R0 cannot write into rdonly_mem`).
    safe fn bpf_kfunc_call_test_get_rdonly_mem(
        p: *mut u8,
        rdonly_buf_size: i32,
    ) -> *mut i32;

    /// `int *bpf_kfunc_call_test_acq_rdonly_mem(struct prog_test_ref_kfunc
    /// *p, const int rdonly_buf_size)`: an acquiring kfunc (`KF_ACQUIRE |
    /// KF_RET_NULL`) whose answer is memory, which the kernel ends at the
    /// call (`acquire kernel function does not return PTR_TO_BTF_ID`).
    safe fn bpf_kfunc_call_test_acq_rdonly_mem(
        p: *mut u8,
        rdonly_buf_size: i32,
    ) -> *mut i32;

    /// `void bpf_kfunc_call_int_mem_release(int *p)`: the releasing kfunc
    /// (`KF_RELEASE`) of [`bpf_kfunc_call_test_acq_rdonly_mem`].
    safe fn bpf_kfunc_call_int_mem_release(p: *mut i32);

    /// `__u64 bpf_kfunc_call_test1(struct sock *sk, __u32 a, __u64 b, __u32
    /// c, __u64 d)`: the `bpf_testmod` kfunc takes `sk` as a socket and
    /// answers `a + b + c + d`.
    safe fn bpf_kfunc_call_test1(
        sk: *const u8,
        a: u32,
        b: u64,
        c: u32,
        d: u64,
    ) -> u64;

    /// `int bpf_kfunc_call_test2(struct sock *sk, __u32 a, __u32 b)`: the
    /// `bpf_testmod` kfunc takes `sk` as a socket and answers `a + b`.
    safe fn bpf_kfunc_call_test2(sk: *const u8, a: u32, b: u32) -> i32;

    /// `struct sock *bpf_kfunc_call_test3(struct sock *sk)`: the
    /// `bpf_testmod` kfunc takes `sk` as a socket and answers it as a
    /// non-null pointer to `struct sock`, whose loads the kernel translates
    /// to probe loads.
    safe fn bpf_kfunc_call_test3(sk: *const u8) -> *const u8;

    /// `int bpf_kfunc_call_test5(__u8 a, __u16 b, __u32 c)`: the
    /// `bpf_testmod` kfunc reads each argument per its BTF type and answers
    /// 0 where `a`, `b` and `c` match the bits the caller zero-extends.
    safe fn bpf_kfunc_call_test5(a: u8, b: u16, c: u32) -> i32;

    /// `void bpf_kfunc_call_test_pass1(struct prog_test_pass1 *p)`: the
    /// `bpf_testmod` kfunc takes `p` as the 16 bytes of `struct
    /// prog_test_pass1`.
    safe fn bpf_kfunc_call_test_pass1(p: *mut u8);

    /// `void bpf_kfunc_call_test_pass2(struct prog_test_pass2 *p)`: the
    /// `bpf_testmod` kfunc takes `p` as the 88 bytes of `struct
    /// prog_test_pass2`.
    safe fn bpf_kfunc_call_test_pass2(p: *mut u8);

    /// `void bpf_kfunc_call_test_mem_len_fail2(__u64 *mem, int len)`: the
    /// `bpf_testmod` kfunc takes `mem` as 8 bytes and `len` as a scalar, the
    /// parameter name carrying no `__sz`.
    safe fn bpf_kfunc_call_test_mem_len_fail2(mem: *mut u64, len: i32);

    /// `u32 bpf_kfunc_call_test_static_unused_arg(u32 arg, u32 unused)`: the
    /// `bpf_testmod` kfunc answers `arg`.
    safe fn bpf_kfunc_call_test_static_unused_arg(arg: u32, unused: u32)
    -> u32;

    /// `struct bpf_testmod_ctx *bpf_testmod_ctx_create(int *err)`: the
    /// kfunc (`KF_ACQUIRE | KF_RET_NULL`) writes 0 or an error number
    /// through `err` and answers null or a reference to a new `struct
    /// bpf_testmod_ctx`, which the program releases or moves into a kptr
    /// field.
    safe fn bpf_testmod_ctx_create(err: *mut i32) -> *mut u8;

    /// `void bpf_testmod_ctx_release(struct bpf_testmod_ctx *ctx)`: the
    /// releasing kfunc (`KF_RELEASE`) of [`bpf_testmod_ctx_create`].
    safe fn bpf_testmod_ctx_release(ctx: *mut u8);

    /// `void bpf_kfunc_call_test_destructive(void)`: the `bpf_testmod` kfunc
    /// registered with `KF_DESTRUCTIVE`, which the kernel admits for a
    /// loader holding `CAP_SYS_BOOT` alone (`destructive kfunc calls require
    /// CAP_SYS_BOOT capability`).
    safe fn bpf_kfunc_call_test_destructive();

    /// `void *bpf_cgrp_storage_get(struct bpf_map *map, struct cgroup
    /// *cgroup, void *value, u64 flags)`: the kernel takes `map` as a
    /// `BPF_MAP_TYPE_CGRP_STORAGE` map, `cgroup` as a trusted or RCU
    /// `struct cgroup` (`ARG_PTR_TO_BTF_ID_OR_NULL`, `R2 type=...
    /// expected=ptr_, trusted_ptr_, rcu_ptr_`) and `value` as null or the
    /// initial value, and answers null or the storage of the cgroup, created
    /// where `flags` holds `BPF_LOCAL_STORAGE_GET_F_CREATE` (1).
    safe fn bpf_cgrp_storage_get(
        map: *const u8,
        cgroup: *mut u8,
        value: *mut u8,
        flags: u64,
    ) -> *mut u8;

    /// `long bpf_cgrp_storage_delete(struct bpf_map *map, struct cgroup
    /// *cgroup)`: the kernel takes `map` as a cgroup storage map and `cgroup`
    /// as a `struct cgroup` pointer (`ARG_PTR_TO_BTF_ID_OR_NULL`), and
    /// deletes the storage of the cgroup, answering 0 or `-ENOENT`.
    safe fn bpf_cgrp_storage_delete(map: *const u8, cgroup: *mut u8) -> i64;

    /// `struct cgroup *bpf_task_get_cgroup1(struct task_struct *task, int
    /// hierarchy_id)`: the kfunc (`KF_ACQUIRE | KF_RET_NULL | KF_RCU`)
    /// answers null or a reference to the cgroup of `task` in the cgroup v1
    /// hierarchy `hierarchy_id`, which the program releases through
    /// [`bpf_cgroup_release`].
    safe fn bpf_task_get_cgroup1(
        task: &TaskStruct,
        hierarchy_id: i32,
    ) -> *mut u8;

    /// `long bpf_clone_redirect(struct sk_buff *skb, u32 ifindex, u64
    /// flags)`: the kernel takes `skb` as the context (`ARG_PTR_TO_CTX`),
    /// redirects a clone of the packet to `ifindex` (ingress for
    /// `BPF_F_INGRESS`) and ends every packet pointer of the program
    /// (`bpf_helper_changes_pkt_data`).
    safe fn bpf_clone_redirect(skb: *const u8, ifindex: u32, flags: u64)
    -> i64;

    /// `long bpf_skb_adjust_room(struct sk_buff *skb, s32 len_diff, u32 mode,
    /// u64 flags)`: the kernel takes `skb` as the context, grows or shrinks
    /// the room at the layer `mode` names by `len_diff` bytes and ends every
    /// packet pointer of the program.
    safe fn bpf_skb_adjust_room(
        skb: *const u8,
        len_diff: i32,
        mode: u32,
        flags: u64,
    ) -> i64;

    /// `u64 bpf_get_func_arg_cnt(void *ctx)`: the kernel takes `ctx` as the
    /// context of a tracing program and answers the count of arguments of
    /// the traced function, an inline load of the trampoline frame.
    safe fn bpf_get_func_arg_cnt(ctx: *const u8) -> u64;

    /// `long bpf_get_func_arg(void *ctx, u32 n, u64 *value)`: the kernel
    /// takes `ctx` as the context of a tracing program and `value` as 8
    /// writable aligned bytes (`ARG_PTR_TO_FIXED_SIZE_MEM | MEM_UNINIT |
    /// MEM_WRITE | MEM_ALIGNED`), writes the argument `n` into it and answers
    /// 0, or `-EINVAL` for `n` at or past the count of arguments.
    safe fn bpf_get_func_arg(ctx: *const u8, n: u32, value: *mut u64) -> i64;

    /// `long bpf_get_func_ret(void *ctx, u64 *value)`: the kernel takes
    /// `ctx` and `value` the way [`bpf_get_func_arg`] takes them, writes the
    /// return value of the traced function into `value` and answers 0, or
    /// `-EOPNOTSUPP` (-95) in an `fentry` program.
    safe fn bpf_get_func_ret(ctx: *const u8, value: *mut u64) -> i64;

    /// `u64 bpf_get_func_ip(void *ctx)`: the kernel takes `ctx` as the
    /// context of a tracing, `kprobe` or `uprobe` program and answers the
    /// address of the traced function.
    safe fn bpf_get_func_ip(ctx: *const u8) -> u64;

    /// `u64 bpf_get_current_cgroup_id(void)`: the kernel answers the id of
    /// the cgroup v2 of the running task.
    safe fn bpf_get_current_cgroup_id() -> u64;

    /// `u64 bpf_ktime_get_tai_ns(void)`: the kernel answers the TAI clock in
    /// nanoseconds.
    safe fn bpf_ktime_get_tai_ns() -> u64;

    /// `long bpf_redirect_map(struct bpf_map *map, u64 key, u64 flags)`: the
    /// kernel takes `map` as a device, CPU, socket or redirect map
    /// (`ARG_CONST_MAP_PTR`) and answers the action of the redirect,
    /// `XDP_REDIRECT` or the action the low bits of `flags` name.
    safe fn bpf_redirect_map(map: *const u8, key: u64, flags: u64) -> i64;

    /// `long bpf_override_return(struct pt_regs *regs, u64 rc)`: the kernel
    /// takes `regs` as the context of a `kprobe` program on a function that
    /// admits error injection and makes the probed function return `rc`.
    safe fn bpf_override_return(regs: *const u8, rc: u64) -> i64;

    /// `u64 bpf_get_attach_cookie(void *ctx)`: the kernel takes `ctx` as the
    /// context of a tracing, `kprobe`, `uprobe`, tracepoint, `perf_event` or
    /// `lsm` program and answers the cookie its link carries.
    safe fn bpf_get_attach_cookie(ctx: *const u8) -> u64;

    /// `__u64 *bpf_session_cookie(void *ctx)`: the kfunc answers the non-null
    /// address of the 8-byte cookie the entry and the return of one
    /// `fsession` or session `kprobe` call share.
    safe fn bpf_session_cookie(ctx: *const u8) -> *mut u64;

    /// `bool bpf_session_is_return(void *ctx)`: the kfunc answers whether an
    /// `fsession` or session `kprobe` program runs at the return of the
    /// traced function.
    safe fn bpf_session_is_return(ctx: *const u8) -> bool;

    /// `u64 bpf_xdp_get_buff_len(struct xdp_buff *xdp_md)`: the kernel takes
    /// `xdp_md` as the context and answers the length of the packet with
    /// its fragments.
    safe fn bpf_xdp_get_buff_len(xdp_md: *const u8) -> u64;

    /// `long bpf_xdp_adjust_tail(struct xdp_buff *xdp_md, int delta)`: the
    /// kernel takes `xdp_md` as the unmoved context, moves `data_end` by
    /// `delta` and ends every packet pointer the program holds.
    safe fn bpf_xdp_adjust_tail(xdp_md: *const u8, delta: i32) -> i64;

    /// `long bpf_xdp_load_bytes(struct xdp_buff *xdp_md, u32 offset, void
    /// *buf, u32 len)`: the kernel takes `xdp_md` as the unmoved context and
    /// `buf` as writable memory of `len` bytes (`ARG_PTR_TO_UNINIT_MEM`,
    /// `ARG_CONST_SIZE`), and copies the packet bytes at `offset` into it.
    safe fn bpf_xdp_load_bytes(
        xdp_md: *const u8,
        offset: u32,
        buf: *mut u8,
        len: u32,
    ) -> i64;

    /// `long bpf_map_push_elem(struct bpf_map *map, const void *value, u64
    /// flags)`: the kernel takes `map` as a queue, stack or bloom filter map
    /// (`ARG_CONST_MAP_PTR`), `value` as readable memory of the value size of
    /// the map (`ARG_PTR_TO_MAP_VALUE`) and `flags` as any value, and pushes
    /// the value.
    safe fn bpf_map_push_elem(
        map: *const u8,
        value: *const u8,
        flags: u64,
    ) -> i64;

    /// `long bpf_map_pop_elem(struct bpf_map *map, void *value)`: the kernel
    /// takes `map` as a queue or stack map and `value` as writable memory of
    /// the value size of the map (`ARG_PTR_TO_MAP_VALUE | MEM_UNINIT |
    /// MEM_WRITE`), and moves the head element into it.
    safe fn bpf_map_pop_elem(map: *const u8, value: *mut u8) -> i64;

    /// `long bpf_map_peek_elem(struct bpf_map *map, void *value)`: the kernel
    /// takes `map` and `value` the way [`bpf_map_pop_elem`] takes them, and
    /// copies the head element into `value`, or for a bloom filter map
    /// answers 0 where the filter may hold the value `value` points to.
    safe fn bpf_map_peek_elem(map: *const u8, value: *mut u8) -> i64;

    /// `long bpf_perf_event_read_value(struct bpf_map *map, u64 flags, struct
    /// bpf_perf_event_value *buf, u32 buf_size)`: the kernel takes `map` as a
    /// perf event array map, `flags` as any value, `buf` as writable memory
    /// of `buf_size` bytes (`ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`), and
    /// writes the 24 bytes of the counter at the index `flags` names.
    safe fn bpf_perf_event_read_value(
        map: *const u8,
        flags: u64,
        buf: *mut u8,
        buf_size: u32,
    ) -> i64;

    /// `s64 bpf_map_sum_elem_count(const struct bpf_map *map)`: the kfunc of
    /// every program type takes `map` as a pointer to a map (a map pointer
    /// or the trusted `map` of an `iter/bpf_map` context) and answers the
    /// sum of its per-CPU element counters, 0 for a map that keeps none.
    safe fn bpf_map_sum_elem_count(map: *const u8) -> i64;

    /// `long bpf_trace_vprintk(const char *fmt, u32 fmt_size, const void
    /// *data, u32 data_len)`: the kernel takes `fmt` as readable memory of
    /// `fmt_size` bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE`) and
    /// `data` as null or readable memory of `data_len` bytes, 0 and above,
    /// and prints the format over the `u64` arguments of `data` to the trace
    /// pipe, answering an error where the format and the arguments disagree.
    safe fn bpf_trace_vprintk(
        fmt: *const u8,
        fmt_size: u32,
        data: *const u64,
        data_len: u32,
    ) -> i64;

    /// `long bpf_get_stackid(void *ctx, struct bpf_map *map, u64 flags)`:
    /// the kernel takes `ctx` as the unmoved context (`ARG_PTR_TO_CTX`),
    /// `map` as a stack trace map and `flags` as any value, and answers the
    /// index of the stack the map stores, or an error.
    safe fn bpf_get_stackid(ctx: *const u8, map: *const u8, flags: u64) -> i64;

    /// `long bpf_probe_read_user_str(void *dst, u32 size, const void
    /// *unsafe_ptr)`: the kernel takes `dst` as writable memory of `size`
    /// bytes (`ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE_OR_ZERO`) and
    /// `unsafe_ptr` as any value, copies the user string at `unsafe_ptr`
    /// into `dst` and answers its length with the zero byte, at most `size`,
    /// or an error.
    safe fn bpf_probe_read_user_str(
        dst: *mut u8,
        size: u32,
        unsafe_ptr: *const u8,
    ) -> i64;

    /// `long bpf_probe_write_user(void *dst, const void *src, u32 len)`: the
    /// kernel takes `dst` as any value, `src` as readable memory of `len`
    /// bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE`), and copies
    /// `src` to the user address `dst`.
    safe fn bpf_probe_write_user(dst: *mut u8, src: *const u8, len: u32)
    -> i64;

    /// `long bpf_read_branch_records(struct bpf_perf_event_data *ctx, void
    /// *buf, u32 size, u64 flags)`: the kernel takes `ctx` as the unmoved
    /// context of a `perf_event` program, `buf` as null or writable memory of
    /// `size` bytes (`ARG_PTR_TO_MEM_OR_NULL | MEM_WRITE`,
    /// `ARG_MEM_SIZE_OR_ZERO`) and `flags` as any value, and copies the
    /// branch records of the event into `buf`, or answers their size under
    /// `BPF_F_GET_BRANCH_RECORDS_SIZE`.
    safe fn bpf_read_branch_records(
        ctx: *const u8,
        buf: *mut u8,
        size: u32,
        flags: u64,
    ) -> i64;

    /// `long bpf_get_branch_snapshot(void *entries, u32 size, u64 flags)`:
    /// the kernel takes `entries` as writable memory of `size` bytes
    /// (`ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE_OR_ZERO`) and copies the last
    /// branch records of the CPU into it, answering the bytes it writes.
    safe fn bpf_get_branch_snapshot(
        entries: *mut u8,
        size: u32,
        flags: u64,
    ) -> i64;

    /// `long bpf_get_ns_current_pid_tgid(u64 dev, u64 ino, struct
    /// bpf_pidns_info *nsdata, u32 size)`: the kernel takes `dev` and `ino`
    /// as any values and `nsdata` as writable memory of `size` bytes
    /// (`ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`), and writes the `pid` and
    /// `tgid` of the current task in the namespace `dev` and `ino` name.
    safe fn bpf_get_ns_current_pid_tgid(
        dev: u64,
        ino: u64,
        nsdata: *mut u8,
        size: u32,
    ) -> i64;

    /// `long bpf_task_pt_regs(struct task_struct *task)`: the kernel takes
    /// `task` as a pointer to a task (`ARG_PTR_TO_BTF_ID`) and answers its
    /// `struct pt_regs` as a BTF pointer, whose loads the kernel translates
    /// to probe loads.
    safe fn bpf_task_pt_regs(task: &TaskStruct) -> *const u8;

    /// `long bpf_send_signal(u32 sig)`: the kernel takes `sig` as any value
    /// and sends the signal to the process of the current task.
    safe fn bpf_send_signal(sig: u32) -> i64;

    /// `long bpf_send_signal_thread(u32 sig)`: the kernel takes `sig` as any
    /// value and sends the signal to the current thread.
    safe fn bpf_send_signal_thread(sig: u32) -> i64;

    /// `int bpf_send_signal_task(struct task_struct *task, int sig, enum
    /// pid_type type, u64 value)`: the kfunc takes `task` as a trusted task
    /// and sends the signal with `value` to the thread or the process of
    /// `task` that `type` names.
    safe fn bpf_send_signal_task(
        task: *mut TaskStruct,
        sig: i32,
        r#type: u32,
        value: u64,
    ) -> i32;

    /// `long bpf_probe_read(void *dst, u32 size, const void *unsafe_ptr)`:
    /// the helper the x86-64 kernel keeps for tracing programs, taking `dst`,
    /// `size` and `unsafe_ptr` the way [`bpf_probe_read_kernel`] takes them
    /// and copying user or kernel memory at `unsafe_ptr` into `dst`.
    safe fn bpf_probe_read(
        dst: *mut u8,
        size: u32,
        unsafe_ptr: *const u8,
    ) -> i64;

    /// `long bpf_probe_read_str(void *dst, u32 size, const void
    /// *unsafe_ptr)`: the string form of [`bpf_probe_read`], taking its
    /// arguments the way [`bpf_probe_read_user_str`] takes them.
    safe fn bpf_probe_read_str(
        dst: *mut u8,
        size: u32,
        unsafe_ptr: *const u8,
    ) -> i64;

    /// `int bpf_copy_from_user_task_str(void *dst, u32 dst__sz, const void
    /// __user *unsafe_ptr__ign, struct task_struct *tsk, u64 flags)`: the
    /// kfunc (`KF_SLEEPABLE`) takes `dst` as writable memory of `dst__sz`
    /// bytes and `tsk` as a trusted task, and copies the user string of
    /// `tsk` at `unsafe_ptr` into `dst`.
    safe fn bpf_copy_from_user_task_str(
        dst: *mut u8,
        dst_sz: u32,
        unsafe_ptr: *const u8,
        tsk: &TaskStruct,
        flags: u64,
    ) -> i32;

    /// `u64 bpf_ringbuf_query(void *ringbuf, u64 flags)`: the kernel takes
    /// `ringbuf` as a ring buffer map and `flags` as any value, and answers
    /// the property `flags` names (`BPF_RB_AVAIL_DATA` 0, `BPF_RB_RING_SIZE`
    /// 1, `BPF_RB_CONS_POS` 2, `BPF_RB_PROD_POS` 3, `BPF_RB_OVERWRITE_POS`
    /// 4).
    safe fn bpf_ringbuf_query(ringbuf: *const u8, flags: u64) -> u64;

    /// `long bpf_redirect(u32 ifindex, u64 flags)`: the kernel takes
    /// `ifindex` and `flags` as any values and answers the action that
    /// redirects the packet to the device `ifindex` names (`TC_ACT_REDIRECT`
    /// or `XDP_REDIRECT`), or the action that drops it for flags it leaves
    /// out.
    safe fn bpf_redirect(ifindex: u32, flags: u64) -> i64;

    /// `long bpf_sk_redirect_map(struct sk_buff *skb, struct bpf_map *map,
    /// u32 key, u64 flags)`: the kernel takes `skb` as the unmoved context of
    /// an `sk_skb` program, `map` as a socket map and `key` and `flags` as
    /// any values, and answers `SK_PASS` where it redirects the packet to the
    /// socket at `key`, `SK_DROP` otherwise.
    safe fn bpf_sk_redirect_map(
        skb: *const u8,
        map: *const u8,
        key: u32,
        flags: u64,
    ) -> i64;

    /// `long bpf_sk_redirect_hash(struct sk_buff *skb, struct bpf_map *map,
    /// void *key, u64 flags)`: the form of [`bpf_sk_redirect_map`] on a
    /// socket hash, taking `key` as readable memory of the key size of the
    /// map (`ARG_PTR_TO_MAP_KEY`).
    safe fn bpf_sk_redirect_hash(
        skb: *const u8,
        map: *const u8,
        key: *const u8,
        flags: u64,
    ) -> i64;

    /// `long bpf_msg_redirect_map(struct sk_msg_buff *msg, struct bpf_map
    /// *map, u32 key, u64 flags)`: the form of [`bpf_sk_redirect_map`] on
    /// the unmoved context of an `sk_msg` program.
    safe fn bpf_msg_redirect_map(
        msg: *const u8,
        map: *const u8,
        key: u32,
        flags: u64,
    ) -> i64;

    /// `long bpf_msg_redirect_hash(struct sk_msg_buff *msg, struct bpf_map
    /// *map, void *key, u64 flags)`: the form of [`bpf_sk_redirect_hash`] on
    /// the unmoved context of an `sk_msg` program.
    safe fn bpf_msg_redirect_hash(
        msg: *const u8,
        map: *const u8,
        key: *const u8,
        flags: u64,
    ) -> i64;

    /// `long bpf_msg_apply_bytes(struct sk_msg_buff *msg, u32 bytes)`: the
    /// kernel takes `msg` as the unmoved context of an `sk_msg` program and
    /// `bytes` as any value, and applies the verdict to the next `bytes`.
    safe fn bpf_msg_apply_bytes(msg: *const u8, bytes: u32) -> i64;

    /// `long bpf_msg_cork_bytes(struct sk_msg_buff *msg, u32 bytes)`: the
    /// kernel takes `msg` and `bytes` the way [`bpf_msg_apply_bytes`] takes
    /// them, and holds the verdict until `bytes` arrive.
    safe fn bpf_msg_cork_bytes(msg: *const u8, bytes: u32) -> i64;

    /// `long bpf_msg_pull_data(struct sk_msg_buff *msg, u32 start, u32 end,
    /// u64 flags)`: the kernel takes `msg` as the unmoved context of an
    /// `sk_msg` program and the rest as any values, makes the bytes from
    /// `start` to `end` linear and ends every packet pointer the program
    /// holds.
    safe fn bpf_msg_pull_data(
        msg: *const u8,
        start: u32,
        end: u32,
        flags: u64,
    ) -> i64;

    /// `long bpf_msg_push_data(struct sk_msg_buff *msg, u32 start, u32 len,
    /// u64 flags)`: the kernel takes its arguments the way
    /// [`bpf_msg_pull_data`] takes them, inserts `len` bytes at `start` and
    /// ends every packet pointer the program holds.
    safe fn bpf_msg_push_data(
        msg: *const u8,
        start: u32,
        len: u32,
        flags: u64,
    ) -> i64;

    /// `long bpf_msg_pop_data(struct sk_msg_buff *msg, u32 start, u32 len,
    /// u64 flags)`: the kernel takes its arguments the way
    /// [`bpf_msg_pull_data`] takes them, removes `len` bytes at `start` and
    /// ends every packet pointer the program holds.
    safe fn bpf_msg_pop_data(
        msg: *const u8,
        start: u32,
        len: u32,
        flags: u64,
    ) -> i64;

    /// `long bpf_skb_change_tail(struct sk_buff *skb, u32 len, u64 flags)`:
    /// the kernel takes `skb` as the unmoved context and `len` and `flags`
    /// as any values, trims or grows the packet to `len` bytes and ends
    /// every packet pointer the program holds.
    safe fn bpf_skb_change_tail(skb: *const u8, len: u32, flags: u64) -> i64;

    /// `long bpf_sk_storage_delete(struct bpf_map *map, void *sk)`: the
    /// kernel takes `map` as a socket storage map and `sk` as a socket
    /// (`ARG_PTR_TO_BTF_ID_SOCK_COMMON`), and deletes the storage of `sk`.
    safe fn bpf_sk_storage_delete(map: *const u8, sk: *const u8) -> i64;

    /// `long bpf_setsockopt(void *bpf_socket, int level, int optname, void
    /// *optval, int optlen)`: the kernel takes `bpf_socket` as the unmoved
    /// context (`ARG_PTR_TO_CTX`) of a program type and attach type that
    /// admit the helper, `optval` as readable memory of `optlen` bytes
    /// (`ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_CONST_SIZE`), and sets the
    /// option on the socket of the context.
    safe fn bpf_setsockopt(
        bpf_socket: *const u8,
        level: i32,
        optname: i32,
        optval: *const u8,
        optlen: i32,
    ) -> i64;

    /// `long bpf_bind(struct bpf_sock_addr *ctx, struct sockaddr *addr, int
    /// addr_len)`: the helper of the `cgroup/connect4` and `cgroup/connect6`
    /// programs alone; the kernel takes `ctx` as the unmoved context and
    /// `addr` as readable memory of `addr_len` bytes (`ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_CONST_SIZE`), and binds the socket to `addr`.
    safe fn bpf_bind(ctx: *const u8, addr: *const u8, addr_len: i32) -> i64;

    /// `struct bpf_sock *bpf_sk_lookup_udp(void *ctx, struct bpf_sock_tuple
    /// *tuple, u32 tuple_size, u64 netns, u64 flags)`: the kernel takes its
    /// arguments the way [`bpf_sk_lookup_tcp`] takes them and answers null
    /// or a full UDP socket the program holds a reference to, which the
    /// program releases through [`bpf_sk_release`] on every path.
    safe fn bpf_sk_lookup_udp(
        ctx: *const u8,
        tuple: *const u8,
        tuple_size: u32,
        netns: u64,
        flags: u64,
    ) -> *const u8;

    /// `int bpf_sock_addr_set_sun_path(struct bpf_sock_addr_kern *sa_kern,
    /// const u8 *sun_path, u32 sun_path__sz)`: the kfunc of the
    /// `cgroup/*_unix` programs takes `sa_kern` as the trusted pointer
    /// [`bpf_cast_to_kern_ctx`] answers and `sun_path` as readable memory of
    /// `sun_path__sz` bytes, and writes the path into the address of the
    /// socket call (`struct bpf_sock_addr_kern`: `uaddr` 8, `uaddrlen` 32).
    safe fn bpf_sock_addr_set_sun_path(
        sa_kern: *const u8,
        sun_path: *const u8,
        sun_path_sz: u32,
    ) -> i32;

    /// `int bpf_kfunc_init_sock(struct init_sock_args *args)`: the
    /// `bpf_testmod` kfunc of the `syscall` programs takes `args` as
    /// readable memory of `struct init_sock_args` (8 bytes: `af`, `type`)
    /// and opens the kernel socket the `bpf_kfunc_call_kernel_*` kfuncs use.
    safe fn bpf_kfunc_init_sock(args: *mut u8) -> i32;

    /// `void bpf_kfunc_close_sock(void)`: the `bpf_testmod` kfunc closes the
    /// kernel socket [`bpf_kfunc_init_sock`] opens.
    safe fn bpf_kfunc_close_sock();

    /// `int bpf_kfunc_call_kernel_connect(struct addr_args *args)`: the
    /// `bpf_testmod` kfunc takes `args` as memory of `struct addr_args` (132
    /// bytes: `addr` 0, the 128 bytes of a `struct __kernel_sockaddr_storage`,
    /// and `addrlen` 128) and connects the kernel socket to `addr`.
    safe fn bpf_kfunc_call_kernel_connect(args: *mut u8) -> i32;

    /// `int bpf_kfunc_call_kernel_bind(struct addr_args *args)`: the kfunc
    /// takes `args` the way [`bpf_kfunc_call_kernel_connect`] takes it and
    /// binds the kernel socket to `addr`.
    safe fn bpf_kfunc_call_kernel_bind(args: *mut u8) -> i32;

    /// `int bpf_kfunc_call_kernel_listen(void)`: the kfunc puts the kernel
    /// socket into the listening state.
    safe fn bpf_kfunc_call_kernel_listen() -> i32;

    /// `int bpf_kfunc_call_kernel_sendmsg(struct sendmsg_args *args)`: the
    /// kfunc takes `args` as memory of `struct sendmsg_args` (148 bytes:
    /// `addr` 0, `msg` 132, `msglen` 144) and sends `msg` through
    /// `kernel_sendmsg`.
    safe fn bpf_kfunc_call_kernel_sendmsg(args: *mut u8) -> i32;

    /// `int bpf_kfunc_call_sock_sendmsg(struct sendmsg_args *args)`: the kfunc
    /// takes `args` the way [`bpf_kfunc_call_kernel_sendmsg`] takes it and
    /// sends `msg` through `sock_sendmsg`.
    safe fn bpf_kfunc_call_sock_sendmsg(args: *mut u8) -> i32;

    /// `int bpf_kfunc_call_kernel_getsockname(struct addr_args *args)`: the
    /// kfunc takes `args` the way [`bpf_kfunc_call_kernel_connect`] takes it
    /// and writes the local address of the kernel socket into it.
    safe fn bpf_kfunc_call_kernel_getsockname(args: *mut u8) -> i32;

    /// `int bpf_kfunc_call_kernel_getpeername(struct addr_args *args)`: the
    /// kfunc takes `args` the way [`bpf_kfunc_call_kernel_connect`] takes it
    /// and writes the peer address of the kernel socket into it.
    safe fn bpf_kfunc_call_kernel_getpeername(args: *mut u8) -> i32;

    /// `long bpf_sock_ops_cb_flags_set(struct bpf_sock_ops *bpf_sock, int
    /// argval)`: the kernel takes `bpf_sock` as the unmoved context of a
    /// `sockops` program and `argval` as any value, sets the callback flags
    /// of the socket and answers the flags it leaves unset.
    safe fn bpf_sock_ops_cb_flags_set(bpf_sock: *const u8, argval: i32) -> i64;

    /// `long bpf_load_hdr_opt(struct bpf_sock_ops *skops, void *searchby_res,
    /// u32 len, u64 flags)`: the kernel takes `skops` as the unmoved context
    /// of a `sockops` program (`ARG_PTR_TO_CTX`), `searchby_res` as writable
    /// memory of `len` bytes (`ARG_PTR_TO_MEM | MEM_WRITE`, `ARG_MEM_SIZE`)
    /// whose first bytes name the option to search, and `flags` as any value,
    /// and copies the option it finds into `searchby_res`, answering its
    /// length or a negative error.
    safe fn bpf_load_hdr_opt(
        skops: *const u8,
        searchby_res: *mut u8,
        len: u32,
        flags: u64,
    ) -> i64;

    /// `long bpf_store_hdr_opt(struct bpf_sock_ops *skops, const void *from,
    /// u32 len, u64 flags)`: the kernel takes `skops` as the unmoved context,
    /// `from` as readable memory of `len` bytes (`ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE`) and `flags` as any value, and writes the
    /// option into the space the program reserved in the TCP header.
    safe fn bpf_store_hdr_opt(
        skops: *const u8,
        from: *const u8,
        len: u32,
        flags: u64,
    ) -> i64;

    /// `long bpf_reserve_hdr_opt(struct bpf_sock_ops *skops, u32 len, u64
    /// flags)`: the kernel takes `skops` as the unmoved context and `len` and
    /// `flags` as any values, and reserves `len` bytes of option space in the
    /// TCP header.
    safe fn bpf_reserve_hdr_opt(skops: *const u8, len: u32, flags: u64) -> i64;

    /// `int bpf_sock_ops_enable_tx_tstamp(struct bpf_sock_ops_kern *skops,
    /// u64 flags)`: the kfunc of the `sockops` programs takes `skops` as the
    /// trusted kernel context `bpf_cast_to_kern_ctx` answers and `flags` as
    /// any value, and turns on the transmit timestamp of the packet of a
    /// `BPF_SOCK_OPS_TSTAMP_SENDMSG_CB` callback.
    safe fn bpf_sock_ops_enable_tx_tstamp(skops: *const u8, flags: u64) -> i32;

    /// `int bpf_sk_assign_tcp_reqsk(struct __sk_buff *s, struct sock *sk,
    /// struct bpf_tcp_req_attrs *attrs, int attrs__sz)`: the kfunc of the
    /// `tc` programs takes `s` as the unmoved context, `sk` as a listening
    /// socket (`bpf_skc_to_tcp_sock`), `attrs` as memory of `attrs__sz`
    /// bytes, and assigns a request socket of those attributes to the
    /// packet, answering 0 or a negative error (`-EINVAL` where `attrs__sz`
    /// differs from the 20 bytes of `struct bpf_tcp_req_attrs`).
    safe fn bpf_sk_assign_tcp_reqsk(
        s: *const u8,
        sk: *const u8,
        attrs: *mut u8,
        attrs_sz: i32,
    ) -> i32;

    /// `long bpf_get_retval(void)`: the helper of the cgroup hooks whose
    /// attach type admits it (`cgroup_current_func_proto`), answering the
    /// value the hook returns to the caller of the socket call.
    safe fn bpf_get_retval() -> i32;

    /// `long bpf_sk_assign(void *ctx, struct bpf_sock *sk, u64 flags)`: in an
    /// `sk_lookup` program the kernel takes `ctx` as the unmoved context, `sk`
    /// as null or a full socket (`ARG_PTR_TO_SOCKET_OR_NULL`) and `flags` as
    /// any value, and selects `sk` for the lookup, which `ctx->sk` then
    /// answers (`BPF_SK_LOOKUP_F_REPLACE` 1, `BPF_SK_LOOKUP_F_NO_REUSEPORT`
    /// 2); in a `tc` program it takes `sk` as a non-null socket
    /// (`ARG_PTR_TO_BTF_ID_SOCK_COMMON`) and assigns it to the packet.
    safe fn bpf_sk_assign(ctx: *const u8, sk: *const u8, flags: u64) -> i64;

    /// `u64 bpf_skb_cgroup_id(struct sk_buff *skb)`: the kernel takes `skb`
    /// as the unmoved context and answers the cgroup id of its socket.
    safe fn bpf_skb_cgroup_id(skb: *const u8) -> u64;

    /// `u64 bpf_skb_ancestor_cgroup_id(struct sk_buff *skb, int
    /// ancestor_level)`: the kernel takes `skb` as the unmoved context and
    /// answers the id of the ancestor cgroup at `ancestor_level`.
    safe fn bpf_skb_ancestor_cgroup_id(
        skb: *const u8,
        ancestor_level: i32,
    ) -> u64;

    /// `u64 bpf_sk_cgroup_id(void *sk)`: the kernel takes `sk` as a non-null
    /// socket (`ARG_PTR_TO_BTF_ID_SOCK_COMMON`) and answers its cgroup id.
    safe fn bpf_sk_cgroup_id(sk: *const u8) -> u64;

    /// `u64 bpf_sk_ancestor_cgroup_id(void *sk, int ancestor_level)`: the
    /// kernel takes `sk` as [`bpf_sk_cgroup_id`] takes it and answers the id
    /// of the ancestor cgroup at `ancestor_level`.
    safe fn bpf_sk_ancestor_cgroup_id(
        sk: *const u8,
        ancestor_level: i32,
    ) -> u64;

    /// `long bpf_skb_change_proto(struct sk_buff *skb, __be16 proto, u64
    /// flags)`: the kernel takes `skb` as the unmoved context and the rest
    /// as any values, changes the protocol of the packet and ends every
    /// packet pointer the program holds, in a local function as in its
    /// callers.
    safe fn bpf_skb_change_proto(skb: *const u8, proto: u16, flags: u64)
    -> i64;

    /// `long bpf_redirect_peer(u32 ifindex, u64 flags)`: the `tc` helper
    /// takes any values and redirects the packet to the peer of `ifindex`.
    safe fn bpf_redirect_peer(ifindex: u32, flags: u64) -> i64;

    /// `long bpf_xdp_output(void *ctx, struct bpf_map *map, u64 flags, void
    /// *data, u64 size)`: the tracing helper takes `ctx` as a `struct
    /// xdp_buff` pointer (`ARG_PTR_TO_BTF_ID`), `map` as a perf event array
    /// and `data` as readable memory of `size` bytes, and outputs the bytes
    /// with the low 32 bits of `flags` the CPU and the high 32 bits the
    /// length of the packet appended.
    safe fn bpf_xdp_output(
        ctx: *const u8,
        map: *const u8,
        flags: u64,
        data: *const u8,
        size: u64,
    ) -> i64;

    /// `int bpf_xdp_metadata_rx_hash(const struct xdp_md *ctx, u32 *hash,
    /// enum xdp_rss_hash_type *rss_type)`: the XDP metadata kfunc takes `ctx`
    /// as the unmoved context and `hash` and `rss_type` as 4 writable bytes
    /// each, and writes the receive hash of the packet.
    safe fn bpf_xdp_metadata_rx_hash(
        ctx: *const u8,
        hash: *mut u32,
        rss_type: *mut u32,
    ) -> i32;

    /// `int bpf_skb_set_xfrm_info(struct __sk_buff *skb_ctx, const struct
    /// bpf_xfrm_info *from)`: the `tc` kfunc takes `skb_ctx` as the unmoved
    /// context and `from` as 8 readable bytes (`if_id` 0, `link` 4).
    safe fn bpf_skb_set_xfrm_info(skb_ctx: *const u8, from: *const u8) -> i32;

    /// `int bpf_skb_get_xfrm_info(struct __sk_buff *skb_ctx, struct
    /// bpf_xfrm_info *to)`: the `tc` kfunc takes `skb_ctx` as the unmoved
    /// context and `to` as 8 writable bytes.
    safe fn bpf_skb_get_xfrm_info(skb_ctx: *const u8, to: *mut u8) -> i32;

    /// `long bpf_skb_ecn_set_ce(struct sk_buff *skb)`: the kernel takes `skb`
    /// as the unmoved context and sets the congestion mark of the packet.
    safe fn bpf_skb_ecn_set_ce(skb: *const u8) -> i64;

    /// `long bpf_skb_change_type(struct sk_buff *skb, u32 type)`: the kernel
    /// takes `skb` as the unmoved context and `type` as any value, and sets
    /// the packet type of the packet.
    safe fn bpf_skb_change_type(skb: *const u8, ty: u32) -> i64;

    /// `struct flow_offload_tuple_rhash *bpf_xdp_flow_lookup(struct xdp_md
    /// *ctx, struct bpf_fib_lookup *fib_tuple, struct bpf_flowtable_opts
    /// *opts, u32 opts_len)`: the XDP kfunc takes `ctx` as the unmoved
    /// context, `fib_tuple` as the 64 bytes of `struct bpf_fib_lookup` and
    /// `opts` as `opts_len` writable bytes (`error` 0), and answers null or
    /// the flowtable entry of the tuple.
    safe fn bpf_xdp_flow_lookup(
        ctx: *const u8,
        fib_tuple: *mut u8,
        opts: *mut u8,
        opts_len: u32,
    ) -> *const u8;

    /// `long bpf_redirect_neigh(u32 ifindex, struct bpf_redir_neigh *params,
    /// int plen, u64 flags)`: the `tc` helper takes `params` as null or
    /// readable memory of `plen` bytes (`ARG_PTR_TO_MEM_OR_NULL | MEM_RDONLY`,
    /// `ARG_CONST_SIZE_OR_ZERO`) and redirects the packet through the
    /// neighbour of `ifindex`.
    safe fn bpf_redirect_neigh(
        ifindex: u32,
        params: *const u8,
        plen: i32,
        flags: u64,
    ) -> i64;

    /// `int bpf_icmp_send(struct __sk_buff *skb_ctx, int type, int code)`:
    /// the kfunc of the `cgroup_skb` programs takes `skb_ctx` as the unmoved
    /// context and sends the ICMP error `type`/`code` for the packet.
    safe fn bpf_icmp_send(skb_ctx: *const u8, ty: i32, code: i32) -> i32;

    /// `int bpf_xdp_metadata_rx_timestamp(const struct xdp_md *ctx, __u64
    /// *timestamp)`: the XDP metadata kfunc takes `ctx` as the unmoved
    /// context and `timestamp` as 8 writable bytes, and writes the receive
    /// timestamp of the packet.
    safe fn bpf_xdp_metadata_rx_timestamp(
        ctx: *const u8,
        timestamp: *mut u64,
    ) -> i32;

    /// `int bpf_xdp_metadata_rx_vlan_tag(const struct xdp_md *ctx, __be16
    /// *vlan_proto, __u16 *vlan_tci)`: the XDP metadata kfunc takes `ctx` as
    /// the unmoved context and `vlan_proto` and `vlan_tci` as 2 writable
    /// bytes each, and writes the VLAN tag of the packet.
    safe fn bpf_xdp_metadata_rx_vlan_tag(
        ctx: *const u8,
        vlan_proto: *mut u16,
        vlan_tci: *mut u16,
    ) -> i32;

    /// `long bpf_lwt_seg6_store_bytes(struct sk_buff *skb, u32 offset, const
    /// void *from, u32 len)`: the kernel takes `skb` as the unmoved context
    /// and `from` as readable memory of `len` bytes (`ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE`), writes the bytes into the flags, the tag
    /// or the TLVs of the segment routing header at `offset`, and ends every
    /// packet pointer the program holds.
    safe fn bpf_lwt_seg6_store_bytes(
        skb: *const u8,
        offset: u32,
        from: *const u8,
        len: u32,
    ) -> i64;

    /// `long bpf_lwt_seg6_adjust_srh(struct sk_buff *skb, u32 offset, s32
    /// delta)`: the kernel takes `skb` as the unmoved context, grows or
    /// shrinks the TLV area of the segment routing header by `delta` bytes at
    /// `offset`, and ends every packet pointer the program holds.
    safe fn bpf_lwt_seg6_adjust_srh(
        skb: *const u8,
        offset: u32,
        delta: i32,
    ) -> i64;

    /// `long bpf_lwt_seg6_action(struct sk_buff *skb, u32 action, void
    /// *param, u32 param_len)`: the kernel takes `skb` as the unmoved context
    /// and `param` as readable memory of `param_len` bytes (`ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE`), applies the `seg6local` action, and ends
    /// every packet pointer the program holds.
    safe fn bpf_lwt_seg6_action(
        skb: *const u8,
        action: u32,
        param: *const u8,
        param_len: u32,
    ) -> i64;

    /// `long bpf_skb_set_tstamp(struct __sk_buff *skb, __u64 tstamp, __u32
    /// tstamp_type)`: the kernel takes `skb` as the unmoved context and sets
    /// `skb->tstamp` and `skb->tstamp_type`, answering 0 or `-EINVAL` for a
    /// type the kernel leaves out.
    safe fn bpf_skb_set_tstamp(
        skb: *const u8,
        tstamp: u64,
        tstamp_type: u32,
    ) -> i64;

    /// `long bpf_skb_set_tunnel_key(struct sk_buff *skb, struct
    /// bpf_tunnel_key *key, u32 size, u64 flags)`: the kernel takes `skb` as
    /// the unmoved context and `key` as readable memory of `size` bytes
    /// (`ARG_PTR_TO_MEM | MEM_RDONLY`, `ARG_MEM_SIZE`), and sets the tunnel
    /// metadata of the packet, answering 0 or a negative error.
    safe fn bpf_skb_set_tunnel_key(
        skb: *const u8,
        key: *const u8,
        size: u32,
        flags: u64,
    ) -> i64;

    /// `s64 bpf_tcp_raw_gen_syncookie_ipv4(struct iphdr *iph, struct tcphdr
    /// *th, u32 th_len)`: the kernel takes `iph` as 20 readable bytes
    /// (`ARG_PTR_TO_FIXED_SIZE_MEM | MEM_RDONLY`, `sizeof(struct iphdr)`) and
    /// `th` as readable memory of `th_len` bytes (`ARG_PTR_TO_MEM |
    /// MEM_RDONLY`, `ARG_MEM_SIZE_OR_ZERO`), and answers the SYN cookie in
    /// the low 32 bits and the MSS in the high bits, or a negative error.
    safe fn bpf_tcp_raw_gen_syncookie_ipv4(
        iph: *const u8,
        th: *const u8,
        th_len: u32,
    ) -> i64;

    /// `s64 bpf_tcp_raw_gen_syncookie_ipv6(struct ipv6hdr *iph, struct tcphdr
    /// *th, u32 th_len)`: the kernel takes `iph` as 40 readable bytes
    /// (`sizeof(struct ipv6hdr)`) and `th` as readable memory of `th_len`
    /// bytes, and answers the SYN cookie or a negative error.
    safe fn bpf_tcp_raw_gen_syncookie_ipv6(
        iph: *const u8,
        th: *const u8,
        th_len: u32,
    ) -> i64;

    /// `long bpf_tcp_raw_check_syncookie_ipv6(struct ipv6hdr *iph, struct
    /// tcphdr *th)`: the kernel takes `iph` as 40 readable bytes and `th` as
    /// 20 readable bytes (`ARG_PTR_TO_FIXED_SIZE_MEM | MEM_RDONLY`), and
    /// answers 0 for a valid cookie of the ACK and a negative error otherwise.
    safe fn bpf_tcp_raw_check_syncookie_ipv6(
        iph: *const u8,
        th: *const u8,
    ) -> i64;

    /// `long bpf_skb_get_tunnel_key(struct sk_buff *skb, struct
    /// bpf_tunnel_key *key, u32 size, u64 flags)`: the kernel takes `skb` as
    /// the unmoved context and `key` as `size` bytes it writes
    /// (`ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`), and fills the tunnel
    /// metadata of the packet, answering 0 or a negative error.
    safe fn bpf_skb_get_tunnel_key(
        skb: *const u8,
        key: *mut u8,
        size: u32,
        flags: u64,
    ) -> i64;

    /// `long bpf_skb_set_tunnel_opt(struct sk_buff *skb, void *opt, u32
    /// size)`: the kernel takes `skb` as the unmoved context and `opt` as
    /// readable memory of `size` bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE`), and sets the tunnel options of the packet.
    safe fn bpf_skb_set_tunnel_opt(
        skb: *const u8,
        opt: *const u8,
        size: u32,
    ) -> i64;

    /// `long bpf_skb_get_tunnel_opt(struct sk_buff *skb, void *opt, u32
    /// size)`: the kernel takes `skb` as the unmoved context and `opt` as
    /// `size` bytes it writes (`ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`), and
    /// answers the length of the options or a negative error.
    safe fn bpf_skb_get_tunnel_opt(
        skb: *const u8,
        opt: *mut u8,
        size: u32,
    ) -> i64;

    /// `long bpf_l3_csum_replace(struct sk_buff *skb, u32 offset, u64 from,
    /// u64 to, u64 size)`: the kernel takes `skb` as the unmoved context,
    /// rewrites the layer 3 checksum at `offset`, and ends every packet
    /// pointer the program holds.
    safe fn bpf_l3_csum_replace(
        skb: *const u8,
        offset: u32,
        from: u64,
        to: u64,
        size: u64,
    ) -> i64;

    /// `long bpf_skb_get_xfrm_state(struct sk_buff *skb, u32 index, struct
    /// bpf_xfrm_state *xfrm_state, u32 size, u64 flags)`: the kernel takes
    /// `skb` as the unmoved context and `xfrm_state` as `size` bytes it
    /// writes (`ARG_PTR_TO_UNINIT_MEM`, `ARG_MEM_SIZE`), answering 0 or a
    /// negative error.
    safe fn bpf_skb_get_xfrm_state(
        skb: *const u8,
        index: u32,
        xfrm_state: *mut u8,
        size: u32,
        flags: u64,
    ) -> i64;

    /// `int bpf_skb_set_fou_encap(struct __sk_buff *skb_ctx, struct
    /// bpf_fou_encap *encap, int type)`: the kfunc takes `skb_ctx` as the
    /// context and `encap` as the 4 readable bytes of `struct bpf_fou_encap`,
    /// and sets the FOU or GUE encapsulation of the tunnel.
    safe fn bpf_skb_set_fou_encap(
        skb_ctx: *const u8,
        encap: *mut u8,
        r#type: i32,
    ) -> i32;

    /// `int bpf_skb_get_fou_encap(struct __sk_buff *skb_ctx, struct
    /// bpf_fou_encap *encap)`: the kfunc takes `skb_ctx` as the context and
    /// `encap` as the 4 bytes of `struct bpf_fou_encap` it writes.
    safe fn bpf_skb_get_fou_encap(skb_ctx: *const u8, encap: *mut u8) -> i32;

    /// `struct xfrm_state *bpf_xdp_get_xfrm_state(struct xdp_md *ctx, struct
    /// bpf_xfrm_state_opts *opts, u32 opts__sz)`: the kfunc takes `opts` as
    /// `opts__sz` readable bytes and answers a referenced `struct xfrm_state`
    /// or null (`KF_RET_NULL | KF_ACQUIRE`), which the program releases.
    safe fn bpf_xdp_get_xfrm_state(
        ctx: *const u8,
        opts: *mut u8,
        opts__sz: u32,
    ) -> *mut u8;

    /// `void bpf_xdp_xfrm_state_release(struct xfrm_state *x)`: the kfunc
    /// releases the reference `bpf_xdp_get_xfrm_state` answers
    /// (`KF_RELEASE`).
    safe fn bpf_xdp_xfrm_state_release(x: *mut u8);

    /// `long bpf_csum_level(struct sk_buff *skb, u64 level)`: the kernel
    /// takes `skb` as the unmoved context and raises, lowers, resets or
    /// answers the checksum level of the packet.
    safe fn bpf_csum_level(skb: *const u8, level: u64) -> i64;

    /// `long bpf_tcp_check_syncookie(void *sk, void *iph, u32 iph_len, struct
    /// tcphdr *th, u32 th_len)`: the kernel takes `sk` as a socket
    /// (`ARG_PTR_TO_BTF_ID_SOCK_COMMON`), `iph` and `th` as readable memory of
    /// `iph_len` and `th_len` bytes (`ARG_PTR_TO_MEM | MEM_RDONLY`,
    /// `ARG_MEM_SIZE`), and answers 0 for a valid SYN cookie of the ACK.
    safe fn bpf_tcp_check_syncookie(
        sk: *const u8,
        iph: *const u8,
        iph_len: u32,
        th: *const u8,
        th_len: u32,
    ) -> i64;

    /// `s64 bpf_tcp_gen_syncookie(void *sk, void *iph, u32 iph_len, struct
    /// tcphdr *th, u32 th_len)`: the kernel takes its arguments the way
    /// [`bpf_tcp_check_syncookie`] takes them (`ARG_PTR_TO_BTF_ID_SOCK_COMMON`,
    /// `ARG_PTR_TO_MEM | MEM_RDONLY` with `ARG_MEM_SIZE` twice), and answers
    /// the SYN cookie of the SYN in the low 32 bits and its MSS in the high 16
    /// bits, or a negative error (`-ENOENT` where the listener sends no
    /// cookie).
    safe fn bpf_tcp_gen_syncookie(
        sk: *const u8,
        iph: *const u8,
        iph_len: u32,
        th: *const u8,
        th_len: u32,
    ) -> i64;

    /// `int bpf_crypto_encrypt(struct bpf_crypto_ctx *ctx, const struct
    /// bpf_dynptr *src, const struct bpf_dynptr *dst, const struct bpf_dynptr
    /// *siv__nullable)`: the kernel takes `ctx` as a trusted crypto context
    /// (a kptr the program loads inside its RCU region counts), `src` and
    /// `dst` as initialized dynptrs and `siv` as null or one, and the kfunc
    /// encrypts `src` into `dst`, answering `-EINVAL` where `dst` holds fewer
    /// bytes than `src`.
    safe fn bpf_crypto_encrypt(
        ctx: *mut u8,
        src: *const u8,
        dst: *const u8,
        siv: *const u8,
    ) -> i32;

    /// `int bpf_crypto_decrypt(struct bpf_crypto_ctx *ctx, const struct
    /// bpf_dynptr *src, const struct bpf_dynptr *dst, const struct bpf_dynptr
    /// *siv__nullable)`: the form of [`bpf_crypto_encrypt`] that decrypts,
    /// under the same terms.
    safe fn bpf_crypto_decrypt(
        ctx: *mut u8,
        src: *const u8,
        dst: *const u8,
        siv: *const u8,
    ) -> i32;

    /// `int bpf_get_file_xattr(struct file *file, const char *name__str,
    /// struct bpf_dynptr *value_p)`: the sleepable kfunc of `lsm.s`
    /// programs takes `file` as a trusted file, `name` as a constant string
    /// and `value_p` as an initialized dynptr, and reads the extended
    /// attribute `name` into it, answering its length or a negative error.
    safe fn bpf_get_file_xattr(
        file: *const u8,
        name: *const u8,
        value_p: *mut u8,
    ) -> i32;

    /// `int bpf_get_dentry_xattr(struct dentry *dentry, const char
    /// *name__str, struct bpf_dynptr *value_p)`: the form of
    /// [`bpf_get_file_xattr`] over a trusted dentry.
    safe fn bpf_get_dentry_xattr(
        dentry: *const u8,
        name: *const u8,
        value_p: *mut u8,
    ) -> i32;

    /// `int bpf_set_dentry_xattr(struct dentry *dentry, const char
    /// *name__str, const struct bpf_dynptr *value_p, int flags)`: the
    /// sleepable kfunc takes `dentry` as a trusted dentry, `name` as a
    /// constant string and `value_p` as an initialized dynptr, and writes the
    /// attribute `name` of the `security.bpf.` namespace, answering a
    /// negative error for every other name; the kernel turns it into its
    /// `_locked` form inside the `inode_setxattr` and `inode_removexattr`
    /// hooks.
    safe fn bpf_set_dentry_xattr(
        dentry: *const u8,
        name: *const u8,
        value_p: *const u8,
        flags: i32,
    ) -> i32;

    /// `int bpf_remove_dentry_xattr(struct dentry *dentry, const char
    /// *name__str)`: the form of [`bpf_set_dentry_xattr`] that removes the
    /// attribute, under the same terms.
    safe fn bpf_remove_dentry_xattr(dentry: *const u8, name: *const u8) -> i32;

    /// `int bpf_get_fsverity_digest(struct file *file, struct bpf_dynptr
    /// *digest_p)`: the kfunc takes `file` as a trusted file and `digest_p`
    /// as an initialized dynptr, and writes the `struct fsverity_digest` of
    /// the file into it, answering its length or a negative error.
    safe fn bpf_get_fsverity_digest(file: *const u8, digest_p: *mut u8) -> i32;

    /// `long bpf_task_under_cgroup(struct task_struct *task, struct cgroup
    /// *ancestor)`: the kfunc (`KF_RCU`) takes `task` and `ancestor` as
    /// trusted or RCU pointers and answers whether `task` runs in `ancestor`
    /// or below it.
    safe fn bpf_task_under_cgroup(task: &TaskStruct, ancestor: *mut u8) -> i64;

    /// `struct nf_conn___init *bpf_xdp_ct_alloc(struct xdp_md *xdp_ctx,
    /// struct bpf_sock_tuple *bpf_tuple, u32 tuple__sz, struct bpf_ct_opts
    /// *opts, u32 opts__sz)`: the XDP form of [`bpf_skb_ct_alloc`], with the
    /// same terms.
    safe fn bpf_xdp_ct_alloc(
        xdp_ctx: *const u8,
        bpf_tuple: *mut u8,
        tuple_sz: u32,
        opts: *mut u8,
        opts_sz: u32,
    ) -> *mut u8;

    /// `void bpf_ct_set_timeout(struct nf_conn___init *nfct, u32 timeout)`:
    /// the kernel takes `nfct` as a reference to an allocated `struct
    /// nf_conn___init`, and the kfunc sets its timeout.
    safe fn bpf_ct_set_timeout(nfct: *mut u8, timeout: u32);

    /// `int bpf_ct_change_timeout(struct nf_conn *nfct, u32 timeout)`: the
    /// kernel takes `nfct` as a reference to an inserted `struct nf_conn`,
    /// and the kfunc changes its timeout.
    safe fn bpf_ct_change_timeout(nfct: *mut u8, timeout: u32) -> i32;

    /// `int bpf_ct_change_status(struct nf_conn *nfct, u32 status)`: the
    /// kernel takes `nfct` as a reference to an inserted `struct nf_conn`,
    /// and the kfunc changes its status bits.
    safe fn bpf_ct_change_status(nfct: *mut u8, status: u32) -> i32;

    /// `int bpf_ct_set_nat_info(struct nf_conn___init *nfct, union
    /// nf_inet_addr *addr, int port, enum nf_nat_manip_type manip)`: the
    /// kernel takes `nfct` as a reference to an allocated `struct
    /// nf_conn___init` and `addr` as the 16 readable bytes of the address,
    /// and the kfunc sets the source or destination translation.
    safe fn bpf_ct_set_nat_info(
        nfct: *mut u8,
        addr: *const u8,
        port: i32,
        manip: u32,
    ) -> i32;

    /// `void css_rstat_updated(struct cgroup_subsys_state *css, int cpu)`:
    /// the kfunc takes `css` as a trusted cgroup state and marks its
    /// statistics of `cpu` for the next flush.
    safe fn css_rstat_updated(css: *mut u8, cpu: i32);

    /// `void css_rstat_flush(struct cgroup_subsys_state *css)`: the sleepable
    /// kfunc takes `css` as a trusted cgroup state and flushes the
    /// statistics of its subtree.
    safe fn css_rstat_flush(css: *mut u8);

    /// `void tcp_reno_cong_avoid(struct sock *sk, u32 ack, u32 acked)`: a
    /// kfunc of the `tcp_congestion_ops` programs, which takes `sk` as the
    /// trusted socket of the operator and grows the window the Reno way.
    safe fn tcp_reno_cong_avoid(sk: *mut u8, ack: u32, acked: u32);

    /// `u32 tcp_reno_undo_cwnd(struct sock *sk)`: a kfunc of the
    /// `tcp_congestion_ops` programs, which answers the window to restore.
    safe fn tcp_reno_undo_cwnd(sk: *mut u8) -> u32;

    /// `u32 tcp_slow_start(struct tcp_sock *tp, u32 acked)`: a kfunc of the
    /// `tcp_congestion_ops` programs, which grows the window by `acked` up to
    /// the slow start threshold and answers the packets left over.
    safe fn tcp_slow_start(tp: *mut u8, acked: u32) -> u32;

    /// `void tcp_cong_avoid_ai(struct tcp_sock *tp, u32 w, u32 acked)`: a
    /// kfunc of the `tcp_congestion_ops` programs, which grows the window by
    /// one for every `w` acknowledged packets.
    safe fn tcp_cong_avoid_ai(tp: *mut u8, w: u32, acked: u32);

    /// `long bpf_tcp_send_ack(void *tp, u32 rcv_nxt)`: a helper of the
    /// `tcp_congestion_ops` programs, which takes `tp` as a `struct
    /// tcp_sock` (`ARG_PTR_TO_BTF_ID`) and sends an acknowledgement of
    /// `rcv_nxt`.
    safe fn bpf_tcp_send_ack(tp: *mut u8, rcv_nxt: u32) -> i64;

    /// `void bbr_init(struct sock *sk)`: the BBR operator, a kfunc of the
    /// `tcp_congestion_ops` programs.
    safe fn bbr_init(sk: *mut u8);

    /// `void bbr_main(struct sock *sk, u32 ack, int flag, const struct
    /// rate_sample *rs)`: the BBR operator, a kfunc of the
    /// `tcp_congestion_ops` programs.
    safe fn bbr_main(sk: *mut u8, ack: u32, flag: i32, rs: *const u8);

    /// `u32 bbr_sndbuf_expand(struct sock *sk)`: the BBR operator.
    safe fn bbr_sndbuf_expand(sk: *mut u8) -> u32;

    /// `u32 bbr_undo_cwnd(struct sock *sk)`: the BBR operator.
    safe fn bbr_undo_cwnd(sk: *mut u8) -> u32;

    /// `void bbr_cwnd_event_tx_start(struct sock *sk)`: the BBR operator.
    safe fn bbr_cwnd_event_tx_start(sk: *mut u8);

    /// `u32 bbr_ssthresh(struct sock *sk)`: the BBR operator.
    safe fn bbr_ssthresh(sk: *mut u8) -> u32;

    /// `u32 bbr_min_tso_segs(struct sock *sk)`: the BBR operator.
    safe fn bbr_min_tso_segs(sk: *mut u8) -> u32;

    /// `void bbr_set_state(struct sock *sk, u8 new_state)`: the BBR operator.
    safe fn bbr_set_state(sk: *mut u8, new_state: u8);

    /// `void dctcp_init(struct sock *sk)`: the DCTCP operator, a kfunc of the
    /// `tcp_congestion_ops` programs.
    safe fn dctcp_init(sk: *mut u8);

    /// `void dctcp_update_alpha(struct sock *sk, u32 flags)`: the DCTCP
    /// operator.
    safe fn dctcp_update_alpha(sk: *mut u8, flags: u32);

    /// `void dctcp_cwnd_event(struct sock *sk, enum tcp_ca_event ev)`: the
    /// DCTCP operator.
    safe fn dctcp_cwnd_event(sk: *mut u8, ev: u32);

    /// `void dctcp_cwnd_event_tx_start(struct sock *sk)`: the DCTCP
    /// operator.
    safe fn dctcp_cwnd_event_tx_start(sk: *mut u8);

    /// `u32 dctcp_ssthresh(struct sock *sk)`: the DCTCP operator.
    safe fn dctcp_ssthresh(sk: *mut u8) -> u32;

    /// `u32 dctcp_cwnd_undo(struct sock *sk)`: the DCTCP operator.
    safe fn dctcp_cwnd_undo(sk: *mut u8) -> u32;

    /// `void dctcp_state(struct sock *sk, u8 new_state)`: the DCTCP operator.
    safe fn dctcp_state(sk: *mut u8, new_state: u8);

    /// `void cubictcp_init(struct sock *sk)`: the CUBIC operator, a kfunc of
    /// the `tcp_congestion_ops` programs.
    safe fn cubictcp_init(sk: *mut u8);

    /// `u32 cubictcp_recalc_ssthresh(struct sock *sk)`: the CUBIC operator.
    safe fn cubictcp_recalc_ssthresh(sk: *mut u8) -> u32;

    /// `void cubictcp_cong_avoid(struct sock *sk, u32 ack, u32 acked)`: the
    /// CUBIC operator.
    safe fn cubictcp_cong_avoid(sk: *mut u8, ack: u32, acked: u32);

    /// `void cubictcp_state(struct sock *sk, u8 new_state)`: the CUBIC
    /// operator.
    safe fn cubictcp_state(sk: *mut u8, new_state: u8);

    /// `void cubictcp_cwnd_event_tx_start(struct sock *sk)`: the CUBIC
    /// operator.
    safe fn cubictcp_cwnd_event_tx_start(sk: *mut u8);

    /// `void cubictcp_acked(struct sock *sk, const struct ack_sample
    /// *sample)`: the CUBIC operator.
    safe fn cubictcp_acked(sk: *mut u8, sample: *const u8);

    /// `void bpf_qdisc_bstats_update(struct Qdisc *sch, const struct sk_buff
    /// *skb)`: a kfunc of the `Qdisc_ops` programs, which adds `skb` to the
    /// byte and packet counters of `sch`.
    safe fn bpf_qdisc_bstats_update(sch: *mut u8, skb: *const u8);

    /// `void bpf_qdisc_watchdog_schedule(struct Qdisc *sch, u64 expire, u64
    /// delta_ns)`: a kfunc of the `Qdisc_ops` programs, which schedules the
    /// watchdog of `sch` at `expire`.
    safe fn bpf_qdisc_watchdog_schedule(
        sch: *mut u8,
        expire: u64,
        delta_ns: u64,
    );

    /// `u32 bpf_skb_get_hash(struct sk_buff *skb)`: a kfunc of the
    /// `Qdisc_ops` programs, which answers the flow key of `skb`
    /// (`skb->hash`).
    safe fn bpf_skb_get_hash(skb: *mut u8) -> u32;

    /// `struct mptcp_sock *bpf_skc_to_mptcp_sock(void *sk)`: the kernel takes
    /// `sk` the way [`bpf_skc_to_tcp_sock`] takes it and answers null or the
    /// `struct mptcp_sock` of `sk`.
    safe fn bpf_skc_to_mptcp_sock(sk: *const u8) -> *const u8;

    /// `struct unix_sock *bpf_skc_to_unix_sock(void *sk)`: the kernel takes
    /// `sk` the way [`bpf_skc_to_tcp_sock`] takes it and answers null or the
    /// `struct unix_sock` of `sk`.
    safe fn bpf_skc_to_unix_sock(sk: *const u8) -> *const u8;

    /// `void *bpf_percpu_obj_new_impl(u64 local_type_id__k, void
    /// *meta__ign)`: the form of [`bpf_percpu_obj_new`] the program spells
    /// with `NULL` for `meta`, which the kernel fills.
    safe fn bpf_percpu_obj_new_impl(
        local_type_id: u64,
        meta: *mut u8,
    ) -> *mut u8;
}

/// The fields of `struct task_struct` the programs read, each in its kernel
/// type: a trusted task pointer reads as a reference to it, and the kernel
/// admits loads alone through it (`only read is supported`).
#[repr(C)]
struct TaskStruct {
    pid: i32,
    tgid: i32,
    prio: i32,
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
