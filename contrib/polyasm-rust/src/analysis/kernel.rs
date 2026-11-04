//! The helpers a program calls, each read through the compiler identity its
//! foreign declaration carries, the way each checker reads a helper through
//! its number.
//!
//! The Linux verifier reads a helper through its `bpf_func_id`: the
//! `get_func_proto` of the program type answers its prototype (`struct
//! bpf_func_proto`), and `check_helper_call` checks each argument register
//! against the type the prototype gives it (`check_func_arg`). The uBPF
//! checker reads a helper through the index the runner registers it under,
//! and admits a call of every registered index.

use crate::prelude::*;
use rustc_hir::def::DefKind;
use rustc_hir::def_id::DefId;
use rustc_middle::mir::interpret::{GlobalAlloc, alloc_range};
use rustc_middle::mir::{
    Body, Local, Operand, Place, START_BLOCK, SourceScope, TerminatorKind, VarDebugInfoContents,
};
use rustc_middle::ty::{self, Ty, TyCtxt};
use rustc_span::Symbol;

/// The identity of a kernel helper: this prefix and the entry of `enum
/// bpf_func_id` without `BPF_FUNC_`.
const KERNEL_HELPER: &str = "polyasm_ebpf_helper_";

/// The identity of a kfunc: this prefix and the name of the kernel function
/// its BTF carries.
const KFUNC: &str = "polyasm_ebpf_kfunc_";

/// The identity of the mark of a global function.
const GLOBAL: &str = "polyasm_ebpf_loader_global";

/// The identity of the guard of instructions no edge of the instruction graph
/// reaches.
const UNREACHABLE_INSTRUCTION: &str = "polyasm_ebpf_unreachable_instruction";

/// The identity of a program context: this prefix and the name of its kernel
/// struct.
const CONTEXT: &str = "polyasm_ebpf_context_";

/// The identity of a kernel struct a program reads through BTF
/// (`PTR_TO_BTF_ID`): this prefix and the name of the struct.
const KERNEL_OBJECT: &str = "polyasm_ebpf_btf_";

/// The identity of an LSM hook an `lsm` or an `lsm_cgroup` program attaches
/// to (`attach_btf_id`, the BTF function `bpf_lsm_<hook>`): this prefix and
/// the name the `LSM_HOOK` line of `include/linux/lsm_hook_defs.h` gives it.
const LSM_HOOK: &str = "polyasm_ebpf_lsm_";

/// The identity of the target an `iter` program attaches to (`attach_btf_id`,
/// the BTF function `bpf_iter_<target>` the target registers through
/// `bpf_iter_reg`): this prefix and the name of the target (`tcp`, `unix`,
/// `task`, `bpf_map` and the rest).
const ITERATOR: &str = "polyasm_ebpf_iter_";

/// The identity of the kernel function a tracing program attaches to
/// (`attach_btf_id`, `prog->aux->attach_func_name` of an `fentry`, `fexit`,
/// `fmod_ret` or `fsession` program): this prefix and the name of the
/// function.
const ATTACH_TARGET: &str = "polyasm_ebpf_attach_";

/// The identity of a helper of the uBPF runner: this prefix and the name the
/// runner registers it under.
const RUNNER_HELPER: &str = "polyasm_ubpf_helper_";

/// The identity of a probe access of an arena: this prefix and the access
/// the JIT emits for an arena pointer (`load`, `store`, `xchg`, `cmpxchg`,
/// `fetch_add`, `fetch_and`, `fetch_or`, `fetch_xor`).
const ARENA_ACCESS: &str = "polyasm_ebpf_arena_";

/// The identity of the mark of the unprivileged loader.
const UNPRIVILEGED: &str = "polyasm_ebpf_loader_unprivileged";

/// The identity of the mark of one capability the unprivileged loader takes
/// back.
const CAPABLE: &str = "polyasm_ebpf_loader_capable";

/// The identity of the mark of the loader that loads the program with
/// `BPF_F_SLEEPABLE` (`prog->sleepable`).
const SLEEPABLE: &str = "polyasm_ebpf_loader_sleepable";

/// The identity of a map the loader creates before the load, a static that
/// holds the attributes of `union bpf_attr` the loader creates it from.
const MAP: &str = "polyasm_ebpf_map";

/// The identity of an object the program owns (`ref_obj_id`): the reference
/// the kernel acquires for the program, which the program releases or hands
/// on before it exits (`check_reference_leak`).
const REFERENCED: &str = "polyasm_ebpf_referenced";

/// The identity of the direct load of a member of a kernel struct through a
/// BTF pointer (`btf_member::<T, U>(base, off)`, `check_ptr_to_btf_access`),
/// whose body spells the load as the probe load of the JIT.
const BTF_MEMBER: &str = "polyasm_ebpf_btf_member";

/// The identity of a per-CPU kernel variable (`PerCpu<T>`, a `__ksym` of
/// `.data..percpu`), whose address the `ld_imm64` of `BPF_PSEUDO_BTF_ID`
/// types `PTR_TO_BTF_ID | MEM_PERCPU` (`__check_pseudo_btf_id`).
const PERCPU: &str = "polyasm_ebpf_ksym_percpu";

/// `CAP_BPF` (`bpf_capable`): the bpf-to-bpf calls, the kfunc calls, the
/// back-edges, the 1 million instructions of `BPF_COMPLEXITY_LIMIT_INSNS`,
/// the helpers of `bpf_base_func_proto` past its first switch and the program
/// types past the socket filter and `cgroup/skb`.
pub(super) const CAP_BPF: u8 = 1 << 0;
/// `CAP_PERFMON` (`perfmon_capable`, `bpf_allow_ptr_leaks`,
/// `bpf_bypass_spec_v1`, `allow_uninit_stack`): the pointer leaks, the pointer
/// arithmetic and comparisons, the frame slots a program reads unwritten, the
/// kernel memory and the tracing program types.
pub(super) const CAP_PERFMON: u8 = 1 << 1;
/// `CAP_NET_ADMIN`: the network program types (`is_net_admin_prog_type`).
pub(super) const CAP_NET_ADMIN: u8 = 1 << 2;
/// `CAP_SYS_BOOT`: the kfuncs the kernel registers with `KF_DESTRUCTIVE`
/// (`destructive kfunc calls require CAP_SYS_BOOT capability`), which
/// `capable` reads apart from `CAP_SYS_ADMIN`.
pub(super) const CAP_SYS_BOOT: u8 = 1 << 3;
/// The capabilities a program asks of its loader, one bit each.
pub(super) const CAPABILITIES: usize = 4;
/// The instructions `bpf_prog_load` loads for a loader without `CAP_BPF`
/// (`BPF_MAXINSNS`).
pub(super) const UNPRIVILEGED_MAX_INSTRUCTIONS: u64 = 4096;

/// One argument of a kernel prototype (`enum bpf_arg_type`).
#[derive(Copy, Clone, Eq, PartialEq)]
pub(super) enum Argument {
    /// `ARG_ANYTHING`: any scalar.
    Anything,
    /// `ARG_PTR_TO_MEM | MEM_RDONLY`: memory the helper reads, of the size
    /// the next argument holds.
    Read,
    /// `ARG_PTR_TO_UNINIT_MEM`: memory the helper writes, of the size the
    /// next argument holds.
    Written,
    /// `ARG_MEM_SIZE`: the size of the memory the argument before it names,
    /// above zero.
    Size,
    /// `ARG_MEM_SIZE_OR_ZERO`: the size of the memory the argument before it
    /// names, zero among them.
    SizeOrZero,
    /// `ARG_CONST_MAP_PTR`: the map the program names through a `ld_imm64`
    /// of the map (`CONST_PTR_TO_MAP`).
    Map,
    /// `ARG_PTR_TO_MAP_KEY`: memory the helper reads, of the key size of the
    /// map the call names.
    MapKey,
    /// `ARG_PTR_TO_MAP_VALUE`: memory the helper reads, of the value size of
    /// the map the call names.
    MapValue,
    /// `ARG_PTR_TO_MAP_VALUE | MEM_UNINIT | MEM_WRITE`: memory the helper
    /// writes, of the value size of the map the call names.
    MapValueWritten,
    /// `ARG_PTR_TO_MAP_VALUE_OR_NULL`: null (`register_is_null`), or memory
    /// the helper reads, of the value size of the map the call names.
    MapValueOrNull,
    /// `ARG_PTR_TO_BTF_ID_SOCK_COMMON`: a socket of a kind the kernel types
    /// apart, non-null, as the load of its field answered it, at the offset
    /// zero (`compatible_reg_types` of `btf_id_sock_common_types`,
    /// `__check_ptr_off_reg`); a BTF register (`PTR_TO_BTF_ID`,
    /// `PTR_TO_BTF_ID | PTR_TRUSTED`), non-null, unmoved, whose kernel struct
    /// holds `struct sock_common` at its first byte (`btf_struct_ids_match`
    /// against `btf_sock_ids[BTF_SOCK_TYPE_SOCK_COMMON]`); and on the program
    /// type whose context is the
    /// socket (`BPF_PROG_TYPE_CGROUP_SOCK`) the context as the loader hands
    /// it over, which `sock_filter_func_proto` reads through
    /// `bpf_sk_storage_get_cg_sock_proto` (`ARG_PTR_TO_CTX`).
    SockCommon,
    /// `ARG_PTR_TO_BTF_ID_SOCK_COMMON | PTR_MAYBE_NULL`: null
    /// (`register_is_null`), or a register [`Argument::SockCommon`] admits,
    /// the null a socket or a BTF register may hold among them
    /// (`check_reg_type` folds `PTR_MAYBE_NULL` off the register type).
    SockCommonOrNull,
    /// `ARG_CONST_MAP_PTR` of a map that holds sockets
    /// (`BPF_MAP_TYPE_SOCKMAP`, `BPF_MAP_TYPE_SOCKHASH`), whose value argument
    /// `resolve_map_arg_type` reads as `ARG_PTR_TO_BTF_ID_SOCK_COMMON`.
    SocketMap,
    /// `ARG_PTR_TO_SOCK_COMMON`: a socket of a kind the kernel types apart,
    /// non-null, as the load of its field or the helper that answers it
    /// answered it, at the offset zero (`compatible_reg_types` of
    /// `sock_types`, `__check_ptr_off_reg`).
    Sock,
    /// `ARG_PTR_TO_CTX`: the context as the loader hands it over, at the
    /// offset zero (`check_func_arg_reg_off`).
    Context,
    /// `ARG_PTR_TO_CTX_OR_NULL`: null, or the context as the loader hands it
    /// over.
    ContextOrNull,
    /// `ARG_ANYTHING` that `check_helper_call` holds at the constant zero
    /// (`register_is_null`): the flags of `bpf_get_local_storage`, which
    /// answers no error (`get_local_storage() doesn't support non-zero
    /// flags`).
    Zero,
    /// `ARG_PTR_TO_MEM | PTR_MAYBE_NULL | MEM_RDONLY`: null, or memory the
    /// helper reads, of the size the next argument holds.
    ReadOrNull,
    /// `ARG_PTR_TO_MEM_OR_NULL | MEM_WRITE`: null, or memory the helper
    /// writes, of the size the next argument holds.
    WrittenOrNull,
    /// `ARG_PTR_TO_FIXED_SIZE_MEM | MEM_WRITE | MEM_ALIGNED`: memory of this
    /// many bytes the helper writes, aligned to its size
    /// (`check_ptr_alignment` with `strict`).
    Fixed(u64),
    /// Fixed-size aligned output memory. The helper reads no initial bytes
    /// and initializes the complete result on every returning path.
    Output(u64),
    /// `KF_ARG_ANYTHING` of a kfunc: a scalar register, which
    /// `check_kfunc_args` holds apart from every pointer (`is not a
    /// scalar`).
    Integer,
    /// A kfunc parameter the BTF names with the suffix `__k`
    /// (`is_kfunc_arg_constant`): a scalar register the kernel holds at one
    /// known value (`must be a known constant`), which the kfunc reads as
    /// that constant (`meta.arg_constant`).
    Constant,
    /// A kfunc parameter the BTF names with the suffix `__ign`, whose
    /// register `check_kfunc_args` leaves unread.
    Ignored,
    /// `KF_ARG_PTR_TO_MEM` of a kfunc whose next parameter carries `__sz`:
    /// memory the kfunc reads and writes (`BPF_READ | BPF_WRITE`), of the
    /// size the next argument holds, whose frame bytes the loader without
    /// `CAP_PERFMON` reads initialized alone (`check_stack_range_initialized`).
    Memory,
    /// `KF_ARG_PTR_TO_MEM` of a kfunc parameter that points to a struct of
    /// scalars (`__btf_type_is_scalar_struct`), with no size parameter after
    /// it: memory of the bytes its BTF type resolves to (`btf_resolve_size`),
    /// which the kfunc reads and writes (`check_mem_reg`), whose frame bytes
    /// the loader without `CAP_PERFMON` reads initialized alone.
    Object(u64),
    /// A kfunc parameter the BTF names with the suffix `__map`, which
    /// `check_kfunc_args` reads as a pointer to `struct bpf_map`
    /// (`is_kfunc_arg_map`): the map the program names through a `ld_imm64`
    /// of the map, of any map type (`CONST_PTR_TO_MAP`), which the kernel
    /// holds trusted and non-null (`expected pointer to STRUCT bpf_map`).
    AnyMap,
    /// `ARG_PTR_TO_CONST_STR` of a helper and a kfunc parameter the BTF
    /// names with the suffix `__str` (`KF_ARG_PTR_TO_CONST_STR`): the value
    /// of a read-only array map at a constant offset that a zero byte ends
    /// inside the value (`check_arg_const_str`).
    ConstStr,
    /// `ARG_PTR_TO_FUNC`: a static function of the program the call hands
    /// over (`BPF_PSEUDO_FUNC`), which the kernel walks as a callback in a
    /// frame of its own (`push_callback_call`), from the registers
    /// `arguments` sets (`set_callee_state_fn`). The body spells the answer
    /// range the kernel holds the callback to (`callback_ret_range`) as the
    /// exit through [`super::check_helper_call`]'s reading of the body, so
    /// the callback carries it where it stands.
    Callback { arguments: &'static [Handed] },
    /// `ARG_PTR_TO_STACK_OR_NULL`: null, or a frame slot at a constant offset
    /// (`check_func_arg_reg_off`).
    StackOrNull,
    /// `ARG_PTR_TO_TIMER`: the `struct bpf_timer` field of a map value
    /// (`process_timer_func`), a frame slot apart, non-null, at a constant
    /// offset whose 16 bytes stand inside the value (`off %d doesn't point
    /// to 'struct bpf_timer'`), the map carrying the timer its value holds.
    Timer,
    /// `ARG_PTR_TO_BTF_ID` with the kernel struct the prototype names
    /// (`arg_btf_id`): a BTF register of `btf_ptr_types` (`PTR_TO_BTF_ID`,
    /// `PTR_TRUSTED`, `MEM_RCU`), non-null, at the offset zero
    /// (`__check_ptr_off_reg`), whose BTF type is that struct
    /// (`btf_struct_ids_match`).
    Btf(&'static str),
    /// `KF_ARG_PTR_TO_BTF_ID` of a kfunc with the kernel struct its BTF
    /// parameter names: a BTF register, non-null (`Possibly NULL pointer
    /// passed to trusted arg`), trusted (`is_trusted_reg`, `must be
    /// referenced or trusted`), at the offset zero, whose BTF type is that
    /// struct (`btf_struct_ids_match`); for `struct bpf_map` also the map the
    /// program names (`CONST_PTR_TO_MAP`, which `reg2btf_ids` types as
    /// `struct bpf_map` and `is_trusted_reg` trusts).
    Trusted(&'static str),
    /// `ARG_PTR_TO_PERCPU_BTF_ID`: the per-CPU pointer of a kernel variable
    /// (`PTR_TO_BTF_ID | MEM_PERCPU`), the address of a `static` of the type
    /// [`PERCPU`] names, non-null, at the offset zero
    /// (`__check_ptr_off_reg`).
    PerCpu,
}

/// One register a helper hands the callback it calls
/// (`set_callee_state_fn`).
#[derive(Copy, Clone, Eq, PartialEq)]
pub(super) enum Handed {
    /// An unknown scalar (`SCALAR_VALUE`).
    Scalar,
    /// The register the call passes as its argument at this index.
    Passed(usize),
    /// The key of an element of the map the call passes at this index, at
    /// the offset zero (`PTR_TO_MAP_KEY`, `__mark_reg_known_zero`): the
    /// `key_size` bytes the callback reads alone (`write to change key`).
    Key(usize),
    /// The value of that element, at the offset zero (`PTR_TO_MAP_VALUE`):
    /// the `value_size` bytes of a lookup of the map.
    Value(usize),
    /// `set_timer_callback_state`: the map the timer the call passes belongs
    /// to (`CONST_PTR_TO_MAP` of the value's map), read off the timer
    /// argument of the call.
    TimerMap,
    /// `set_timer_callback_state`: the key of the element the timer belongs
    /// to (`PTR_TO_MAP_KEY`, `key_size` bytes), read off the timer argument.
    TimerKey,
    /// `set_timer_callback_state`: the value the timer belongs to
    /// (`PTR_TO_MAP_VALUE`, `value_size` bytes), read off the timer argument.
    TimerValue,
}

/// The callback of `bpf_loop` (`set_loop_callback_state`): `r1` the index, an
/// unknown scalar, `r2` the `callback_ctx` of the call, and an answer of 0 or
/// 1.
const LOOP_CALLBACK: Argument =
    Argument::Callback { arguments: &[Handed::Scalar, Handed::Passed(2)] };

/// The callback of `bpf_for_each_map_elem` (`set_map_elem_callback_state`,
/// `map_set_for_each_callback_args`): `r1` the map of the call, `r2` the key
/// and `r3` the value of the element it walks, `r4` the `callback_ctx` of the
/// call, and an answer of 0 or 1.
const EACH_CALLBACK: Argument = Argument::Callback {
    arguments: &[Handed::Passed(0), Handed::Key(0), Handed::Value(0), Handed::Passed(2)],
};

/// The callback of `bpf_timer_set_callback` (`set_timer_callback_state`): `r1`
/// the map of the timer, `r2` the key and `r3` the value of its element, and
/// an answer of 0 (`callback_ret_range` of `[0, 0]`), which the body spells
/// as the exit through `bounded(r0, 0, 0)`.
const TIMER_CALLBACK: Argument =
    Argument::Callback { arguments: &[Handed::TimerMap, Handed::TimerKey, Handed::TimerValue] };

use Argument::{
    AnyMap, Anything, Btf, ConstStr, Constant, Context as Ctx, ContextOrNull, Fixed, Output, Ignored,
    Integer, Map, MapKey, MapValue, MapValueOrNull, MapValueWritten, Memory, Object, PerCpu,
    Read, ReadOrNull, Size, SizeOrZero, Sock as SockArg, SockCommon, SockCommonOrNull, SocketMap,
    StackOrNull, Timer, Trusted, Written, WrittenOrNull, Zero,
};

/// The answer of a kernel prototype (`enum bpf_return_type`).
#[derive(Copy, Clone, Eq, PartialEq)]
pub(super) enum Answer {
    /// `RET_INTEGER` or `RET_VOID`, or the trusted kernel object a
    /// declaration that answers a reference names
    /// (`RET_PTR_TO_BTF_ID_TRUSTED`).
    Scalar,
    /// `RET_PTR_TO_MAP_VALUE_OR_NULL`: null, or the value the map the call
    /// names holds at the key the call passes.
    MapValue,
    /// `RET_PTR_TO_MAP_VALUE`: the value of the map the call names, which
    /// the kernel holds non-null (`bpf_get_local_storage`).
    Storage,
    /// `PTR_TO_MEM` of a kfunc that answers a pointer to a scalar: `bytes`
    /// bytes, non-null, from an 8-byte boundary, read-only unless
    /// `writable` (`MEM_RDONLY`, which `check_kfunc_call` leaves off for
    /// `bpf_session_cookie`).
    Memory { bytes: u64, writable: bool },
    /// The call leaves the program: `bpf_throw` unwinds every frame and
    /// returns from the main program, which `process_bpf_exit_full` reads as
    /// an exit of the program (`exception_exit`).
    Exit,
    /// `RET_INTEGER` of a helper that writes a string or a stack trace into
    /// the memory of its size argument: `do_refine_retval_range` bounds the
    /// answer to `-MAX_ERRNO` up to the largest value of that argument
    /// (`msize_max_value`), read signed on 64 and on 32 bits.
    Sized,
    /// `RET_PTR_TO_SOCKET_OR_NULL` and `RET_PTR_TO_TCP_SOCK_OR_NULL`: null,
    /// or the socket of this register type, which the program reads per
    /// field (`check_sock_access`).
    Socket(Sock),
    /// `RET_PTR_TO_BTF_ID_OR_NULL` with the kernel struct of `ret_btf_id`:
    /// null, or the object of that struct (`PTR_TO_BTF_ID | PTR_MAYBE_NULL`,
    /// outside `PTR_TRUSTED`), which a null check settles.
    Btf(&'static str),
    /// `RET_PTR_TO_BTF_ID` with the kernel struct of `ret_btf_id`: the object
    /// of that struct, non-null, outside `PTR_TRUSTED` (`PTR_TO_BTF_ID`).
    BtfObject(&'static str),
    /// The answer of `bpf_rdonly_cast` (`check_kfunc_call`): for the BTF id
    /// of a struct its constant argument names, the object of that struct,
    /// non-null (`PTR_TO_BTF_ID | PTR_UNTRUSTED`), whose struct the program
    /// spells in its reading of the register, and for the BTF id zero
    /// (`void`) zero bytes of read-only memory (`PTR_TO_MEM | MEM_RDONLY |
    /// PTR_UNTRUSTED`, `mem_size` 0).
    Cast,
    /// `RET_PTR_TO_MEM_OR_BTF_ID | MEM_RDONLY` of the per-CPU helpers
    /// (`check_helper_call`): the copy of one CPU of the variable the
    /// argument names, the BTF object of its type where the type is a
    /// struct (`PTR_TO_BTF_ID`), and otherwise the read-only memory of its
    /// size (`PTR_TO_MEM | MEM_RDONLY`, `mem_size`), `PTR_MAYBE_NULL` where
    /// `nullable` holds (`bpf_per_cpu_ptr`).
    PerCpu { nullable: bool },
}

/// A kernel prototype (`struct bpf_func_proto`), with the capabilities the
/// loader holds for it and the program types that answer it.
pub(super) struct Prototype {
    pub(super) capabilities: u8,
    pub(super) arguments: &'static [Argument],
    pub(super) answer: Answer,
    /// Whether the `get_func_proto` of a program type answers the prototype,
    /// read with the program type and the expected attach type, or `None`
    /// for the helpers of `bpf_base_func_proto`, which every program type
    /// answers.
    pub(super) programs: Option<fn(u32, u32) -> bool>,
    /// Whether `get_func_proto` answers the prototype to a program the
    /// loader loads with `BPF_F_SLEEPABLE` alone (`prog->sleepable ?
    /// &proto : NULL`).
    pub(super) sleepable: bool,
    /// Whether the `get_func_proto` of a program type answers the prototype,
    /// read with the program type, the expected attach type and the target
    /// the program attaches to (`attach_btf_id`: the LSM hook of an `lsm`
    /// program, the target of an `iter` program), or `None` where the target
    /// leaves the answer unchanged.
    pub(super) attached: Option<fn(u32, u32, Option<&str>) -> bool>,
}

impl Prototype {
    /// Whether the program type and the loader flags of the program decide
    /// whether `get_func_proto` answers the prototype, which the root reads.
    pub(super) fn reads_program(&self) -> bool {
        self.programs.is_some() || self.sleepable || self.attached.is_some()
    }
}

/// The prototype of a helper of `bpf_base_func_proto` that answers a scalar.
const fn scalar(capabilities: u8, arguments: &'static [Argument]) -> Prototype {
    Prototype {
        capabilities,
        arguments,
        answer: Answer::Scalar,
        programs: None,
        sleepable: false,
        attached: None,
    }
}

/// The prototype of a helper of `bpf_base_func_proto` that answers a scalar
/// to a sleepable program alone.
const fn sleeping(capabilities: u8, arguments: &'static [Argument]) -> Prototype {
    Prototype {
        capabilities,
        arguments,
        answer: Answer::Scalar,
        programs: None,
        sleepable: true,
        attached: None,
    }
}

/// The prototype `prototype` answering a count its size argument bounds
/// ([`Answer::Sized`]).
const fn sized(prototype: Prototype) -> Prototype {
    Prototype { answer: Answer::Sized, ..prototype }
}

/// The prototype of a helper that answers a scalar, which the
/// `get_func_proto` of the program types `programs` admits answers.
const fn offered(programs: fn(u32, u32) -> bool, arguments: &'static [Argument]) -> Prototype {
    Prototype {
        capabilities: 0,
        arguments,
        answer: Answer::Scalar,
        programs: Some(programs),
        sleepable: false,
        attached: None,
    }
}

/// `sk_filter_func_proto`, `tc_cls_act_func_proto`, `cg_skb_func_proto`,
/// `lwt_out_func_proto` and the LWT types that fall back on it,
/// `sk_skb_func_proto`, `flow_dissector_func_proto` and
/// `sk_reuseport_func_proto`: the program types that copy the bytes of the
/// socket buffer they run on (`bpf_skb_load_bytes`).
fn socket_buffer_bytes(program: u32, _: u32) -> bool {
    matches!(
        program,
        SOCKET_FILTER
            | SCHED_CLS
            | SCHED_ACT
            | CGROUP_SKB
            | LWT_IN
            | LWT_OUT
            | LWT_XMIT
            | LWT_SEG6LOCAL
            | SK_SKB
            | FLOW_DISSECTOR
            | SK_REUSEPORT
    )
}

/// `sk_filter_func_proto`, `cg_skb_func_proto` and `sk_reuseport_func_proto`:
/// the program types that copy the bytes at an offset relative to a header
/// of the socket buffer (`bpf_skb_load_bytes_relative`).
fn relative_bytes(program: u32, _: u32) -> bool {
    matches!(program, SOCKET_FILTER | CGROUP_SKB | SK_REUSEPORT)
}

/// `tc_cls_act_func_proto`, `xdp_func_proto` and `lwt_xmit_func_proto`: the
/// program types that compute a checksum difference (`bpf_csum_diff`) and
/// redirect the packet (`bpf_redirect`).
fn checksum(program: u32, _: u32) -> bool {
    matches!(program, SCHED_CLS | SCHED_ACT | XDP | LWT_XMIT)
}

/// `tc_cls_act_func_proto` and `xdp_func_proto`: the program types that
/// read the MTU of a device (`bpf_check_mtu`).
fn mtu(program: u32, _: u32) -> bool {
    matches!(program, SCHED_CLS | SCHED_ACT | XDP)
}

/// `tc_cls_act_func_proto` and `lwt_xmit_func_proto`: the program types that
/// read and write the tunnel metadata of the packet.
fn tunnel(program: u32, _: u32) -> bool {
    matches!(program, SCHED_CLS | SCHED_ACT | LWT_XMIT)
}

/// `xdp_func_proto`: the helpers of an XDP program alone.
fn express_data_path(program: u32, _: u32) -> bool {
    program == XDP
}

/// `kprobe_prog_func_proto`, `tp_prog_func_proto`, `pe_prog_func_proto`,
/// `raw_tp_prog_func_proto` and the tracing and LSM types that fall back on
/// it: the program types that copy the stack of the running task
/// (`bpf_get_stack`).
fn stack_trace(program: u32, _: u32) -> bool {
    matches!(
        program,
        KPROBE | TRACEPOINT | PERF_EVENT | RAW_TRACEPOINT | RAW_TRACEPOINT_WRITABLE | TRACING | LSM
    )
}

/// `cgroup_common_func_proto` and `bpf_lsm_func_proto`: the cgroup hooks
/// whose attach type reads the value the hook returns (`bpf_get_retval`),
/// every cgroup program type past the attach types that leave it out, and
/// an LSM program of `BPF_LSM_CGROUP`.
fn cgroup_retval(program: u32, attach: u32) -> bool {
    match program {
        CGROUP_SKB | CGROUP_SOCK | CGROUP_SOCK_ADDR | SOCK_OPS | CGROUP_DEVICE | CGROUP_SYSCTL
        | CGROUP_SOCKOPT => !matches!(
            attach,
            CGROUP_INET_INGRESS
                | CGROUP_INET_EGRESS
                | CGROUP_SOCK_OPS
                | CGROUP_UDP4_RECVMSG
                | CGROUP_UDP6_RECVMSG
                | CGROUP_UNIX_RECVMSG
                | CGROUP_INET4_GETPEERNAME
                | CGROUP_INET6_GETPEERNAME
                | CGROUP_UNIX_GETPEERNAME
                | CGROUP_INET4_GETSOCKNAME
                | CGROUP_INET6_GETSOCKNAME
                | CGROUP_UNIX_GETSOCKNAME
        ),
        LSM => attach == LSM_CGROUP,
        _ => false,
    }
}

/// `cgroup_common_func_proto` and `bpf_lsm_func_proto`: every cgroup
/// program type, and an LSM program of `BPF_LSM_CGROUP`, read the storage of
/// their cgroup (`bpf_get_local_storage`).
fn cgroup_storage(program: u32, attach: u32) -> bool {
    match program {
        CGROUP_SKB | CGROUP_SOCK | CGROUP_SOCK_ADDR | SOCK_OPS | CGROUP_DEVICE | CGROUP_SYSCTL
        | CGROUP_SOCKOPT => true,
        LSM => attach == LSM_CGROUP,
        _ => false,
    }
}

/// `bpf_prog_has_trampoline`: a tracing program of `fentry`, `fexit`,
/// `fmod_ret` or `fsession`, each of `fentry`, `fexit` and `fsession` on one
/// function or on many (`BPF_TRACE_FENTRY_MULTI`, `BPF_TRACE_FEXIT_MULTI`,
/// `BPF_TRACE_FSESSION_MULTI`), and an LSM program of `BPF_LSM_MAC`.
fn trampoline(program: u32, attach: u32) -> bool {
    match program {
        TRACING => matches!(
            attach,
            TRACE_FENTRY
                | TRACE_FEXIT
                | MODIFY_RETURN
                | TRACE_FSESSION
                | TRACE_FENTRY_MULTI
                | TRACE_FEXIT_MULTI
                | TRACE_FSESSION_MULTI
        ),
        LSM => attach == LSM_MAC,
        _ => false,
    }
}

/// `tracing_prog_func_proto` and `bpf_lsm_func_proto`: a program with a
/// trampoline, and a tracing program of `BPF_TRACE_RAW_TP`, read the
/// arguments of the function it attaches to (`bpf_get_func_arg`,
/// `bpf_get_func_arg_cnt`).
fn function_arguments(program: u32, attach: u32) -> bool {
    trampoline(program, attach) || (program == TRACING && attach == TRACE_RAW_TP)
}

/// `kprobe_prog_func_proto`, `tp_prog_func_proto`, `pe_prog_func_proto` and
/// `raw_tp_prog_func_proto`, `tracing_prog_func_proto` for a program of
/// `BPF_TRACE_RAW_TP` or with a trampoline, and `bpf_lsm_func_proto` for a
/// program with a trampoline: the program types that read the cookie of
/// their link (`bpf_get_attach_cookie`).
fn attach_cookie(program: u32, attach: u32) -> bool {
    match program {
        KPROBE | TRACEPOINT | PERF_EVENT | RAW_TRACEPOINT | RAW_TRACEPOINT_WRITABLE => true,
        TRACING => attach == TRACE_RAW_TP || trampoline(program, attach),
        LSM => trampoline(program, attach),
        _ => false,
    }
}

/// `kprobe_prog_func_proto` and `bpf_tracing_func_proto`, past
/// `check_get_func_ip`: a `kprobe` program, and a tracing program with a
/// trampoline (`bpf_get_func_ip`).
fn function_address(program: u32, attach: u32) -> bool {
    program == KPROBE || (program == TRACING && trampoline(program, attach))
}

/// `tracing_prog_func_proto` for a tracing program of `BPF_TRACE_ITER`: the
/// helpers that write the `struct seq_file` of an iterator
/// (`bpf_seq_printf`, `bpf_seq_write`, `bpf_seq_printf_btf`).
fn iterator(program: u32, attach: u32) -> bool {
    program == TRACING && attach == TRACE_ITER
}

/// `kprobe_prog_func_proto`: the helpers of a `kprobe` program alone
/// (`bpf_override_return`).
fn probe(program: u32, _: u32) -> bool {
    program == KPROBE
}

/// `bpf_tracing_func_proto` and the program types that fall back on it:
/// `kprobe`, tracepoint, `perf_event`, raw tracepoint, tracing and LSM.
fn tracing(program: u32, attach: u32) -> bool {
    stack_trace(program, attach)
}

/// The `perf_event_output` of each `get_func_proto` that answers one:
/// `bpf_skb_event_output_proto` of the socket buffer types,
/// `bpf_xdp_event_output_proto`, `bpf_event_output_data_proto` of the socket,
/// address, `sock_ops`, `sk_msg`, device, `sysctl`, `sockopt` and
/// `sk_lookup` hooks, and the `bpf_perf_event_output_proto` forms of the
/// tracing types.
fn event_output(program: u32, attach: u32) -> bool {
    matches!(
        program,
        SOCKET_FILTER
            | SCHED_CLS
            | SCHED_ACT
            | CGROUP_SKB
            | SK_SKB
            | LWT_IN
            | LWT_OUT
            | LWT_XMIT
            | LWT_SEG6LOCAL
            | XDP
            | CGROUP_SOCK
            | CGROUP_SOCK_ADDR
            | SOCK_OPS
            | SK_MSG
            | CGROUP_DEVICE
            | CGROUP_SYSCTL
            | CGROUP_SOCKOPT
            | SK_LOOKUP
    ) || tracing(program, attach)
}

/// `sysctl_func_proto`: the helpers of a `cgroup/sysctl` program alone.
fn sysctl_hook(program: u32, _: u32) -> bool {
    program == CGROUP_SYSCTL
}

/// The `get_func_proto` of the program types that read the cookie of the
/// socket their context holds (`bpf_get_socket_cookie` through the context).
fn socket_cookie(program: u32, _: u32) -> bool {
    matches!(
        program,
        SOCKET_FILTER
            | SCHED_CLS
            | SCHED_ACT
            | CGROUP_SKB
            | SK_SKB
            | CGROUP_SOCK
            | CGROUP_SOCK_ADDR
            | SOCK_OPS
    )
}

/// `sk_filter_func_proto`, `tc_cls_act_func_proto`, `cg_skb_func_proto` and
/// `sk_skb_func_proto`: the program types that read the owner of the socket
/// of their packet (`bpf_get_socket_uid`).
fn socket_uid(program: u32, _: u32) -> bool {
    matches!(program, SOCKET_FILTER | SCHED_CLS | SCHED_ACT | CGROUP_SKB | SK_SKB)
}

/// `sock_filter_func_proto`, `sock_addr_func_proto`, `sock_ops_func_proto`,
/// `sk_msg_func_proto`, `cg_sockopt_func_proto`, `tc_cls_act_func_proto` and
/// `cg_skb_func_proto`: the program types that read the cookie of the network
/// namespace (`bpf_get_netns_cookie`).
fn netns_cookie(program: u32, _: u32) -> bool {
    matches!(
        program,
        CGROUP_SOCK
            | CGROUP_SOCK_ADDR
            | SOCK_OPS
            | SK_MSG
            | CGROUP_SOCKOPT
            | SCHED_CLS
            | SCHED_ACT
            | CGROUP_SKB
    )
}

/// `tc_cls_act_func_proto`: the helpers of a `tc` program alone.
fn traffic_control(program: u32, _: u32) -> bool {
    matches!(program, SCHED_CLS | SCHED_ACT)
}

/// `tc_cls_act_func_proto` and `lwt_xmit_func_proto`: the program types that
/// update the checksum and the hash of the packet in place.
fn transmit(program: u32, _: u32) -> bool {
    matches!(program, SCHED_CLS | SCHED_ACT | LWT_XMIT)
}

/// `tc_cls_act_func_proto`, `lwt_out_func_proto` and the LWT types that fall
/// back on it: the program types that read the route, the hash and the
/// cgroup class of the packet.
fn route(program: u32, _: u32) -> bool {
    matches!(program, SCHED_CLS | SCHED_ACT | LWT_IN | LWT_OUT | LWT_XMIT | LWT_SEG6LOCAL)
}

/// `tc_cls_act_func_proto` and `cg_skb_func_proto`: the program types that
/// read the cgroup of the socket of their packet and mark its congestion.
fn cgroup_packet(program: u32, _: u32) -> bool {
    matches!(program, SCHED_CLS | SCHED_ACT | CGROUP_SKB)
}

/// `tc_cls_act_func_proto` and `xdp_func_proto`: the program types that
/// look up the forwarding table (`bpf_fib_lookup`).
fn forwarding(program: u32, _: u32) -> bool {
    matches!(program, SCHED_CLS | SCHED_ACT | XDP)
}

/// `sock_ops_func_proto`: the helpers of a `sockops` program alone.
fn socket_operations(program: u32, _: u32) -> bool {
    program == SOCK_OPS
}

/// `sk_msg_func_proto`: the helpers of an `sk_msg` program alone.
fn socket_message(program: u32, _: u32) -> bool {
    program == SK_MSG
}

/// `sk_skb_func_proto`: the helpers of an `sk_skb` program alone.
fn socket_stream(program: u32, _: u32) -> bool {
    program == SK_SKB
}

/// `sk_reuseport_func_proto`: the helpers of an `sk_reuseport` program alone.
fn reuseport(program: u32, _: u32) -> bool {
    program == SK_REUSEPORT
}

/// `sock_addr_func_proto`: the `connect` hooks bind the socket
/// (`bpf_bind`).
fn bind_address(program: u32, attach: u32) -> bool {
    program == CGROUP_SOCK_ADDR && matches!(attach, CGROUP_INET4_CONNECT | CGROUP_INET6_CONNECT)
}

/// `sock_filter_func_proto` for the hook that creates a socket,
/// `sock_addr_func_proto` for the hooks of a socket address and
/// `sock_ops_func_proto`: the program types that read and write the options
/// of the socket their context names (`bpf_getsockopt`, `bpf_setsockopt`).
fn socket_options(program: u32, attach: u32) -> bool {
    match program {
        CGROUP_SOCK => attach == CGROUP_INET_SOCK_CREATE,
        CGROUP_SOCK_ADDR => matches!(
            attach,
            CGROUP_INET4_BIND
                | CGROUP_INET6_BIND
                | CGROUP_INET4_CONNECT
                | CGROUP_INET6_CONNECT
                | CGROUP_UNIX_CONNECT
                | CGROUP_UDP4_RECVMSG
                | CGROUP_UDP6_RECVMSG
                | CGROUP_UNIX_RECVMSG
                | CGROUP_UDP4_SENDMSG
                | CGROUP_UDP6_SENDMSG
                | CGROUP_UNIX_SENDMSG
                | CGROUP_INET4_GETPEERNAME
                | CGROUP_INET6_GETPEERNAME
                | CGROUP_INET4_GETSOCKNAME
                | CGROUP_INET6_GETSOCKNAME
        ),
        SOCK_OPS => true,
        _ => false,
    }
}

/// `syscall_prog_func_proto`: the helpers of a `syscall` program alone.
fn system_call(program: u32, _: u32) -> bool {
    program == SYSCALL
}

/// `cg_skb_func_proto`, `sock_addr_func_proto`, `sock_ops_func_proto`,
/// `sk_msg_func_proto`, `cg_sockopt_func_proto` and `bpf_lsm_func_proto`
/// (`bpf_sk_storage_get_proto`, `bpf_sk_storage_delete_proto`), and
/// `tracing_prog_func_proto` for a tracing program of `BPF_TRACE_RAW_TP` or
/// `BPF_TRACE_ITER`, which `bpf_sk_storage_tracing_allowed` admits whatever
/// the program attaches to: the program types that delete the storage of a
/// socket (`bpf_sk_storage_delete`).
fn socket_storage(program: u32, attach: u32) -> bool {
    match program {
        CGROUP_SKB | CGROUP_SOCK_ADDR | SOCK_OPS | SK_MSG | CGROUP_SOCKOPT | LSM => true,
        TRACING => {
            matches!(attach, TRACE_RAW_TP | TRACE_ITER | TRACE_FENTRY | TRACE_FEXIT | TRACE_FSESSION)
        }
        _ => false,
    }
}

/// `bpf_sk_storage_tracing_allowed` of the tracing forms
/// (`bpf_sk_storage_get_tracing_proto`, `.allowed`): a tracing program of
/// `BPF_TRACE_FENTRY`, `BPF_TRACE_FEXIT` or `BPF_TRACE_FSESSION` reads the
/// storage of a socket where the function it attaches to lies outside the
/// `bpf_sk_storage` functions (`strncmp` of `attach_func_name`), and every
/// other program type the prototype answers reads it whatever it attaches
/// to.
fn socket_storage_target(program: u32, attach: u32, target: Option<&str>) -> bool {
    program != TRACING
        || !matches!(attach, TRACE_FENTRY | TRACE_FEXIT | TRACE_FSESSION)
        || target.is_some_and(|target| !target.starts_with("bpf_sk_storage"))
}

/// [`socket_storage`] and `sock_filter_func_proto`, which answers
/// `bpf_sk_storage_get_cg_sock_proto` to the program type whose context is
/// the socket (`BPF_PROG_TYPE_CGROUP_SOCK`): the program types that read the
/// storage of a socket (`bpf_sk_storage_get`).
fn socket_storage_get(program: u32, attach: u32) -> bool {
    program == CGROUP_SOCK || socket_storage(program, attach)
}

/// `cg_skb_func_proto` and `tc_cls_act_func_proto`: the program types that
/// read the full socket of a socket (`bpf_sk_fullsock`).
fn full_socket(program: u32, _: u32) -> bool {
    matches!(program, CGROUP_SKB | SCHED_CLS | SCHED_ACT)
}

/// `cg_skb_func_proto`, `tc_cls_act_func_proto`, `sock_ops_func_proto` and
/// `cg_sockopt_func_proto`: the program types that read the TCP socket of a
/// socket (`bpf_tcp_sock`).
fn tcp_socket(program: u32, _: u32) -> bool {
    matches!(program, CGROUP_SKB | SCHED_CLS | SCHED_ACT | SOCK_OPS | CGROUP_SOCKOPT)
}

/// `bpf_sk_base_func_proto`, which `sock_addr_func_proto`,
/// `sk_filter_func_proto` (and `cg_skb_func_proto` past it),
/// `tc_cls_act_func_proto`, `xdp_func_proto`, `sock_ops_func_proto`,
/// `sk_msg_func_proto`, `sk_skb_func_proto`, `flow_dissector_func_proto`,
/// `lwt_out_func_proto` (and the LWT types past it) and
/// `sk_lookup_func_proto` fall back on, and `tracing_prog_func_proto`, which
/// a tracing program, an LSM program (`bpf_lsm_func_proto`) and a `syscall`
/// program (`syscall_prog_func_proto`) fall back on: the program types that
/// read a socket as the socket of a kind (`bpf_skc_to_tcp_sock` and the
/// rest of `BPF_FUNC_skc_to_*`).
fn socket_cast(program: u32, _: u32) -> bool {
    matches!(
        program,
        SOCKET_FILTER
            | CGROUP_SKB
            | CGROUP_SOCK_ADDR
            | SCHED_CLS
            | SCHED_ACT
            | XDP
            | SOCK_OPS
            | SK_MSG
            | SK_SKB
            | FLOW_DISSECTOR
            | LWT_IN
            | LWT_OUT
            | LWT_XMIT
            | LWT_SEG6LOCAL
            | SK_LOOKUP
            | TRACING
            | LSM
            | SYSCALL
    )
}

/// A prototype of `BPF_FUNC_skc_to_*` (`bpf_skc_to_tcp_sock_proto` and the
/// rest): the socket the call passes (`ARG_PTR_TO_BTF_ID_SOCK_COMMON`), read
/// as the kernel struct `object` (`RET_PTR_TO_BTF_ID_OR_NULL`,
/// `ret_btf_id`), for the loader that holds `CAP_PERFMON`
/// (`bpf_sk_base_func_proto`).
const fn socket_of(object: &'static str) -> Prototype {
    Prototype {
        capabilities: CAP_PERFMON,
        arguments: &[SockCommon],
        answer: Answer::Btf(object),
        programs: Some(socket_cast),
        sleepable: false,
        attached: None,
    }
}

/// The prototype of a helper that answers a scalar, which the
/// `get_func_proto` of the program types, expected attach types and attach
/// targets `attached` admits answers.
const fn targeted(
    attached: fn(u32, u32, Option<&str>) -> bool,
    arguments: &'static [Argument],
) -> Prototype {
    Prototype {
        capabilities: 0,
        arguments,
        answer: Answer::Scalar,
        programs: None,
        sleepable: false,
        attached: Some(attached),
    }
}

/// `tracing_prog_func_proto`, which a tracing program, an LSM program
/// (`bpf_lsm_func_proto`) and a `syscall` program (`syscall_prog_func_proto`)
/// fall back on, and `sk_reuseport_func_proto`: the program types that read
/// the cookie of the socket the call passes
/// (`bpf_get_socket_ptr_cookie_proto`).
fn socket_pointer_cookie(program: u32, _: u32) -> bool {
    matches!(program, TRACING | LSM | SYSCALL | SK_REUSEPORT)
}

/// `bpf_lsm_locked_sockopt_hooks` and `bpf_lsm_unlocked_sockopt_hooks`
/// (`kernel/bpf/bpf_lsm.c`): the hooks whose `lsm_cgroup` program reads and
/// writes the options of a socket.
const SOCKOPT_LSM_HOOKS: &[&str] = &[
    "inet_conn_established",
    "inet_csk_clone",
    "sock_graft",
    "socket_post_create",
    "socket_socketpair",
];

/// `bpf_iter_tcp_get_func_proto` and `bpf_iter_unix_get_func_proto`, which
/// `bpf_iter_get_func_proto` reads off the target of an `iter` program,
/// `bpf_lsm_func_proto` for an `lsm_cgroup` program of a hook of
/// [`SOCKOPT_LSM_HOOKS`], and `cg_sockopt_func_proto` for
/// `BPF_CGROUP_SETSOCKOPT`: the programs that read and write the options of
/// the socket the call passes (`bpf_sk_getsockopt_proto`,
/// `bpf_sk_setsockopt_proto`, `bpf_unlocked_sk_getsockopt_proto`,
/// `bpf_unlocked_sk_setsockopt_proto`).
fn socket_pointer_options(program: u32, attach: u32, target: Option<&str>) -> bool {
    match program {
        TRACING => attach == TRACE_ITER && matches!(target, Some("tcp" | "unix")),
        LSM => attach == LSM_CGROUP && target.is_some_and(|hook| SOCKOPT_LSM_HOOKS.contains(&hook)),
        CGROUP_SOCKOPT => attach == CGROUP_SETSOCKOPT,
        _ => false,
    }
}

/// `may_update_sockmap` for `BPF_FUNC_map_update_elem`: the programs that
/// write a map of sockets (`cannot update sockmap in this context`), an
/// `iter` program and the `sk_reuseport` and `sk_lookup` program types.
fn socket_map_update(program: u32, attach: u32) -> bool {
    match program {
        TRACING => attach == TRACE_ITER,
        SK_REUSEPORT | SK_LOOKUP => true,
        _ => false,
    }
}

/// `may_update_sockmap` for `BPF_FUNC_map_delete_elem`: the programs of
/// [`socket_map_update`] and the `sockops` program type, which writes a map
/// of sockets through its own helpers alone.
fn socket_map_delete(program: u32, attach: u32) -> bool {
    program == SOCK_OPS || socket_map_update(program, attach)
}

/// The helpers `bpf_base_func_proto` answers to every program type, with the
/// capabilities the loader holds for each (`bpf_token_capable` before each
/// switch of the function), the type of each argument of its prototype and
/// its answer.
const HELPERS: &[(&str, Prototype)] = &[
    // The helpers every loader calls.
    (
        "map_lookup_elem",
        Prototype {
            capabilities: 0,
            arguments: &[Map, MapKey],
            answer: Answer::MapValue,
            programs: None,
            sleepable: false,
            attached: None,
        },
    ),
    ("map_update_elem", scalar(0, &[Map, MapKey, MapValue, Anything])),
    ("map_delete_elem", scalar(0, &[Map, MapKey])),
    ("map_push_elem", scalar(0, &[Map, MapValue, Anything])),
    ("map_pop_elem", scalar(0, &[Map, MapValueWritten])),
    ("map_peek_elem", scalar(0, &[Map, MapValueWritten])),
    ("tail_call", scalar(0, &[Ctx, Map, Anything])),
    ("ringbuf_output", scalar(0, &[Map, Read, SizeOrZero, Anything])),
    ("ringbuf_query", scalar(0, &[Map, Anything])),
    ("get_prandom_u32", scalar(0, &[])),
    ("get_smp_processor_id", scalar(0, &[])),
    ("get_numa_node_id", scalar(0, &[])),
    ("ktime_get_ns", scalar(0, &[])),
    ("ktime_get_boot_ns", scalar(0, &[])),
    ("ktime_get_tai_ns", scalar(0, &[])),
    ("get_current_pid_tgid", scalar(0, &[])),
    ("get_current_uid_gid", scalar(0, &[])),
    ("get_ns_current_pid_tgid", scalar(0, &[Anything, Anything, Written, Size])),
    ("strncmp", scalar(0, &[Read, Size, ConstStr])),
    // The helpers of `CAP_BPF`.
    ("jiffies64", scalar(CAP_BPF, &[])),
    ("get_current_cgroup_id", scalar(CAP_BPF, &[])),
    ("get_current_ancestor_cgroup_id", scalar(CAP_BPF, &[Anything])),
    ("strtol", scalar(CAP_BPF, &[Read, Size, Anything, Output(8)])),
    ("strtoul", scalar(CAP_BPF, &[Read, Size, Anything, Output(8)])),
    ("loop", scalar(CAP_BPF, &[Anything, LOOP_CALLBACK, StackOrNull, Anything])),
    ("for_each_map_elem", scalar(CAP_BPF, &[Map, EACH_CALLBACK, StackOrNull, Anything])),
    // The timer helpers of `bpf_base_func_proto` past its `CAP_BPF` gate: the
    // timer the call names stands in a map value (`ARG_PTR_TO_TIMER`), and
    // `bpf_timer_set_callback` arms a local function of the program the
    // kernel walks later as a root of its own frame chain, from the map, the
    // key and the value the timer belongs to.
    ("timer_init", scalar(CAP_BPF, &[Timer, Map, Anything])),
    ("timer_set_callback", scalar(CAP_BPF, &[Timer, TIMER_CALLBACK])),
    ("timer_start", scalar(CAP_BPF, &[Timer, Anything, Anything])),
    ("timer_cancel", scalar(CAP_BPF, &[Timer])),
    // The per-CPU helpers of `bpf_base_func_proto` past its `CAP_BPF` gate:
    // the copy of one CPU (`bpf_per_cpu_ptr`, null past `nr_cpu_ids`) or of
    // the current CPU (`bpf_this_cpu_ptr`) of a per-CPU kernel variable.
    (
        "per_cpu_ptr",
        Prototype {
            capabilities: CAP_BPF,
            arguments: &[PerCpu, Anything],
            answer: Answer::PerCpu { nullable: true },
            programs: None,
            sleepable: false,
            attached: None,
        },
    ),
    (
        "this_cpu_ptr",
        Prototype {
            capabilities: CAP_BPF,
            arguments: &[PerCpu],
            answer: Answer::PerCpu { nullable: false },
            programs: None,
            sleepable: false,
            attached: None,
        },
    ),
    // The helpers of `CAP_PERFMON`.
    ("trace_printk", scalar(CAP_BPF | CAP_PERFMON, &[Read, Size])),
    ("get_current_task", scalar(CAP_BPF | CAP_PERFMON, &[])),
    ("get_current_task_btf", scalar(CAP_BPF | CAP_PERFMON, &[])),
    ("get_current_comm", scalar(CAP_BPF | CAP_PERFMON, &[Written, Size])),
    ("probe_read_user", scalar(CAP_BPF | CAP_PERFMON, &[Written, SizeOrZero, Anything])),
    ("probe_read_kernel", scalar(CAP_BPF | CAP_PERFMON, &[Written, SizeOrZero, Anything])),
    ("probe_read_user_str", sized(scalar(CAP_BPF | CAP_PERFMON, &[Written, SizeOrZero, Anything]))),
    (
        "probe_read_kernel_str",
        sized(scalar(CAP_BPF | CAP_PERFMON, &[Written, SizeOrZero, Anything])),
    ),
    ("send_signal", scalar(CAP_BPF | CAP_PERFMON, &[Anything])),
    ("send_signal_thread", scalar(CAP_BPF | CAP_PERFMON, &[Anything])),
    ("get_branch_snapshot", scalar(CAP_BPF | CAP_PERFMON, &[Written, SizeOrZero, Anything])),
    ("trace_vprintk", scalar(CAP_BPF | CAP_PERFMON, &[Read, Size, ReadOrNull, SizeOrZero])),
    // `bpf_snprintf_proto`: the buffer the call writes, null among them, of
    // its size argument, zero among them, the format a constant string, and
    // the frame array of the arguments, null among them, of its size.
    (
        "snprintf",
        scalar(
            CAP_BPF | CAP_PERFMON,
            &[WrittenOrNull, SizeOrZero, ConstStr, ReadOrNull, SizeOrZero],
        ),
    ),
    // `bpf_task_pt_regs_proto`: the task the call passes
    // (`btf_tracing_ids[BTF_TRACING_TYPE_TASK]`), and the `struct pt_regs` of
    // that task the kernel answers (`RET_PTR_TO_BTF_ID`,
    // `bpf_task_pt_regs_ids`).
    (
        "task_pt_regs",
        Prototype {
            capabilities: CAP_BPF | CAP_PERFMON,
            arguments: &[Btf("task_struct")],
            answer: Answer::BtfObject("pt_regs"),
            programs: None,
            sleepable: false,
            attached: None,
        },
    ),
    // The helpers of `CAP_PERFMON` that `bpf_base_func_proto` answers to a
    // sleepable program alone.
    ("copy_from_user", sleeping(CAP_BPF | CAP_PERFMON, &[Written, SizeOrZero, Anything])),
    // The helpers the `get_func_proto` of a program type answers past
    // `bpf_base_func_proto`.
    ("skb_load_bytes", offered(socket_buffer_bytes, &[Ctx, Anything, Written, Size])),
    ("skb_load_bytes_relative", offered(relative_bytes, &[Ctx, Anything, Written, Size, Anything])),
    ("csum_diff", offered(checksum, &[ReadOrNull, SizeOrZero, ReadOrNull, SizeOrZero, Anything])),
    ("redirect", offered(checksum, &[Anything, Anything])),
    ("check_mtu", offered(mtu, &[Ctx, Anything, Fixed(4), Anything, Anything])),
    ("skb_get_tunnel_key", offered(tunnel, &[Ctx, Written, Size, Anything])),
    ("skb_set_tunnel_key", offered(tunnel, &[Ctx, Read, Size, Anything])),
    ("skb_get_tunnel_opt", offered(tunnel, &[Ctx, Written, Size])),
    ("skb_set_tunnel_opt", offered(tunnel, &[Ctx, Read, Size])),
    ("redirect_map", offered(express_data_path, &[Map, Anything, Anything])),
    ("xdp_get_buff_len", offered(express_data_path, &[Ctx])),
    ("get_stack", sized(offered(stack_trace, &[Ctx, Written, SizeOrZero, Anything]))),
    ("get_retval", offered(cgroup_retval, &[])),
    ("set_retval", offered(cgroup_retval, &[Anything])),
    (
        "get_local_storage",
        Prototype {
            capabilities: 0,
            arguments: &[Map, Zero],
            answer: Answer::Storage,
            programs: Some(cgroup_storage),
            sleepable: false,
            attached: None,
        },
    ),
    ("get_attach_cookie", offered(attach_cookie, &[Ctx])),
    ("get_func_ip", offered(function_address, &[Ctx])),
    ("get_func_arg", offered(function_arguments, &[Ctx, Anything, Fixed(8)])),
    ("get_func_ret", offered(trampoline, &[Ctx, Fixed(8)])),
    ("get_func_arg_cnt", offered(function_arguments, &[Ctx])),
    ("override_return", offered(probe, &[Ctx, Anything])),
    ("get_stackid", offered(stack_trace, &[Ctx, Map, Anything])),
    ("perf_event_read_value", offered(tracing, &[Map, Anything, Written, Size])),
    ("probe_read", offered(tracing, &[Written, SizeOrZero, Anything])),
    ("probe_read_str", sized(offered(tracing, &[Written, SizeOrZero, Anything]))),
    ("perf_event_output", offered(event_output, &[Ctx, Map, Anything, Read, SizeOrZero])),
    // `bpf_seq_printf_proto`, `bpf_seq_write_proto` and
    // `bpf_seq_printf_btf_proto`: the `struct seq_file` of the iterator
    // (`btf_seq_file_ids`), then the bytes the call reads (`ARG_PTR_TO_MEM |
    // MEM_RDONLY`) and their size, the format of `bpf_seq_printf` above zero
    // bytes and its arguments null or a size of zero among them.
    ("seq_printf", offered(iterator, &[Btf("seq_file"), Read, Size, ReadOrNull, SizeOrZero])),
    ("seq_write", offered(iterator, &[Btf("seq_file"), Read, SizeOrZero])),
    ("seq_printf_btf", offered(iterator, &[Btf("seq_file"), Read, SizeOrZero, Anything])),
    ("sysctl_get_name", offered(sysctl_hook, &[Ctx, Written, Size, Anything])),
    ("sysctl_get_current_value", offered(sysctl_hook, &[Ctx, Written, Size])),
    ("sysctl_get_new_value", offered(sysctl_hook, &[Ctx, Written, Size])),
    ("sysctl_set_new_value", offered(sysctl_hook, &[Ctx, Read, Size])),
    ("get_socket_cookie", offered(socket_cookie, &[Ctx])),
    ("get_socket_uid", offered(socket_uid, &[Ctx])),
    ("get_netns_cookie", offered(netns_cookie, &[ContextOrNull])),
    ("redirect_peer", offered(traffic_control, &[Anything, Anything])),
    ("redirect_neigh", offered(traffic_control, &[Anything, ReadOrNull, SizeOrZero, Anything])),
    ("set_hash", offered(traffic_control, &[Ctx, Anything])),
    ("skb_set_tstamp", offered(traffic_control, &[Ctx, Anything, Anything])),
    ("skb_get_xfrm_state", offered(traffic_control, &[Ctx, Anything, Written, Size, Anything])),
    ("csum_update", offered(transmit, &[Ctx, Anything])),
    ("csum_level", offered(transmit, &[Ctx, Anything])),
    ("set_hash_invalid", offered(transmit, &[Ctx])),
    ("get_route_realm", offered(route, &[Ctx])),
    ("get_hash_recalc", offered(route, &[Ctx])),
    ("get_cgroup_classid", offered(route, &[Ctx])),
    ("skb_under_cgroup", offered(route, &[Ctx, Map, Anything])),
    ("skb_cgroup_id", offered(cgroup_packet, &[Ctx])),
    ("skb_ancestor_cgroup_id", offered(cgroup_packet, &[Ctx, Anything])),
    ("skb_ecn_set_ce", offered(cgroup_packet, &[Ctx])),
    ("fib_lookup", offered(forwarding, &[Ctx, Written, Size, Anything])),
    ("xdp_load_bytes", offered(express_data_path, &[Ctx, Anything, Written, Size])),
    ("xdp_store_bytes", offered(express_data_path, &[Ctx, Anything, Read, Size])),
    ("sock_ops_cb_flags_set", offered(socket_operations, &[Ctx, Anything])),
    ("reserve_hdr_opt", offered(socket_operations, &[Ctx, Anything, Anything])),
    ("load_hdr_opt", offered(socket_operations, &[Ctx, Written, Size, Anything])),
    ("sock_map_update", offered(socket_operations, &[Ctx, Map, MapKey, Anything])),
    ("sock_hash_update", offered(socket_operations, &[Ctx, Map, MapKey, Anything])),
    ("msg_redirect_map", offered(socket_message, &[Ctx, Map, Anything, Anything])),
    ("msg_redirect_hash", offered(socket_message, &[Ctx, Map, MapKey, Anything])),
    ("msg_apply_bytes", offered(socket_message, &[Ctx, Anything])),
    ("msg_cork_bytes", offered(socket_message, &[Ctx, Anything])),
    ("sk_redirect_map", offered(socket_stream, &[Ctx, Map, Anything, Anything])),
    ("sk_redirect_hash", offered(socket_stream, &[Ctx, Map, MapKey, Anything])),
    ("sk_select_reuseport", offered(reuseport, &[Ctx, Map, MapKey, Anything])),
    ("bind", offered(bind_address, &[Ctx, Read, Size])),
    // `bpf_sk_storage_get_proto` and `bpf_sk_storage_delete_proto`: the
    // storage of the socket the call passes, in the socket storage map it
    // names, which `bpf_sk_storage_get` answers null or the value of
    // (`RET_PTR_TO_MAP_VALUE_OR_NULL`), from the initial value the call
    // passes or null.
    (
        "sk_storage_get",
        Prototype {
            capabilities: 0,
            arguments: &[Map, SockCommon, MapValueOrNull, Anything],
            answer: Answer::MapValue,
            programs: Some(socket_storage_get),
            sleepable: false,
            attached: Some(socket_storage_target),
        },
    ),
    (
        "sk_storage_delete",
        Prototype {
            attached: Some(socket_storage_target),
            ..offered(socket_storage, &[Map, SockCommon])
        },
    ),
    // `bpf_sk_fullsock_proto` and `bpf_tcp_sock_proto`: the full socket and
    // the TCP socket of the socket the call passes, which the kernel answers
    // null or the socket of its register type
    // (`RET_PTR_TO_SOCKET_OR_NULL`, `RET_PTR_TO_TCP_SOCK_OR_NULL`).
    (
        "sk_fullsock",
        Prototype {
            capabilities: 0,
            arguments: &[SockArg],
            answer: Answer::Socket(Sock { common: false, tcp: false, nullable: true }),
            programs: Some(full_socket),
            sleepable: false,
            attached: None,
        },
    ),
    (
        "tcp_sock",
        Prototype {
            capabilities: 0,
            arguments: &[SockArg],
            answer: Answer::Socket(Sock { common: false, tcp: true, nullable: true }),
            programs: Some(tcp_socket),
            sleepable: false,
            attached: None,
        },
    ),
    // `bpf_skc_to_tcp6_sock_proto`, `bpf_skc_to_tcp_sock_proto`,
    // `bpf_skc_to_tcp_timewait_sock_proto`, `bpf_skc_to_tcp_request_sock_proto`,
    // `bpf_skc_to_udp6_sock_proto` and `bpf_skc_to_unix_sock_proto`
    // (`btf_sock_ids`, `net/core/filter.c`).
    ("skc_to_tcp6_sock", socket_of("tcp6_sock")),
    ("skc_to_tcp_sock", socket_of("tcp_sock")),
    ("skc_to_tcp_timewait_sock", socket_of("tcp_timewait_sock")),
    ("skc_to_tcp_request_sock", socket_of("tcp_request_sock")),
    ("skc_to_udp6_sock", socket_of("udp6_sock")),
    ("skc_to_unix_sock", socket_of("unix_sock")),
    // `bpf_sock_create_getsockopt_proto`, `bpf_sock_addr_getsockopt_proto`
    // and `bpf_sock_ops_getsockopt_proto`: the option the call reads lands in
    // `ARG_PTR_TO_UNINIT_MEM` of `ARG_MEM_SIZE` bytes; the `setsockopt`
    // prototypes read it from `ARG_PTR_TO_MEM | MEM_RDONLY`.
    ("getsockopt", offered(socket_options, &[Ctx, Anything, Anything, Written, Size])),
    ("setsockopt", offered(socket_options, &[Ctx, Anything, Anything, Read, Size])),
    ("sys_bpf", offered(system_call, &[Anything, Read, Size])),
    ("sys_close", offered(system_call, &[Anything])),
    ("btf_find_by_name_kind", offered(system_call, &[Read, Size, Anything, Anything])),
    // The forms `get_func_proto` answers past the first entry of a helper
    // above, read off the program type and the target of the program: a
    // call holds the first form whose arguments it satisfies, and the root
    // reads that form against the program ([`forms`]).
    ("get_socket_cookie", offered(socket_pointer_cookie, &[SockCommonOrNull])),
    (
        "getsockopt",
        targeted(socket_pointer_options, &[SockCommon, Anything, Anything, Written, Size]),
    ),
    ("setsockopt", targeted(socket_pointer_options, &[SockCommon, Anything, Anything, Read, Size])),
    // `resolve_map_arg_type` and `may_update_sockmap`: the value argument of
    // a map of sockets reads as `ARG_PTR_TO_BTF_ID_SOCK_COMMON`, for the
    // programs that write such a map.
    ("map_update_elem", offered(socket_map_update, &[SocketMap, MapKey, SockCommon, Anything])),
    ("map_delete_elem", offered(socket_map_delete, &[SocketMap, MapKey])),
];

/// `BTF_KFUNC_HOOK_TRACING` (`bpf_prog_type_to_kfunc_hook`): the program
/// types whose kfuncs the kernel reads off the sets it registers for
/// `BPF_PROG_TYPE_TRACING`.
fn tracing_hook(program: u32) -> bool {
    matches!(program, TRACING | TRACEPOINT | RAW_TRACEPOINT | PERF_EVENT | LSM)
}

/// `session_kfunc_set_ids` (`kernel/trace/bpf_trace.c`), which the kernel
/// registers for the `kprobe` and the tracing hooks behind
/// `bpf_session_filter`: a `kprobe` program of a session
/// (`is_kprobe_session`, `is_uprobe_session`) and a tracing program of
/// `fsession` (`is_trace_fsession`).
fn session(program: u32, attach: u32) -> bool {
    match program {
        KPROBE => matches!(attach, TRACE_KPROBE_SESSION | TRACE_UPROBE_SESSION),
        TRACING => matches!(attach, TRACE_FSESSION | TRACE_FSESSION_MULTI),
        _ => false,
    }
}

/// `generic_btf_ids` (`kernel/bpf/helpers.c`), which `kfunc_init` registers
/// for `BPF_PROG_TYPE_TRACING`, `BPF_PROG_TYPE_SCHED_CLS`,
/// `BPF_PROG_TYPE_XDP`, `BPF_PROG_TYPE_STRUCT_OPS`, `BPF_PROG_TYPE_SYSCALL`
/// and `BPF_PROG_TYPE_CGROUP_SKB`: the hooks of those types
/// (`bpf_prog_type_to_kfunc_hook`), `BTF_KFUNC_HOOK_TRACING` and
/// `BTF_KFUNC_HOOK_CGROUP` covering every program type they hold.
fn generic(program: u32, _: u32) -> bool {
    matches!(
        program,
        SCHED_CLS
            | XDP
            | STRUCT_OPS
            | SYSCALL
            | CGROUP_SKB
            | CGROUP_SOCK
            | CGROUP_DEVICE
            | CGROUP_SOCK_ADDR
            | CGROUP_SOCKOPT
            | CGROUP_SYSCTL
            | SOCK_OPS
    ) || tracing_hook(program)
}

/// `bpf_testmod_check_kfunc_ids` (`bpf_testmod.c`), which the module
/// registers for the `tc`, tracing, `syscall` and `struct_ops` hooks.
fn module_set(program: u32, _: u32) -> bool {
    matches!(program, SCHED_CLS | SYSCALL | STRUCT_OPS) || tracing_hook(program)
}

/// `bpf_test_modorder_kfunc_x_ids` and `bpf_test_modorder_kfunc_y_ids`
/// (`bpf_test_modorder_x.c`, `bpf_test_modorder_y.c`), which each module
/// registers for the `tc` hook alone (`BTF_KFUNC_HOOK_TC`).
fn classifier(program: u32, _: u32) -> bool {
    program == SCHED_CLS
}

/// The prototype of a kfunc that answers a scalar or nothing: the kernel
/// admits a kfunc call to a loader that holds `CAP_BPF`
/// (`add_subprog_and_kfunc`) and the capabilities of its flags
/// (`KF_PERFMON`, `KF_DESTRUCTIVE`), to the program types the hooks of its
/// sets answer (`btf_kfunc_flags`, `None` for `BTF_KFUNC_HOOK_COMMON`), and
/// to a program the loader loads with `BPF_F_SLEEPABLE` alone where it
/// carries `KF_SLEEPABLE`.
const fn kfunc(
    capabilities: u8,
    programs: Option<fn(u32, u32) -> bool>,
    sleepable: bool,
    arguments: &'static [Argument],
) -> Prototype {
    Prototype {
        capabilities: CAP_BPF | capabilities,
        arguments,
        answer: Answer::Scalar,
        programs,
        sleepable,
        attached: None,
    }
}

/// The bytes of `struct prog_test_pass1` (`bpf_testmod_kfunc.h`): `x0` and the
/// three nested `int` members of `x1`.
const PROG_TEST_PASS1: u64 = 16;

/// The kfuncs whose prototype the analysis reads, each with the flags the
/// kernel registers it with, the hooks of its sets and the kind of each
/// parameter its BTF gives (`get_kfunc_ptr_arg_type`).
const KFUNCS: &[(&str, Prototype)] = &[
    // `common_btf_ids` (`kernel/bpf/helpers.c`), which every program type
    // answers: the string kfuncs of `KF_PERFMON`, each string `__ign`.
    ("bpf_strcmp", kfunc(CAP_PERFMON, None, false, &[Ignored, Ignored])),
    ("bpf_strcasecmp", kfunc(CAP_PERFMON, None, false, &[Ignored, Ignored])),
    ("bpf_strncasecmp", kfunc(CAP_PERFMON, None, false, &[Ignored, Ignored, Integer])),
    ("bpf_strchr", kfunc(CAP_PERFMON, None, false, &[Ignored, Integer])),
    ("bpf_strchrnul", kfunc(CAP_PERFMON, None, false, &[Ignored, Integer])),
    ("bpf_strnchr", kfunc(CAP_PERFMON, None, false, &[Ignored, Integer, Integer])),
    ("bpf_strrchr", kfunc(CAP_PERFMON, None, false, &[Ignored, Integer])),
    ("bpf_strlen", kfunc(CAP_PERFMON, None, false, &[Ignored])),
    ("bpf_strnlen", kfunc(CAP_PERFMON, None, false, &[Ignored, Integer])),
    ("bpf_strspn", kfunc(CAP_PERFMON, None, false, &[Ignored, Ignored])),
    ("bpf_strcspn", kfunc(CAP_PERFMON, None, false, &[Ignored, Ignored])),
    ("bpf_strstr", kfunc(CAP_PERFMON, None, false, &[Ignored, Ignored])),
    ("bpf_strcasestr", kfunc(CAP_PERFMON, None, false, &[Ignored, Ignored])),
    ("bpf_strnstr", kfunc(CAP_PERFMON, None, false, &[Ignored, Ignored, Integer])),
    ("bpf_strncasestr", kfunc(CAP_PERFMON, None, false, &[Ignored, Ignored, Integer])),
    // `common_btf_ids`: `bpf_rdonly_cast` of `KF_PERFMON` takes `const void
    // *obj__ign` unread and the BTF id `u32 btf_id__k` as a known constant,
    // and answers the object that id names ([`Answer::Cast`]).
    (
        "bpf_rdonly_cast",
        Prototype {
            capabilities: CAP_BPF | CAP_PERFMON,
            arguments: &[Ignored, Constant],
            answer: Answer::Cast,
            programs: None,
            sleepable: false,
            attached: None,
        },
    ),
    // `common_btf_ids`: `void *dst, u32 dst__sz` reads as `KF_ARG_PTR_TO_MEM`
    // with its size, and the user address `__ign`.
    (
        "bpf_copy_from_user_str",
        kfunc(CAP_PERFMON, None, true, &[Memory, SizeOrZero, Ignored, Integer]),
    ),
    // `common_btf_ids`: the stream kfuncs of `KF_PERFMON`, whose program
    // auxiliary data `KF_IMPLICIT_ARGS` passes apart from the registers;
    // `const char *fmt__str` reads as a constant string, and `const void
    // *args, u32 len__sz` as `KF_ARG_PTR_TO_MEM` with its size, zero among
    // them.
    (
        "bpf_stream_vprintk",
        kfunc(CAP_PERFMON, None, false, &[Integer, ConstStr, Memory, SizeOrZero]),
    ),
    ("bpf_stream_print_stack", kfunc(CAP_PERFMON, None, false, &[Integer])),
    // `common_btf_ids`: the trigger of the `bpf_trigger_tp` tracepoint, and
    // the kfuncs that open and close the regions of [`REGIONS`].
    ("bpf_modify_return_test_tp", kfunc(0, None, false, &[Integer])),
    ("bpf_rcu_read_lock", kfunc(0, None, false, &[])),
    ("bpf_rcu_read_unlock", kfunc(0, None, false, &[])),
    ("bpf_preempt_disable", kfunc(0, None, false, &[])),
    ("bpf_preempt_enable", kfunc(0, None, false, &[])),
    // The kfunc that deactivates a timer of a map value (`ARG_PTR_TO_TIMER`
    // of a kfunc), registered with no flags for every program type.
    ("bpf_timer_cancel_async", kfunc(0, None, false, &[Timer])),
    // `arena_kfuncs` (`kernel/bpf/arena.c`), which the kernel registers for
    // `BPF_PROG_TYPE_UNSPEC`, every program type: `void *p__map` reads as
    // the map the program names, the arena address `__ign`, and the page
    // count, the node and the flags as scalars; `bpf_arena_alloc_pages`
    // answers an arena address (`KF_ARENA_RET`), a scalar of the program.
    ("bpf_arena_alloc_pages", kfunc(0, None, false, &[AnyMap, Ignored, Integer, Integer, Integer])),
    ("bpf_arena_free_pages", kfunc(0, None, false, &[AnyMap, Ignored, Integer])),
    ("bpf_arena_reserve_pages", kfunc(0, None, false, &[AnyMap, Ignored, Integer])),
    // `generic_btf_ids`: `bpf_throw`, registered with no flags, which
    // unwinds every frame and leaves the program with its cookie.
    (
        "bpf_throw",
        Prototype {
            capabilities: CAP_BPF,
            arguments: &[Integer],
            answer: Answer::Exit,
            programs: Some(generic),
            sleepable: false,
            attached: None,
        },
    ),
    // `session_kfunc_set_ids`: `void *ctx` reads as `KF_ARG_PTR_TO_CTX`, and
    // the cookie answers the 8 writable bytes of `PTR_TO_MEM`.
    ("bpf_session_is_return", kfunc(0, Some(session), false, &[Ctx])),
    (
        "bpf_session_cookie",
        Prototype {
            capabilities: CAP_BPF,
            arguments: &[Ctx],
            answer: Answer::Memory { bytes: 8, writable: true },
            programs: Some(session),
            sleepable: false,
            attached: None,
        },
    ),
    // `bpf_map_iter_kfunc_ids` (`kernel/bpf/map_iter.c`), which the kernel
    // registers for `BPF_PROG_TYPE_UNSPEC` with no flags: `const struct
    // bpf_map *map` reads as `KF_ARG_PTR_TO_BTF_ID`.
    ("bpf_map_sum_elem_count", kfunc(0, None, false, &[Trusted("bpf_map")])),
    // `bpf_sk_iter_kfunc_ids` (`net/core/filter.c`), which the kernel
    // registers for `BPF_PROG_TYPE_TRACING` with no flags behind
    // `tracing_iter_filter`, which admits a program of `BPF_TRACE_ITER`
    // alone: `struct sock_common *sock` reads as `KF_ARG_PTR_TO_BTF_ID`.
    ("bpf_sock_destroy", kfunc(0, Some(iterator), false, &[Trusted("sock_common")])),
    // `common_btf_ids`: `bpf_get_kmem_cache` of `KF_PERFMON` takes the address
    // as a scalar and answers `PTR_TO_BTF_ID | PTR_UNTRUSTED` of `struct
    // kmem_cache` (`check_kfunc_call`), which the program reads after a null
    // check of its own.
    (
        "bpf_get_kmem_cache",
        Prototype {
            capabilities: CAP_BPF | CAP_PERFMON,
            arguments: &[Integer],
            answer: Answer::Btf("kmem_cache"),
            programs: None,
            sleepable: false,
            attached: None,
        },
    ),
    // `bpf_testmod_common_kfunc_ids`, which the module registers for
    // `BTF_KFUNC_HOOK_COMMON`: `void *mem, int mem__sz` reads as
    // `KF_ARG_PTR_TO_MEM` with its size, zero among them.
    ("bpf_kfunc_common_test", kfunc(0, None, false, &[])),
    ("bpf_kfunc_call_test_mem_len_pass1", kfunc(0, None, false, &[Memory, SizeOrZero])),
    ("bpf_testmod_ops3_call_test_1", kfunc(0, None, false, &[])),
    ("bpf_testmod_ops3_call_test_2", kfunc(0, None, false, &[])),
    // `bpf_testmod_check_kfunc_ids`.
    ("bpf_testmod_test_mod_kfunc", kfunc(0, Some(module_set), false, &[Integer])),
    ("bpf_kfunc_call_test4", kfunc(0, Some(module_set), false, &[Integer; 4])),
    ("bpf_kfunc_call_test5", kfunc(0, Some(module_set), false, &[Integer; 3])),
    ("bpf_kfunc_call_test_destructive", kfunc(CAP_SYS_BOOT, Some(module_set), false, &[])),
    ("bpf_kfunc_call_test_static_unused_arg", kfunc(0, Some(module_set), false, &[Integer; 2])),
    ("bpf_kfunc_call_test_sleepable", kfunc(0, Some(module_set), true, &[])),
    ("bpf_kfunc_close_sock", kfunc(0, Some(module_set), true, &[])),
    ("bpf_kfunc_call_kernel_listen", kfunc(0, Some(module_set), true, &[])),
    ("bpf_kfunc_trigger_ctx_check", kfunc(0, Some(module_set), false, &[])),
    // `bpf_testmod_check_kfunc_ids`: the kfuncs that take their sixth and
    // later arguments in the outgoing slots `r11 - 8` to `r11 - 56`
    // (`MAX_BPF_FUNC_ARGS`); `void *mem, int mem__sz` reads as
    // `KF_ARG_PTR_TO_MEM` with its size, zero among them, and `struct
    // prog_test_pass1 *p` as the 16 bytes of that struct of scalars.
    ("bpf_kfunc_call_stack_arg", kfunc(0, Some(module_set), false, &[Integer; 10])),
    (
        "bpf_kfunc_call_stack_arg_mem",
        kfunc(
            0,
            Some(module_set),
            false,
            &[Integer, Integer, Integer, Integer, Integer, Memory, SizeOrZero],
        ),
    ),
    (
        "bpf_kfunc_call_stack_arg_ptr",
        kfunc(
            0,
            Some(module_set),
            false,
            &[
                Integer,
                Integer,
                Integer,
                Integer,
                Integer,
                Integer,
                Integer,
                Integer,
                Integer,
                Object(PROG_TEST_PASS1),
            ],
        ),
    ),
    (
        "bpf_kfunc_call_stack_arg_mix",
        kfunc(
            0,
            Some(module_set),
            false,
            &[
                Integer,
                Integer,
                Integer,
                Integer,
                Integer,
                Integer,
                Integer,
                Object(PROG_TEST_PASS1),
                Integer,
                Object(PROG_TEST_PASS1),
            ],
        ),
    ),
    // `bpf_testmod_check_kfunc_ids`: the kfunc that takes its nine scalars and
    // `const char *str__str` in its tenth slot, a constant string.
    (
        "bpf_kfunc_call_stack_arg_const_str",
        kfunc(
            0,
            Some(module_set),
            false,
            &[
                Integer, Integer, Integer, Integer, Integer, Integer, Integer, Integer, Integer,
                ConstStr,
            ],
        ),
    ),
    // `bpf_testmod_check_kfunc_ids`: the kfunc that takes a `struct bpf_timer`
    // field of a map value in its tenth slot (`ARG_PTR_TO_TIMER` of a kfunc)
    // and answers the sum of its nine scalars.
    (
        "bpf_kfunc_call_stack_arg_timer",
        kfunc(
            0,
            Some(module_set),
            false,
            &[
                Integer, Integer, Integer, Integer, Integer, Integer, Integer, Integer, Integer,
                Timer,
            ],
        ),
    ),
    // `bpf_test_modorder_kfunc_x_ids` and `bpf_test_modorder_kfunc_y_ids`.
    ("bpf_test_modorder_retx", kfunc(0, Some(classifier), false, &[])),
    ("bpf_test_modorder_rety", kfunc(0, Some(classifier), false, &[])),
];

/// The regions the kernel counts on each path (`active_rcu_locks`,
/// `active_preempt_locks`): the kfunc that opens one, the kfunc that closes
/// it, the message `check_kfunc_call` ends a close outside every region
/// with, and the region `check_resource_leak` names.
pub(super) const REGIONS: [(&str, &str, &str, &str); 2] = [
    (
        "bpf_rcu_read_lock",
        "bpf_rcu_read_unlock",
        "unmatched rcu read unlock (kernel function bpf_rcu_read_unlock)",
        "bpf_rcu_read_lock-ed region",
    ),
    (
        "bpf_preempt_disable",
        "bpf_preempt_enable",
        "unmatched attempt to enable preemption (kernel function bpf_preempt_enable)",
        "bpf_preempt_disable-ed region",
    ),
];

/// One step of a region kfunc: the region of [`REGIONS`] it opens or closes.
#[derive(Copy, Clone)]
pub(super) enum RegionStep {
    Open(usize),
    Close(usize),
}

/// The step the foreign function `def_id` takes on a region of [`REGIONS`],
/// read through its identity.
pub(super) fn region_step(tcx: TyCtxt<'_>, def_id: DefId) -> Option<RegionStep> {
    if !tcx.is_foreign_item(def_id) {
        return None;
    }
    let identity = tcx.get_diagnostic_name(def_id)?;
    let name = identity.as_str().strip_prefix(KFUNC)?;
    REGIONS.iter().enumerate().find_map(|(region, (open, close, ..))| {
        if *open == name {
            Some(RegionStep::Open(region))
        } else if *close == name {
            Some(RegionStep::Close(region))
        } else {
            None
        }
    })
}

/// Whether the foreign function `def_id` declares a kfunc that leaves the
/// program ([`Answer::Exit`]), read through its identity.
pub(super) fn exits(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    let Some(Helper::Kernel(_, _, prototype)) = helper(tcx, def_id) else {
        return false;
    };
    prototype.answer == Answer::Exit
}

/// The helpers whose prototype carries `might_sleep` for every program:
/// `bpf_copy_from_user_proto`, `bpf_copy_from_user_task_proto`,
/// `bpf_sys_bpf_proto`, `bpf_sys_close_proto`,
/// `bpf_btf_find_by_name_kind_proto`, `bpf_ima_inode_hash_proto` and
/// `bpf_ima_file_hash_proto`.
const MIGHT_SLEEP: &[&str] = &[
    "copy_from_user",
    "copy_from_user_task",
    "sys_bpf",
    "sys_close",
    "btf_find_by_name_kind",
    "ima_inode_hash",
    "ima_file_hash",
];

/// The helpers whose prototype a sleepable program reads in its
/// `might_sleep` form (`bpf_get_stack_sleepable_proto`,
/// `bpf_get_task_stack_sleepable_proto`).
const SLEEPING_FORMS: &[&str] = &["get_stack", "get_task_stack"];

/// The message the kernel ends a call of the foreign function `def_id` with
/// inside a region of [`REGIONS`]: a helper whose prototype may sleep
/// (`might_sleep`, in the form the program `sleepable` reads) or a kfunc of
/// `KF_SLEEPABLE` (`in_sleepable_context`), and the tail call
/// (`check_resource_leak`).
pub(super) fn sleeps_or_leaves(
    tcx: TyCtxt<'_>,
    def_id: DefId,
    sleepable: bool,
) -> Option<&'static str> {
    let Helper::Kernel(index, name, prototype) = helper(tcx, def_id)? else {
        return None;
    };
    if name == "tail_call" {
        Some(
            "tail_call cannot be used inside a bpf_rcu_read_lock-ed or bpf_preempt_disable-ed region",
        )
    } else if prototype.sleepable
        || (!is_kfunc(index)
            && (MIGHT_SLEEP.contains(&name) || (sleepable && SLEEPING_FORMS.contains(&name))))
    {
        Some(
            "a sleepable helper or kfunc is called within a bpf_rcu_read_lock-ed or bpf_preempt_disable-ed region",
        )
    } else {
        None
    }
}

/// Whether the entry `index` of the helper set of a report names a kfunc of
/// [`KFUNCS`], which follows every helper of [`HELPERS`].
pub(super) fn is_kfunc(index: usize) -> bool {
    index >= HELPERS.len()
}

/// The prototypes the `get_func_proto` of the program types answer for the
/// helper or kfunc at `index` of the helper set: the entry itself, then each
/// later entry of the same name, in order. The kernel answers one of them per
/// program (`get_func_proto` of its type, read with the expected attach type
/// and the attach target), so a call whose arguments satisfy one form loads
/// where the program answers that form.
pub(super) fn forms(
    index: usize,
) -> impl Iterator<Item = (usize, &'static str, &'static Prototype)> {
    let name = HELPERS.iter().chain(KFUNCS).nth(index).map(|(name, _)| *name);
    HELPERS
        .iter()
        .chain(KFUNCS)
        .enumerate()
        .skip(index)
        .filter(move |(_, (entry, _))| Some(*entry) == name)
        .map(|(index, (name, prototype))| (index, *name, prototype))
}

/// The words of the set of helpers and kfuncs a program calls whose program
/// types the loader reads, one bit per entry of [`HELPERS`] and then one per
/// entry of [`KFUNCS`].
pub(super) const HELPER_WORDS: usize = (HELPERS.len() + KFUNCS.len()).div_ceil(64);

/// The last entry of `enum bpf_attach_type`, `BPF_TRACE_FSESSION_MULTI`.
const ATTACH_TYPES: u32 = 61;

/// `can_be_sleepable`: the program types and expected attach types the kernel
/// loads with `BPF_F_SLEEPABLE` (`Program of this type cannot be sleepable`),
/// and `BPF_PROG_TYPE_SYSCALL`, which `check_attach_btf_id` loads sleepable
/// alone.
fn can_be_sleepable(program: u32, attach: u32) -> bool {
    match program {
        TRACING => matches!(
            attach,
            TRACE_RAW_TP
                | TRACE_FENTRY
                | TRACE_FEXIT
                | MODIFY_RETURN
                | TRACE_ITER
                | TRACE_FSESSION
                | TRACE_FENTRY_MULTI
                | TRACE_FEXIT_MULTI
                | TRACE_FSESSION_MULTI
        ),
        LSM => attach != LSM_CGROUP,
        KPROBE | STRUCT_OPS | RAW_TRACEPOINT | TRACEPOINT | SYSCALL => true,
        _ => false,
    }
}

/// Whether the program the context `context` names, loaded by a loader that
/// holds the capabilities `held`, admits each helper of the set `helpers`
/// calls: the `get_func_proto` of its program type answers each of them for
/// its expected attach type, which `bpf_prog_load_fixup_attach_type` sets
/// where the loader leaves it zero, and a helper `get_func_proto` answers to
/// a sleepable program alone needs `sleepable`. A program the loader loads with
/// `BPF_F_SLEEPABLE` (`sleepable`) takes a program type and an expected
/// attach type of `can_be_sleepable`, and `check_attach_btf_id` loads a
/// `BPF_PROG_TYPE_SYSCALL` program with that flag alone (`Syscall programs
/// can only be sleepable`). A program without a context reads as a program
/// type the loader loads that admits it, where one does; a program that
/// replaces a function of another program (`BPF_PROG_TYPE_EXT`) reads its
/// helpers the same way and loads without `BPF_F_SLEEPABLE` alone.
pub(super) fn offers(
    helpers: &[u64; HELPER_WORDS],
    context: Option<Context>,
    held: Option<u8>,
    sleepable: bool,
) -> bool {
    let offered = |program: u32, attach: u32, target: Option<Symbol>| {
        let attach = expected_attach_type(program, attach);
        let target = target.as_ref().map(Symbol::as_str);
        HELPERS.iter().chain(KFUNCS).enumerate().all(|(index, (_, prototype))| {
            helpers[index / 64] >> (index % 64) & 1 == 0
                || (prototype.programs.is_none_or(|programs| programs(program, attach))
                    && prototype.attached.is_none_or(|attached| attached(program, attach, target))
                    && (sleepable || !prototype.sleepable))
        })
    };
    let loaded = |program: u32, attach: u32| {
        if sleepable { can_be_sleepable(program, attach) } else { program != SYSCALL }
    };
    match context {
        Some(context) if context.program != EXT => {
            loaded(context.program, context.attach)
                && offered(context.program, context.attach, context.hook)
        }
        Some(_) if sleepable => false,
        _ => (SOCKET_FILTER..=NETFILTER).any(|program| {
            held.is_none_or(|held| program_capabilities(program) & !held == 0)
                && (0..=ATTACH_TYPES)
                    .any(|attach| loaded(program, attach) && offered(program, attach, None))
        }),
    }
}

/// The helpers the uBPF runner registers (`register_functions`), by index.
const RUNNER_HELPERS: &[&str] =
    &["gather_bytes", "memfrob", "trash_registers", "sqrti", "strcmp_ext", "unwind"];

/// A helper a program calls.
#[derive(Copy, Clone)]
pub(super) enum Helper {
    /// A kernel helper or a kfunc: its place in [`HELPERS`] or, past every
    /// helper, in [`KFUNCS`], its entry of `enum bpf_func_id` without
    /// `BPF_FUNC_` or the name of the kfunc, and its prototype.
    Kernel(usize, &'static str, &'static Prototype),
    /// A helper of the uBPF runner, whose arguments the uBPF checker
    /// leaves open.
    Runner,
    /// A probe access of an arena: one instruction of the program, apart from
    /// the calls.
    Arena(ArenaAccess),
}

/// The access the JIT emits for an instruction that reaches memory through
/// an arena pointer (`PTR_TO_ARENA`): `check_mem_access` admits it at any
/// offset and size, and `do_misc_fixups` turns it into a probe access
/// (`BPF_PROBE_MEM32`, `BPF_PROBE_ATOMIC`) of the kernel mapping of the arena
/// plus the low 32 bits of the address. Each one takes the address register
/// first and the width of the access in bytes second.
#[derive(Copy, Clone, Eq, PartialEq)]
pub(super) enum ArenaAccess {
    /// `BPF_LDX`: the bytes zero-extended into the register
    /// (`coerce_reg_to_size`).
    Load,
    /// `BPF_STX` and `BPF_ST`.
    Store,
    /// `BPF_ATOMIC`: an exchange, a compare-and-exchange or a fetching
    /// `BPF_ADD`, `BPF_AND`, `BPF_OR` or `BPF_XOR`, which answers the bytes
    /// it found zero-extended.
    Atomic,
}

impl ArenaAccess {
    /// Whether the access spells an instruction of `bytes` bytes: `BPF_B`,
    /// `BPF_H`, `BPF_W` and `BPF_DW` for a load and a store, and `BPF_W` and
    /// `BPF_DW` for an atomic (`invalid atomic operand size`).
    pub(super) fn takes(self, bytes: u64) -> bool {
        match self {
            Self::Load | Self::Store => matches!(bytes, 1 | 2 | 4 | 8),
            Self::Atomic => matches!(bytes, 4 | 8),
        }
    }

    /// Whether the access answers the bytes it reads.
    pub(super) fn answers(self) -> bool {
        matches!(self, Self::Load | Self::Atomic)
    }
}

/// The helper or the kfunc the foreign function `def_id` declares, read
/// through its identity.
pub(super) fn helper(tcx: TyCtxt<'_>, def_id: DefId) -> Option<Helper> {
    if !tcx.is_foreign_item(def_id) {
        return None;
    }
    let identity = tcx.get_diagnostic_name(def_id)?;
    let identity = identity.as_str();
    if let Some(access) = identity.strip_prefix(ARENA_ACCESS) {
        return match access {
            "load" => Some(Helper::Arena(ArenaAccess::Load)),
            "store" => Some(Helper::Arena(ArenaAccess::Store)),
            "xchg" | "cmpxchg" | "fetch_add" | "fetch_and" | "fetch_or" | "fetch_xor" => {
                Some(Helper::Arena(ArenaAccess::Atomic))
            }
            _ => None,
        };
    }
    if let Some(name) = identity.strip_prefix(KERNEL_HELPER) {
        return HELPERS
            .iter()
            .enumerate()
            .find(|(_, (helper, _))| *helper == name)
            .map(|(index, (helper, prototype))| Helper::Kernel(index, helper, prototype));
    }
    if let Some(name) = identity.strip_prefix(KFUNC) {
        return KFUNCS.iter().enumerate().find(|(_, (kfunc, _))| *kfunc == name).map(
            |(index, (kfunc, prototype))| Helper::Kernel(HELPERS.len() + index, kfunc, prototype),
        );
    }
    identity
        .strip_prefix(RUNNER_HELPER)
        .filter(|name| RUNNER_HELPERS.contains(name))
        .map(|_| Helper::Runner)
}

// `enum bpf_map_type`.
const MAP_HASH: u32 = 1;
const MAP_ARRAY: u32 = 2;
const MAP_PROG_ARRAY: u32 = 3;
const MAP_PERF_EVENT_ARRAY: u32 = 4;
const MAP_PERCPU_HASH: u32 = 5;
const MAP_PERCPU_ARRAY: u32 = 6;
const MAP_STACK_TRACE: u32 = 7;
const MAP_CGROUP_ARRAY: u32 = 8;
const MAP_LRU_HASH: u32 = 9;
const MAP_LRU_PERCPU_HASH: u32 = 10;
const MAP_LPM_TRIE: u32 = 11;
const MAP_ARRAY_OF_MAPS: u32 = 12;
const MAP_HASH_OF_MAPS: u32 = 13;
const MAP_DEVMAP: u32 = 14;
const MAP_SOCKMAP: u32 = 15;
const MAP_CPUMAP: u32 = 16;
const MAP_XSKMAP: u32 = 17;
const MAP_SOCKHASH: u32 = 18;
const MAP_CGROUP_STORAGE: u32 = 19;
const MAP_REUSEPORT_SOCKARRAY: u32 = 20;
const MAP_PERCPU_CGROUP_STORAGE: u32 = 21;
const MAP_QUEUE: u32 = 22;
const MAP_STACK: u32 = 23;
const MAP_SK_STORAGE: u32 = 24;
const MAP_DEVMAP_HASH: u32 = 25;
const MAP_STRUCT_OPS: u32 = 26;
const MAP_RINGBUF: u32 = 27;
const MAP_INODE_STORAGE: u32 = 28;
const MAP_TASK_STORAGE: u32 = 29;
const MAP_BLOOM_FILTER: u32 = 30;
const MAP_USER_RINGBUF: u32 = 31;
const MAP_CGRP_STORAGE: u32 = 32;
const MAP_ARENA: u32 = 33;
const MAP_INSN_ARRAY: u32 = 34;
const MAP_RHASH: u32 = 35;

/// `BPF_F_RDONLY_PROG`: the program reads the map alone.
const MAP_RDONLY_PROG: u32 = 1 << 7;
/// `BPF_F_WRONLY_PROG`: the program writes the map alone.
const MAP_WRONLY_PROG: u32 = 1 << 8;
/// `BPF_F_INNER_MAP`: the map stands as the inner map of a map of maps.
const MAP_INNER_MAP: u32 = 1 << 12;

/// A map the loader creates before the load (`struct bpf_map`), read from
/// the attributes the static of its identity holds.
#[derive(Copy, Clone)]
pub(super) struct BpfMap {
    kind: u32,
    pub(super) key_size: u32,
    pub(super) value_size: u32,
    pub(super) max_entries: u32,
    flags: u32,
    /// The static of the map every map a map of maps holds takes its
    /// attributes from (`inner_map_meta`).
    inner: Option<DefId>,
}

/// The map the static `def_id` holds: a static whose type carries the map
/// identity, read field by field from the value its initializer holds.
pub(super) fn map(tcx: TyCtxt<'_>, def_id: DefId) -> Option<BpfMap> {
    if !matches!(tcx.def_kind(def_id), DefKind::Static { .. }) || tcx.is_foreign_item(def_id) {
        return None;
    }
    let ty = tcx.type_of(def_id).instantiate_identity().skip_norm_wip();
    let ty::Adt(definition, args) = *ty.kind() else {
        return None;
    };
    if !tcx.is_diagnostic_item(Symbol::intern(MAP), definition.did()) {
        return None;
    }
    let allocation = tcx.eval_static_initializer(def_id).ok()?;
    let allocation = allocation.inner();
    let typing = ty::TypingEnv::fully_monomorphized();
    let layout = tcx.layout_of(typing.as_query_input(ty)).ok()?;
    let fields = &definition.non_enum_variant().fields;
    let read = |name: &str, pointer: bool| {
        let index = fields.iter().position(|field| field.name.as_str() == name)?;
        let field = fields.iter().nth(index)?.ty(tcx, args).skip_norm_wip();
        let size = tcx.layout_of(typing.as_query_input(field)).ok()?.size;
        allocation.read_scalar(&tcx, alloc_range(layout.fields.offset(index), size), pointer).ok()
    };
    let integer = |name: &str| {
        let bits = read(name, false)?.try_to_scalar_int().ok()?.to_bits_unchecked();
        u32::try_from(bits).ok()
    };
    let inner = match read("inner_map", true)? {
        rustc_middle::mir::interpret::Scalar::Ptr(pointer, _) => {
            let (provenance, offset) = pointer.prov_and_relative_offset();
            match tcx.try_get_global_alloc(provenance.alloc_id()) {
                Some(GlobalAlloc::Static(inner)) if offset == rustc_abi::Size::ZERO => Some(inner),
                _ => return None,
            }
        }
        rustc_middle::mir::interpret::Scalar::Int(_) => None,
    };
    Some(BpfMap {
        kind: integer("type")?,
        key_size: integer("key_size")?,
        value_size: integer("value_size")?,
        max_entries: integer("max_entries")?,
        flags: integer("map_flags")?,
        inner,
    })
}

/// Whether the statics `a` and `b` hold two maps the loader creates from
/// equal definitions: the same attributes of `union bpf_attr`, the same
/// inner map and the same BTF of the value, byte for byte, so every check of
/// the kernel reads the two maps alike.
pub(super) fn same_map(tcx: TyCtxt<'_>, a: DefId, b: DefId) -> bool {
    if a == b {
        return true;
    }
    if map(tcx, a).is_none() || map(tcx, b).is_none() {
        return false;
    }
    let (Ok(a), Ok(b)) = (tcx.eval_static_initializer(a), tcx.eval_static_initializer(b)) else {
        return false;
    };
    let (a, b) = (a.inner(), b.inner());
    let (pointers, others) = (a.provenance().ptrs(), b.provenance().ptrs());
    a.len() == b.len()
        && a.inspect_with_uninit_and_ptr_outside_interpreter(0..a.len())
            == b.inspect_with_uninit_and_ptr_outside_interpreter(0..b.len())
        && pointers.len() == others.len()
        && pointers.iter().zip(others.iter()).all(|((at, pointer), (other_at, other))| {
            at == other_at
                && tcx.try_get_global_alloc(pointer.alloc_id())
                    == tcx.try_get_global_alloc(other.alloc_id())
        })
}

/// What the kernel answers past the null check of a lookup
/// (`refine_map_lookup_value`).
#[derive(Copy, Clone)]
pub(super) enum Lookup {
    /// The value of the map (`PTR_TO_MAP_VALUE`), of `bytes` bytes,
    /// writable where the program writes the map.
    Value { bytes: u64, writable: bool },
    /// The inner map of a map of maps (`CONST_PTR_TO_MAP`), read through its
    /// static.
    Map(DefId),
}

impl BpfMap {
    /// The flags the kernel holds for the map: a device map takes
    /// `BPF_F_RDONLY_PROG` as it allocates (`dev_map_init_map`).
    fn flags(self) -> u32 {
        match self.kind {
            MAP_DEVMAP | MAP_DEVMAP_HASH => self.flags | MAP_RDONLY_PROG,
            _ => self.flags,
        }
    }

    /// The message the kernel ends a call of the map helper `helper` on the
    /// map with, or a message for a call the analysis leaves untyped, or
    /// `None` where the kernel admits the call and the analysis reads its
    /// effect: `check_map_func_compatibility` from the side of the map, and
    /// `record_func_map` for a map the program reads alone.
    pub(super) fn call(self, helper: &str) -> Option<&'static str> {
        let lookup = helper == "map_lookup_elem";
        let element = lookup || matches!(helper, "map_update_elem" | "map_delete_elem");
        match self.kind {
            MAP_XSKMAP | MAP_SOCKMAP | MAP_SOCKHASH if lookup => {
                return Some("this lookup answers a socket, which the analysis leaves untyped");
            }
            MAP_SOCKMAP | MAP_SOCKHASH if element => {
                return Some("this call writes a socket map, which the analysis leaves untyped");
            }
            _ => {}
        }
        // The helpers each map type admits, or `None` for a map type that
        // admits every helper.
        let admitted: Option<&[&str]> = match self.kind {
            MAP_HASH | MAP_ARRAY | MAP_PERCPU_HASH | MAP_PERCPU_ARRAY | MAP_LRU_HASH
            | MAP_LRU_PERCPU_HASH | MAP_LPM_TRIE | MAP_RHASH => None,
            MAP_PROG_ARRAY => Some(&["tail_call"]),
            MAP_PERF_EVENT_ARRAY => Some(&[
                "perf_event_read",
                "perf_event_output",
                "skb_output",
                "perf_event_read_value",
                "xdp_output",
            ]),
            MAP_RINGBUF => Some(&[
                "ringbuf_output",
                "ringbuf_reserve",
                "ringbuf_query",
                "ringbuf_reserve_dynptr",
                "ringbuf_submit_dynptr",
                "ringbuf_discard_dynptr",
            ]),
            MAP_USER_RINGBUF => Some(&["user_ringbuf_drain"]),
            MAP_STACK_TRACE => Some(&["get_stackid"]),
            MAP_CGROUP_ARRAY => Some(&["skb_under_cgroup", "current_task_under_cgroup"]),
            MAP_CGROUP_STORAGE | MAP_PERCPU_CGROUP_STORAGE => Some(&["get_local_storage"]),
            MAP_DEVMAP | MAP_DEVMAP_HASH | MAP_XSKMAP => Some(&["redirect_map", "map_lookup_elem"]),
            MAP_CPUMAP => Some(&["redirect_map"]),
            MAP_ARRAY_OF_MAPS | MAP_HASH_OF_MAPS => Some(&["map_lookup_elem"]),
            MAP_SOCKMAP => Some(&[
                "sk_redirect_map",
                "sock_map_update",
                "msg_redirect_map",
                "sk_select_reuseport",
            ]),
            MAP_SOCKHASH => Some(&[
                "sk_redirect_hash",
                "sock_hash_update",
                "msg_redirect_hash",
                "sk_select_reuseport",
            ]),
            MAP_REUSEPORT_SOCKARRAY => Some(&["sk_select_reuseport"]),
            MAP_QUEUE | MAP_STACK => Some(&["map_peek_elem", "map_pop_elem", "map_push_elem"]),
            MAP_SK_STORAGE => Some(&["sk_storage_get", "sk_storage_delete", "kptr_xchg"]),
            MAP_INODE_STORAGE => Some(&["inode_storage_get", "inode_storage_delete"]),
            MAP_TASK_STORAGE => Some(&["task_storage_get", "task_storage_delete"]),
            MAP_CGRP_STORAGE => Some(&["cgrp_storage_get", "cgrp_storage_delete"]),
            MAP_BLOOM_FILTER => Some(&["map_peek_elem", "map_push_elem"]),
            MAP_INSN_ARRAY => Some(&[]),
            _ => return Some("this call names a map type the analysis leaves untyped"),
        };
        // The map types each helper admits, or `None` for a helper that admits
        // every map type.
        let types: Option<&[u32]> = match helper {
            "tail_call" => Some(&[MAP_PROG_ARRAY]),
            "perf_event_read"
            | "perf_event_output"
            | "perf_event_read_value"
            | "skb_output"
            | "xdp_output" => Some(&[MAP_PERF_EVENT_ARRAY]),
            "ringbuf_output"
            | "ringbuf_reserve"
            | "ringbuf_query"
            | "ringbuf_reserve_dynptr"
            | "ringbuf_submit_dynptr"
            | "ringbuf_discard_dynptr" => Some(&[MAP_RINGBUF]),
            "user_ringbuf_drain" => Some(&[MAP_USER_RINGBUF]),
            "get_stackid" => Some(&[MAP_STACK_TRACE]),
            "current_task_under_cgroup" | "skb_under_cgroup" => Some(&[MAP_CGROUP_ARRAY]),
            "redirect_map" => Some(&[MAP_DEVMAP, MAP_DEVMAP_HASH, MAP_CPUMAP, MAP_XSKMAP]),
            "sk_redirect_map" | "msg_redirect_map" | "sock_map_update" => Some(&[MAP_SOCKMAP]),
            "sk_redirect_hash" | "msg_redirect_hash" | "sock_hash_update" => Some(&[MAP_SOCKHASH]),
            "get_local_storage" => Some(&[MAP_CGROUP_STORAGE, MAP_PERCPU_CGROUP_STORAGE]),
            "sk_select_reuseport" => Some(&[MAP_REUSEPORT_SOCKARRAY, MAP_SOCKMAP, MAP_SOCKHASH]),
            "map_pop_elem" => Some(&[MAP_QUEUE, MAP_STACK]),
            "map_peek_elem" | "map_push_elem" => Some(&[MAP_QUEUE, MAP_STACK, MAP_BLOOM_FILTER]),
            "map_lookup_percpu_elem" => {
                Some(&[MAP_PERCPU_ARRAY, MAP_PERCPU_HASH, MAP_LRU_PERCPU_HASH])
            }
            "sk_storage_get" | "sk_storage_delete" => Some(&[MAP_SK_STORAGE]),
            "inode_storage_get" | "inode_storage_delete" => Some(&[MAP_INODE_STORAGE]),
            "task_storage_get" | "task_storage_delete" => Some(&[MAP_TASK_STORAGE]),
            "cgrp_storage_get" | "cgrp_storage_delete" => Some(&[MAP_CGRP_STORAGE]),
            _ => None,
        };
        if admitted.is_some_and(|admitted| !admitted.contains(&helper))
            || types.is_some_and(|types| !types.contains(&self.kind))
        {
            return Some("cannot pass map_type into func");
        }
        if matches!(
            helper,
            "map_update_elem" | "map_delete_elem" | "map_push_elem" | "map_pop_elem"
        ) && self.flags() & MAP_RDONLY_PROG != 0
        {
            return Some("write into map forbidden");
        }
        None
    }

    /// What a lookup in the map answers past its null check, or `None` for an
    /// answer the analysis leaves untyped: a socket, and the value of a map
    /// the program writes alone.
    pub(super) fn lookup(self) -> Option<Lookup> {
        match self.kind {
            MAP_ARRAY_OF_MAPS | MAP_HASH_OF_MAPS => self.inner.map(Lookup::Map),
            MAP_XSKMAP | MAP_SOCKMAP | MAP_SOCKHASH => None,
            _ if self.flags() & MAP_WRONLY_PROG != 0 => None,
            _ => Some(Lookup::Value {
                bytes: u64::from(self.value_size),
                writable: self.flags() & MAP_RDONLY_PROG == 0,
            }),
        }
    }

    /// Whether the map walks its elements with a callback
    /// (`set_map_elem_callback_state`): the map types whose `bpf_map_ops`
    /// carry `map_set_for_each_callback_args` and `map_for_each_callback`,
    /// the arrays and the hash maps (`callback function not allowed for
    /// map`).
    pub(super) fn walks(self) -> bool {
        matches!(
            self.kind,
            MAP_HASH
                | MAP_ARRAY
                | MAP_PERCPU_HASH
                | MAP_PERCPU_ARRAY
                | MAP_LRU_HASH
                | MAP_LRU_PERCPU_HASH
        )
    }

    /// Whether a lookup at a constant key below `max_entries` answers a value
    /// the privileged loader holds non-null (`can_elide_value_nullness`).
    pub(super) fn elides_nullness(self) -> bool {
        self.flags & MAP_INNER_MAP == 0 && matches!(self.kind, MAP_ARRAY | MAP_PERCPU_ARRAY)
    }

    /// The message the kernel ends a write of the map through the form of
    /// `map_update_elem` or `map_delete_elem` that `resolve_map_arg_type`
    /// reads for a map of sockets with, or `None` where the kernel admits it:
    /// a map of another type (`cannot pass map_type into func`) and a map the
    /// program reads alone (`write into map forbidden`).
    pub(super) fn socket_write(self) -> Option<&'static str> {
        if !self.holds_sockets() {
            Some("cannot pass map_type into func")
        } else if self.flags() & MAP_RDONLY_PROG != 0 {
            Some("write into map forbidden")
        } else {
            None
        }
    }

    /// Whether the map holds sockets (`BPF_MAP_TYPE_SOCKMAP`,
    /// `BPF_MAP_TYPE_SOCKHASH`), whose value argument `resolve_map_arg_type`
    /// reads as a socket.
    pub(super) fn holds_sockets(self) -> bool {
        matches!(self.kind, MAP_SOCKMAP | MAP_SOCKHASH)
    }

    /// The bit of the map type in a set of map types, one bit per entry of
    /// `enum bpf_map_type`.
    pub(super) fn type_bit(self) -> u64 {
        1_u64.checked_shl(self.kind).unwrap_or(0)
    }

    /// Whether the map holds an arena (`BPF_MAP_TYPE_ARENA`), which
    /// `check_map_prog_compatibility` admits once per program
    /// (`prog->aux->arena`, `Only one arena per program`), for the loader
    /// that holds `CAP_BPF` and `CAP_PERFMON` alone.
    pub(super) fn is_arena(self) -> bool {
        self.kind == MAP_ARENA
    }
}

/// The map types a program that loads with `BPF_F_SLEEPABLE` names
/// (`check_map_prog_compatibility`), one bit per entry of `enum
/// bpf_map_type`.
const SLEEPABLE_MAPS: u64 = 1 << MAP_HASH
    | 1 << MAP_RHASH
    | 1 << MAP_LRU_HASH
    | 1 << MAP_ARRAY
    | 1 << MAP_PERCPU_HASH
    | 1 << MAP_PERCPU_ARRAY
    | 1 << MAP_LRU_PERCPU_HASH
    | 1 << MAP_LPM_TRIE
    | 1 << MAP_ARRAY_OF_MAPS
    | 1 << MAP_HASH_OF_MAPS
    | 1 << MAP_RINGBUF
    | 1 << MAP_USER_RINGBUF
    | 1 << MAP_INODE_STORAGE
    | 1 << MAP_SK_STORAGE
    | 1 << MAP_TASK_STORAGE
    | 1 << MAP_CGRP_STORAGE
    | 1 << MAP_QUEUE
    | 1 << MAP_STACK
    | 1 << MAP_ARENA
    | 1 << MAP_INSN_ARRAY
    | 1 << MAP_PROG_ARRAY;

/// The message `check_map_prog_compatibility` ends a program with that names
/// maps of the types `maps` (one bit per entry of `enum bpf_map_type`), or
/// `None` where it admits each of them: every `ld_imm64` of a map runs it, on
/// a path the walk reaches or not (`resolve_pseudo_ldimm64`). A
/// `struct_ops` map stands outside every program, and a program that loads
/// with `BPF_F_SLEEPABLE` names the map types of [`SLEEPABLE_MAPS`] alone.
pub(super) fn map_compatibility(maps: u64, sleepable: bool) -> Option<&'static str> {
    if maps & 1 << MAP_STRUCT_OPS != 0 {
        Some("bpf_struct_ops map cannot be used in prog")
    } else if sleepable && maps & !SLEEPABLE_MAPS != 0 {
        Some("Sleepable programs can only use array, hash, ringbuf and local storage maps")
    } else {
        None
    }
}

/// Whether `def_id` is the guard of instructions no edge of the instruction
/// graph reaches: the kernel scans the whole instruction stream before it
/// walks a path (`bpf_check_cfg`) and ends the load at the first instruction
/// its walk from the entry leaves unexplored (`unreachable insn`), and the
/// uBPF checker admits such instructions, which no path enters.
pub(super) fn is_unreachable_instruction(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    tcx.is_diagnostic_item(Symbol::intern(UNREACHABLE_INSTRUCTION), def_id)
}

/// Whether `def_id` is the mark of the unprivileged loader, which the body
/// it opens reads for its loader.
pub(super) fn is_unprivileged_mark(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    tcx.is_diagnostic_item(Symbol::intern(UNPRIVILEGED), def_id)
}

/// Whether `def_id` is the mark of one capability the unprivileged loader
/// takes back, whose argument names the capability.
pub(super) fn is_capable_mark(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    tcx.is_diagnostic_item(Symbol::intern(CAPABLE), def_id)
}

/// Whether `def_id` is the mark of the sleepable loader, which loads the
/// program the body it opens belongs to with `BPF_F_SLEEPABLE`.
pub(super) fn is_sleepable_mark(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    tcx.is_diagnostic_item(Symbol::intern(SLEEPABLE), def_id)
}

/// The capabilities the loader holds once it takes back the capability
/// `number` (`include/uapi/linux/capability.h`): `bpf_token_capable` admits
/// `CAP_SYS_ADMIN` in place of every other capability.
pub(super) fn granted(number: u64) -> u8 {
    match number {
        // `CAP_NET_ADMIN`.
        12 => CAP_NET_ADMIN,
        // `CAP_SYS_ADMIN`.
        21 => CAP_BPF | CAP_PERFMON | CAP_NET_ADMIN,
        // `CAP_SYS_BOOT`.
        22 => CAP_SYS_BOOT,
        // `CAP_PERFMON`.
        38 => CAP_PERFMON,
        // `CAP_BPF`.
        39 => CAP_BPF,
        _ => 0,
    }
}

/// The capabilities `bpf_prog_load` asks of the loader of a program of type
/// `program`: `CAP_BPF` past the socket filter and `cgroup/skb`,
/// `CAP_NET_ADMIN` for the network types (`is_net_admin_prog_type`) and
/// `CAP_PERFMON` for the tracing types (`is_perfmon_prog_type`).
pub(super) fn program_capabilities(program: u32) -> u8 {
    match program {
        SOCKET_FILTER | CGROUP_SKB => 0,
        SCHED_CLS | SCHED_ACT | XDP | LWT_IN | LWT_OUT | LWT_XMIT | LWT_SEG6LOCAL | SK_SKB
        | SK_MSG | FLOW_DISSECTOR | CGROUP_DEVICE | CGROUP_SOCK | CGROUP_SOCK_ADDR
        | CGROUP_SOCKOPT | CGROUP_SYSCTL | SOCK_OPS | NETFILTER => CAP_BPF | CAP_NET_ADMIN,
        EXT => CAP_BPF | CAP_NET_ADMIN | CAP_PERFMON,
        KPROBE
        | TRACEPOINT
        | PERF_EVENT
        | RAW_TRACEPOINT
        | RAW_TRACEPOINT_WRITABLE
        | TRACING
        | LSM
        | STRUCT_OPS => CAP_BPF | CAP_PERFMON,
        _ => CAP_BPF,
    }
}

/// Whether `def_id` is the mark of a global function.
pub(super) fn is_global_mark(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    tcx.is_diagnostic_item(Symbol::intern(GLOBAL), def_id)
}

/// Whether the function `def_id` is global: the first call its entry path
/// reaches calls the mark of a global function, or calls a function that
/// takes and answers nothing and opens with that call itself.
pub(super) fn is_global(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    opens_with_mark(tcx, def_id, true)
}

fn opens_with_mark(tcx: TyCtxt<'_>, def_id: DefId, nested: bool) -> bool {
    if tcx.is_foreign_item(def_id)
        || tcx.intrinsic(def_id).is_some()
        || !matches!(tcx.def_kind(def_id), rustc_hir::def::DefKind::Fn)
        || !tcx.is_mir_available(def_id)
    {
        return false;
    }
    let body = tcx.optimized_mir(def_id);
    let mut block = START_BLOCK;
    for _ in 0..body.basic_blocks.len() {
        match &body.basic_blocks[block].terminator().kind {
            TerminatorKind::Goto { target, .. } => block = *target,
            TerminatorKind::Call { func, .. } => {
                let Some((callee, _)) = func.const_fn_def() else {
                    return false;
                };
                return is_global_mark(tcx, callee)
                    || (nested
                        && takes_and_answers_nothing(tcx, callee)
                        && opens_with_mark(tcx, callee, false));
            }
            _ => return false,
        }
    }
    false
}

fn takes_and_answers_nothing(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    if !matches!(tcx.def_kind(def_id), rustc_hir::def::DefKind::Fn) {
        return false;
    }
    let signature = tcx.fn_sig(def_id).skip_binder().skip_binder();
    signature.inputs().is_empty() && signature.output().is_unit()
}

/// Whether `ty` is a program context: a struct whose identity names the
/// kernel struct of a program type.
pub(super) fn is_context<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> bool {
    let ty::Adt(definition, _) = ty.kind() else {
        return false;
    };
    tcx.get_diagnostic_name(definition.did()).is_some_and(|name| name.as_str().starts_with(CONTEXT))
}

/// Whether `ty` is a kernel struct the program reads through BTF
/// (`PTR_TO_BTF_ID`): a struct whose identity names it, whose fields the
/// kernel admits one by one (`btf_struct_access`).
/// Whether a value of `ty` holds an object the program owns
/// (`acquire_reference`), a reference the program releases or hands on.
pub(super) fn is_referenced<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> bool {
    let ty::Adt(definition, _) = ty.kind() else {
        return false;
    };
    tcx.get_diagnostic_name(definition.did()).is_some_and(|name| name.as_str() == REFERENCED)
}

pub(super) fn is_kernel_object<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> bool {
    let ty::Adt(definition, _) = ty.kind() else {
        return false;
    };
    tcx.get_diagnostic_name(definition.did())
        .is_some_and(|name| name.as_str().starts_with(KERNEL_OBJECT))
}

/// The kernel struct a program context names.
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq)]
enum Structure {
    SkBuff,
    XdpMd,
    BpfSock,
    BpfSockAddr,
    BpfSockOps,
    SkMsgMd,
    SkReuseportMd,
    BpfSockopt,
    BpfSysctl,
    BpfCgroupDevCtx,
    BpfSkLookup,
    PtRegs,
    BpfPerfEventData,
    BpfRawTracepointArgs,
    BpfNfCtx,
    TraceEntry,
    Syscall,
}

/// The kernel struct of each context identity, after the prefix.
const STRUCTURES: &[(&str, Structure)] = &[
    ("__sk_buff", Structure::SkBuff),
    ("xdp_md", Structure::XdpMd),
    ("bpf_sock", Structure::BpfSock),
    ("bpf_sock_addr", Structure::BpfSockAddr),
    ("bpf_sock_ops", Structure::BpfSockOps),
    ("sk_msg_md", Structure::SkMsgMd),
    ("sk_reuseport_md", Structure::SkReuseportMd),
    ("bpf_sockopt", Structure::BpfSockopt),
    ("bpf_sysctl", Structure::BpfSysctl),
    ("bpf_cgroup_dev_ctx", Structure::BpfCgroupDevCtx),
    ("bpf_sk_lookup", Structure::BpfSkLookup),
    ("pt_regs", Structure::PtRegs),
    ("bpf_perf_event_data", Structure::BpfPerfEventData),
    ("bpf_raw_tracepoint_args", Structure::BpfRawTracepointArgs),
    ("bpf_nf_ctx", Structure::BpfNfCtx),
    ("trace_entry", Structure::TraceEntry),
    ("syscall", Structure::Syscall),
];

/// A program context the way the verifier reads `PTR_TO_CTX`: the kernel
/// struct its identity names, the program type (`prog->type`) and the
/// expected attach type (`prog->expected_attach_type`) its last two const
/// parameters hold, the target a type parameter names past [`LSM_HOOK`] or
/// [`ITERATOR`] (`attach_btf_id`: the LSM hook, the iterator target), and the
/// bytes the struct spans.
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Context {
    structure: Structure,
    program: u32,
    attach: u32,
    hook: Option<Symbol>,
    bytes: u64,
}

/// The return type of an LSM hook (`LSM_HOOK(<type>, ...)`).
#[derive(Copy, Clone, Eq, PartialEq)]
enum Hook {
    Int,
    Void,
}

/// `include/linux/lsm_hook_defs.h`: each hook by its name, with its return
/// type and the count of its arguments (`nr_args` of the BTF function
/// `bpf_lsm_<hook>`), sorted by name.
const LSM_HOOKS: &[(&str, Hook, i64)] = &[
    ("audit_rule_free", Hook::Void, 1),
    ("audit_rule_init", Hook::Int, 5),
    ("audit_rule_known", Hook::Int, 1),
    ("audit_rule_match", Hook::Int, 4),
    ("backing_file_alloc", Hook::Int, 2),
    ("backing_file_free", Hook::Void, 1),
    ("bdev_alloc_security", Hook::Int, 1),
    ("bdev_free_security", Hook::Void, 1),
    ("bdev_setintegrity", Hook::Int, 4),
    ("binder_set_context_mgr", Hook::Int, 1),
    ("binder_transaction", Hook::Int, 2),
    ("binder_transfer_binder", Hook::Int, 2),
    ("binder_transfer_file", Hook::Int, 3),
    ("bpf", Hook::Int, 4),
    ("bpf_map", Hook::Int, 2),
    ("bpf_map_create", Hook::Int, 4),
    ("bpf_map_free", Hook::Void, 1),
    ("bpf_prog", Hook::Int, 1),
    ("bpf_prog_free", Hook::Void, 1),
    ("bpf_prog_load", Hook::Int, 4),
    ("bpf_token_capable", Hook::Int, 2),
    ("bpf_token_cmd", Hook::Int, 2),
    ("bpf_token_create", Hook::Int, 3),
    ("bpf_token_free", Hook::Void, 1),
    ("bprm_check_security", Hook::Int, 1),
    ("bprm_committed_creds", Hook::Void, 1),
    ("bprm_committing_creds", Hook::Void, 1),
    ("bprm_creds_for_exec", Hook::Int, 1),
    ("bprm_creds_from_file", Hook::Int, 2),
    ("capable", Hook::Int, 4),
    ("capget", Hook::Int, 4),
    ("capset", Hook::Int, 5),
    ("cred_alloc_blank", Hook::Int, 2),
    ("cred_free", Hook::Void, 1),
    ("cred_getlsmprop", Hook::Void, 2),
    ("cred_getsecid", Hook::Void, 2),
    ("cred_prepare", Hook::Int, 3),
    ("cred_transfer", Hook::Void, 2),
    ("current_getlsmprop_subj", Hook::Void, 1),
    ("d_instantiate", Hook::Void, 2),
    ("dentry_create_files_as", Hook::Int, 5),
    ("dentry_init_security", Hook::Int, 5),
    ("file_alloc_security", Hook::Int, 1),
    ("file_fcntl", Hook::Int, 3),
    ("file_free_security", Hook::Void, 1),
    ("file_ioctl", Hook::Int, 3),
    ("file_ioctl_compat", Hook::Int, 3),
    ("file_lock", Hook::Int, 2),
    ("file_mprotect", Hook::Int, 3),
    ("file_open", Hook::Int, 1),
    ("file_permission", Hook::Int, 2),
    ("file_post_open", Hook::Int, 2),
    ("file_receive", Hook::Int, 1),
    ("file_release", Hook::Void, 1),
    ("file_send_sigiotask", Hook::Int, 3),
    ("file_set_fowner", Hook::Void, 1),
    ("file_truncate", Hook::Int, 1),
    ("fs_context_dup", Hook::Int, 2),
    ("fs_context_parse_param", Hook::Int, 2),
    ("fs_context_submount", Hook::Int, 2),
    ("getprocattr", Hook::Int, 3),
    ("getselfattr", Hook::Int, 4),
    ("ib_alloc_security", Hook::Int, 1),
    ("ib_endport_manage_subnet", Hook::Int, 3),
    ("ib_pkey_access", Hook::Int, 3),
    ("inet_conn_established", Hook::Void, 2),
    ("inet_conn_request", Hook::Int, 3),
    ("inet_csk_clone", Hook::Void, 2),
    ("initramfs_populated", Hook::Void, 0),
    ("inode_alloc_security", Hook::Int, 1),
    ("inode_copy_up", Hook::Int, 2),
    ("inode_copy_up_xattr", Hook::Int, 2),
    ("inode_create", Hook::Int, 3),
    ("inode_file_getattr", Hook::Int, 2),
    ("inode_file_setattr", Hook::Int, 2),
    ("inode_follow_link", Hook::Int, 3),
    ("inode_free_security", Hook::Void, 1),
    ("inode_free_security_rcu", Hook::Void, 1),
    ("inode_get_acl", Hook::Int, 3),
    ("inode_getattr", Hook::Int, 1),
    ("inode_getlsmprop", Hook::Void, 2),
    ("inode_getsecctx", Hook::Int, 2),
    ("inode_getsecurity", Hook::Int, 5),
    ("inode_getxattr", Hook::Int, 2),
    ("inode_init_security", Hook::Int, 5),
    ("inode_init_security_anon", Hook::Int, 3),
    ("inode_invalidate_secctx", Hook::Void, 1),
    ("inode_killpriv", Hook::Int, 2),
    ("inode_link", Hook::Int, 3),
    ("inode_listsecurity", Hook::Int, 3),
    ("inode_listxattr", Hook::Int, 1),
    ("inode_mkdir", Hook::Int, 3),
    ("inode_mknod", Hook::Int, 4),
    ("inode_need_killpriv", Hook::Int, 1),
    ("inode_notifysecctx", Hook::Int, 3),
    ("inode_permission", Hook::Int, 2),
    ("inode_post_create_tmpfile", Hook::Void, 2),
    ("inode_post_remove_acl", Hook::Void, 3),
    ("inode_post_removexattr", Hook::Void, 2),
    ("inode_post_set_acl", Hook::Void, 3),
    ("inode_post_setattr", Hook::Void, 3),
    ("inode_post_setxattr", Hook::Void, 5),
    ("inode_readlink", Hook::Int, 1),
    ("inode_remove_acl", Hook::Int, 3),
    ("inode_removexattr", Hook::Int, 3),
    ("inode_rename", Hook::Int, 4),
    ("inode_rmdir", Hook::Int, 2),
    ("inode_set_acl", Hook::Int, 4),
    ("inode_setattr", Hook::Int, 3),
    ("inode_setintegrity", Hook::Int, 4),
    ("inode_setsecctx", Hook::Int, 3),
    ("inode_setsecurity", Hook::Int, 5),
    ("inode_setxattr", Hook::Int, 6),
    ("inode_symlink", Hook::Int, 3),
    ("inode_unlink", Hook::Int, 2),
    ("inode_xattr_skipcap", Hook::Int, 1),
    ("ipc_getlsmprop", Hook::Void, 2),
    ("ipc_permission", Hook::Int, 2),
    ("ismaclabel", Hook::Int, 1),
    ("kernel_act_as", Hook::Int, 2),
    ("kernel_create_files_as", Hook::Int, 2),
    ("kernel_load_data", Hook::Int, 2),
    ("kernel_module_request", Hook::Int, 1),
    ("kernel_post_load_data", Hook::Int, 4),
    ("kernel_post_read_file", Hook::Int, 4),
    ("kernel_read_file", Hook::Int, 3),
    ("kernfs_init_security", Hook::Int, 2),
    ("key_alloc", Hook::Int, 3),
    ("key_getsecurity", Hook::Int, 2),
    ("key_permission", Hook::Int, 3),
    ("key_post_create_or_update", Hook::Void, 6),
    ("locked_down", Hook::Int, 1),
    ("lsmprop_to_secctx", Hook::Int, 2),
    ("mmap_addr", Hook::Int, 1),
    ("mmap_backing_file", Hook::Int, 3),
    ("mmap_file", Hook::Int, 4),
    ("move_mount", Hook::Int, 2),
    ("mptcp_add_subflow", Hook::Int, 2),
    ("msg_msg_alloc_security", Hook::Int, 1),
    ("msg_msg_free_security", Hook::Void, 1),
    ("msg_queue_alloc_security", Hook::Int, 1),
    ("msg_queue_associate", Hook::Int, 2),
    ("msg_queue_free_security", Hook::Void, 1),
    ("msg_queue_msgctl", Hook::Int, 2),
    ("msg_queue_msgrcv", Hook::Int, 5),
    ("msg_queue_msgsnd", Hook::Int, 3),
    ("netlink_send", Hook::Int, 2),
    ("path_chmod", Hook::Int, 2),
    ("path_chown", Hook::Int, 3),
    ("path_chroot", Hook::Int, 1),
    ("path_link", Hook::Int, 3),
    ("path_mkdir", Hook::Int, 3),
    ("path_mknod", Hook::Int, 4),
    ("path_notify", Hook::Int, 3),
    ("path_post_mknod", Hook::Void, 2),
    ("path_rename", Hook::Int, 5),
    ("path_rmdir", Hook::Int, 2),
    ("path_symlink", Hook::Int, 3),
    ("path_truncate", Hook::Int, 1),
    ("path_unlink", Hook::Int, 2),
    ("perf_event_alloc", Hook::Int, 1),
    ("perf_event_open", Hook::Int, 1),
    ("perf_event_read", Hook::Int, 1),
    ("perf_event_write", Hook::Int, 1),
    ("post_notification", Hook::Int, 3),
    ("ptrace_access_check", Hook::Int, 2),
    ("ptrace_traceme", Hook::Int, 1),
    ("quota_on", Hook::Int, 1),
    ("quotactl", Hook::Int, 4),
    ("release_secctx", Hook::Void, 1),
    ("req_classify_flow", Hook::Void, 2),
    ("sb_alloc_security", Hook::Int, 1),
    ("sb_clone_mnt_opts", Hook::Int, 4),
    ("sb_delete", Hook::Void, 1),
    ("sb_eat_lsm_opts", Hook::Int, 2),
    ("sb_free_mnt_opts", Hook::Void, 1),
    ("sb_free_security", Hook::Void, 1),
    ("sb_kern_mount", Hook::Int, 1),
    ("sb_mnt_opts_compat", Hook::Int, 2),
    ("sb_mount", Hook::Int, 5),
    ("sb_pivotroot", Hook::Int, 2),
    ("sb_remount", Hook::Int, 2),
    ("sb_set_mnt_opts", Hook::Int, 4),
    ("sb_show_options", Hook::Int, 2),
    ("sb_statfs", Hook::Int, 1),
    ("sb_umount", Hook::Int, 2),
    ("sctp_assoc_established", Hook::Int, 2),
    ("sctp_assoc_request", Hook::Int, 2),
    ("sctp_bind_connect", Hook::Int, 4),
    ("sctp_sk_clone", Hook::Void, 3),
    ("secctx_to_secid", Hook::Int, 3),
    ("secid_to_secctx", Hook::Int, 2),
    ("secmark_refcount_dec", Hook::Void, 0),
    ("secmark_refcount_inc", Hook::Void, 0),
    ("secmark_relabel_packet", Hook::Int, 1),
    ("sem_alloc_security", Hook::Int, 1),
    ("sem_associate", Hook::Int, 2),
    ("sem_free_security", Hook::Void, 1),
    ("sem_semctl", Hook::Int, 2),
    ("sem_semop", Hook::Int, 4),
    ("setprocattr", Hook::Int, 3),
    ("setselfattr", Hook::Int, 4),
    ("settime", Hook::Int, 2),
    ("shm_alloc_security", Hook::Int, 1),
    ("shm_associate", Hook::Int, 2),
    ("shm_free_security", Hook::Void, 1),
    ("shm_shmat", Hook::Int, 3),
    ("shm_shmctl", Hook::Int, 2),
    ("sk_alloc_security", Hook::Int, 3),
    ("sk_clone_security", Hook::Void, 2),
    ("sk_free_security", Hook::Void, 1),
    ("sk_getsecid", Hook::Void, 2),
    ("sock_graft", Hook::Void, 2),
    ("socket_accept", Hook::Int, 2),
    ("socket_bind", Hook::Int, 3),
    ("socket_connect", Hook::Int, 3),
    ("socket_create", Hook::Int, 4),
    ("socket_getpeername", Hook::Int, 1),
    ("socket_getpeersec_dgram", Hook::Int, 3),
    ("socket_getpeersec_stream", Hook::Int, 4),
    ("socket_getsockname", Hook::Int, 1),
    ("socket_getsockopt", Hook::Int, 3),
    ("socket_listen", Hook::Int, 2),
    ("socket_post_create", Hook::Int, 5),
    ("socket_recvmsg", Hook::Int, 4),
    ("socket_sendmsg", Hook::Int, 3),
    ("socket_setsockopt", Hook::Int, 3),
    ("socket_shutdown", Hook::Int, 2),
    ("socket_sock_rcv_skb", Hook::Int, 2),
    ("socket_socketpair", Hook::Int, 2),
    ("syslog", Hook::Int, 1),
    ("task_alloc", Hook::Int, 2),
    ("task_fix_setgid", Hook::Int, 3),
    ("task_fix_setgroups", Hook::Int, 2),
    ("task_fix_setuid", Hook::Int, 3),
    ("task_free", Hook::Void, 1),
    ("task_getioprio", Hook::Int, 1),
    ("task_getlsmprop_obj", Hook::Void, 2),
    ("task_getpgid", Hook::Int, 1),
    ("task_getscheduler", Hook::Int, 1),
    ("task_getsid", Hook::Int, 1),
    ("task_kill", Hook::Int, 4),
    ("task_movememory", Hook::Int, 1),
    ("task_prctl", Hook::Int, 5),
    ("task_prlimit", Hook::Int, 3),
    ("task_setioprio", Hook::Int, 2),
    ("task_setnice", Hook::Int, 2),
    ("task_setpgid", Hook::Int, 2),
    ("task_setrlimit", Hook::Int, 3),
    ("task_setscheduler", Hook::Int, 1),
    ("task_to_inode", Hook::Void, 2),
    ("tun_dev_alloc_security", Hook::Int, 1),
    ("tun_dev_attach", Hook::Int, 2),
    ("tun_dev_attach_queue", Hook::Int, 1),
    ("tun_dev_create", Hook::Int, 0),
    ("tun_dev_open", Hook::Int, 1),
    ("unix_may_send", Hook::Int, 2),
    ("unix_stream_connect", Hook::Int, 3),
    ("uring_allowed", Hook::Int, 0),
    ("uring_cmd", Hook::Int, 1),
    ("uring_override_creds", Hook::Int, 1),
    ("uring_sqpoll", Hook::Int, 0),
    ("userns_create", Hook::Int, 1),
    ("vm_enough_memory", Hook::Int, 2),
    ("watch_key", Hook::Int, 1),
    ("xfrm_decode_session", Hook::Int, 3),
    ("xfrm_policy_alloc_security", Hook::Int, 3),
    ("xfrm_policy_clone_security", Hook::Int, 2),
    ("xfrm_policy_delete_security", Hook::Int, 1),
    ("xfrm_policy_free_security", Hook::Void, 1),
    ("xfrm_policy_lookup", Hook::Int, 2),
    ("xfrm_state_alloc", Hook::Int, 2),
    ("xfrm_state_alloc_acquire", Hook::Int, 3),
    ("xfrm_state_delete_security", Hook::Int, 1),
    ("xfrm_state_free_security", Hook::Void, 1),
    ("xfrm_state_pol_flow_match", Hook::Int, 3),
];

/// `bool_lsm_hooks` (`kernel/bpf/bpf_lsm.c`): the `int` hooks whose answer is
/// 0 or 1.
const BOOL_LSM_HOOKS: &[&str] =
    &["audit_rule_known", "inode_xattr_skipcap", "xfrm_state_pol_flow_match"];

/// The context `ty` names: a struct whose identity names a kernel context
/// struct and whose last two const parameters hold the program type and the
/// expected attach type, of `bytes` bytes.
pub(super) fn context<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>, bytes: u64) -> Option<Context> {
    let ty::Adt(definition, args) = ty.kind() else {
        return None;
    };
    let identity = tcx.get_diagnostic_name(definition.did())?;
    let name = identity.as_str().strip_prefix(CONTEXT)?;
    let structure =
        STRUCTURES.iter().find(|(kernel, _)| *kernel == name).map(|(_, structure)| *structure)?;
    let mut constants = args.iter().filter_map(|argument| argument.as_const()).map(|constant| {
        constant
            .try_to_value()
            .and_then(|value| value.try_to_bits(tcx, ty::TypingEnv::fully_monomorphized()))
            .and_then(|bits| u32::try_from(bits).ok())
    });
    let attach = constants.next_back()??;
    let program = constants.next_back()??;
    let hook = args.iter().filter_map(|argument| argument.as_type()).find_map(|argument| {
        let ty::Adt(definition, _) = argument.kind() else {
            return None;
        };
        let identity = tcx.get_diagnostic_name(definition.did())?;
        let identity = identity.as_str();
        identity
            .strip_prefix(LSM_HOOK)
            .or_else(|| identity.strip_prefix(ITERATOR))
            .or_else(|| identity.strip_prefix(ATTACH_TARGET))
            .map(Symbol::intern)
    });
    Some(Context { structure, program, attach: expected_attach_type(program, attach), hook, bytes })
}

/// `bpf_prog_load_fixup_attach_type`: the expected attach type the kernel
/// sets where the loader leaves it zero, `BPF_CGROUP_INET_SOCK_CREATE` for
/// `BPF_PROG_TYPE_CGROUP_SOCK` and `BPF_SK_REUSEPORT_SELECT` for
/// `BPF_PROG_TYPE_SK_REUSEPORT`.
fn expected_attach_type(program: u32, attach: u32) -> u32 {
    match (program, attach) {
        (CGROUP_SOCK, 0) => CGROUP_INET_SOCK_CREATE,
        (SK_REUSEPORT, 0) => SK_REUSEPORT_SELECT,
        _ => attach,
    }
}

impl Context {
    /// Whether the kernel reads the context as a region of memory
    /// (`is_var_ctx_off_allowed`): the `U16_MAX` bytes of the user buffer of a
    /// `syscall` program, which a load, a store and a helper or kfunc
    /// argument of memory reach at any constant or variable offset inside the
    /// region (`check_mem_region_access`).
    pub(super) fn is_memory(self) -> bool {
        self.structure == Structure::Syscall
    }

    /// Whether the kernel admits an access through the context moved by a
    /// constant (`__check_ptr_off_reg` with `fixed_off_ok`): a program type
    /// whose `bpf_verifier_ops` leaves `convert_ctx_access` unset, the
    /// tracepoint record among them, reads the access at the moved offset.
    pub(super) fn takes_fixed_offset(self) -> bool {
        self.structure == Structure::TraceEntry
    }

    /// The program type the context names (`prog->type`).
    pub(super) fn program(self) -> u32 {
        self.program
    }

    /// Whether the context is the socket the program runs on: `struct
    /// bpf_sock` of `BPF_PROG_TYPE_CGROUP_SOCK`, which the socket storage
    /// helpers take through `ARG_PTR_TO_CTX`
    /// (`bpf_sk_storage_get_cg_sock_proto`).
    pub(super) fn is_socket(self) -> bool {
        self.structure == Structure::BpfSock && self.program == CGROUP_SOCK
    }
}

/// The signed 32-bit range of the return slot of an `lsm` program of
/// `BPF_LSM_MAC` that a load at `off` reads (`btf_ctx_access` of the slot
/// `arg == nr_args`, `is_retval`), which `__mark_reg_s32_range` gives the
/// register through `get_func_retval_range`: `[0, 1]` for a hook of
/// `bool_lsm_hooks`, `[-MAX_ERRNO, 0]` for every other `int` hook
/// (`bpf_lsm_get_retval_range`), and zero range for a `void` hook, whose slot
/// reads as an unknown scalar.
pub(super) fn context_retval(context: Context, off: i64) -> Option<(i64, i64)> {
    if context.structure != Structure::BpfRawTracepointArgs
        || context.program != LSM
        || context.attach != LSM_MAC
    {
        return None;
    }
    let hook = context.hook?;
    let hook = hook.as_str();
    let at = LSM_HOOKS.binary_search_by(|(name, _, _)| (*name).cmp(hook)).ok()?;
    let (_, returns, arguments) = LSM_HOOKS[at];
    if returns == Hook::Void || off != 8 * arguments {
        return None;
    }
    Some(if BOOL_LSM_HOOKS.contains(&hook) { (0, 1) } else { (-super::bounds::MAX_ERRNO, 0) })
}

/// The capabilities a context access asks of the loader past those of its
/// program type: `cg_skb_is_valid_access` admits the packet pointers and a
/// store into `tstamp` for the loader that holds `CAP_BPF`.
pub(super) fn context_capabilities(context: Context, off: i64, write: bool) -> u8 {
    let packet = SKB_DATA.contains(&off) || SKB_DATA_END.contains(&off);
    let stamp = write && SKB_TSTAMP.contains(&off);
    if context.structure == Structure::SkBuff && context.program == CGROUP_SKB && (packet || stamp)
    {
        CAP_BPF
    } else {
        0
    }
}

/// What a context access answers where the program type admits it
/// (`is_valid_access` of `bpf_verifier_ops`, with `bpf_insn_access_aux`).
#[derive(Copy, Clone, Eq, PartialEq)]
pub(super) enum Field {
    /// A scalar the load reads (`SCALAR_VALUE`), or a store the type
    /// admits.
    Scalar,
    /// A pointer the kernel types apart from a scalar: the packet, its end,
    /// a socket, the flow keys, a buffer or a kernel object
    /// (`PTR_TO_PACKET`, `PTR_TO_SOCK_COMMON_OR_NULL`, `PTR_TO_BTF_ID` and
    /// the rest).
    Pointer,
}

use Field::{Pointer, Scalar};

// `enum bpf_prog_type`.
const SOCKET_FILTER: u32 = 1;
const KPROBE: u32 = 2;
const TRACEPOINT: u32 = 5;
const SCHED_CLS: u32 = 3;
const SCHED_ACT: u32 = 4;
const XDP: u32 = 6;
const PERF_EVENT: u32 = 7;
const CGROUP_SKB: u32 = 8;
const CGROUP_SOCK: u32 = 9;
const LWT_IN: u32 = 10;
const LWT_OUT: u32 = 11;
const LWT_XMIT: u32 = 12;
const SOCK_OPS: u32 = 13;
const SK_SKB: u32 = 14;
const CGROUP_DEVICE: u32 = 15;
const SK_MSG: u32 = 16;
const RAW_TRACEPOINT: u32 = 17;
const CGROUP_SOCK_ADDR: u32 = 18;
const LWT_SEG6LOCAL: u32 = 19;
const SK_REUSEPORT: u32 = 21;
const FLOW_DISSECTOR: u32 = 22;
const CGROUP_SYSCTL: u32 = 23;
const RAW_TRACEPOINT_WRITABLE: u32 = 24;
const CGROUP_SOCKOPT: u32 = 25;
const TRACING: u32 = 26;
const STRUCT_OPS: u32 = 27;
const EXT: u32 = 28;
const LSM: u32 = 29;
const SK_LOOKUP: u32 = 30;
const SYSCALL: u32 = 31;
const NETFILTER: u32 = 32;

// `enum bpf_attach_type`.
const CGROUP_INET_INGRESS: u32 = 0;
const CGROUP_INET_EGRESS: u32 = 1;
const CGROUP_INET_SOCK_CREATE: u32 = 2;
const CGROUP_SOCK_OPS: u32 = 3;
const CGROUP_INET4_BIND: u32 = 8;
const CGROUP_INET6_BIND: u32 = 9;
const CGROUP_INET4_CONNECT: u32 = 10;
const CGROUP_INET6_CONNECT: u32 = 11;
const CGROUP_INET4_POST_BIND: u32 = 12;
const CGROUP_INET6_POST_BIND: u32 = 13;
const CGROUP_UDP4_SENDMSG: u32 = 14;
const CGROUP_UDP6_SENDMSG: u32 = 15;
const CGROUP_UDP4_RECVMSG: u32 = 19;
const CGROUP_UDP6_RECVMSG: u32 = 20;
const CGROUP_GETSOCKOPT: u32 = 21;
const CGROUP_SETSOCKOPT: u32 = 22;
const TRACE_RAW_TP: u32 = 23;
const TRACE_FENTRY: u32 = 24;
const TRACE_FEXIT: u32 = 25;
const MODIFY_RETURN: u32 = 26;
const LSM_MAC: u32 = 27;
const TRACE_ITER: u32 = 28;
const CGROUP_INET4_GETPEERNAME: u32 = 29;
const CGROUP_INET6_GETPEERNAME: u32 = 30;
const CGROUP_INET4_GETSOCKNAME: u32 = 31;
const CGROUP_INET6_GETSOCKNAME: u32 = 32;
const XDP_DEVMAP: u32 = 33;
const CGROUP_INET_SOCK_RELEASE: u32 = 34;
const SK_REUSEPORT_SELECT: u32 = 39;
const LSM_CGROUP: u32 = 43;
const CGROUP_UNIX_CONNECT: u32 = 49;
const CGROUP_UNIX_SENDMSG: u32 = 50;
const CGROUP_UNIX_RECVMSG: u32 = 51;
const CGROUP_UNIX_GETPEERNAME: u32 = 52;
const CGROUP_UNIX_GETSOCKNAME: u32 = 53;
const TRACE_KPROBE_SESSION: u32 = 56;
const TRACE_UPROBE_SESSION: u32 = 57;
const TRACE_FSESSION: u32 = 58;
const TRACE_FENTRY_MULTI: u32 = 59;
const TRACE_FEXIT_MULTI: u32 = 60;
const TRACE_FSESSION_MULTI: u32 = 61;

/// `sizeof(__u64) * MAX_BPF_FUNC_ARGS`: the argument bytes a tracing
/// context spans.
const TRACING_BYTES: i64 = 8 * 12;

/// `bpf_ctx_narrow_access_ok`: a load of a power of two bytes up to the size
/// of its field.
fn narrow(size: i64, field: i64) -> bool {
    size <= field && size & (size - 1) == 0
}

/// The pointer type the kernel gives a register the program holds as an
/// integer (`enum bpf_reg_type`): a socket the kernel types apart, or a
/// kernel object it reads through BTF.
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq)]
pub(super) enum RegisterType {
    /// A socket pointer register ([`Sock`]).
    Socket(Sock),
    /// `PTR_TO_BTF_ID`: the 8 bytes of an argument slot of a BTF program
    /// (`btf_ctx_access`) or of a member of a kernel object
    /// (`btf_struct_access`), whose BTF type names a pointer to a struct or a
    /// scalar. The program spells that type in its reading of the register:
    /// a pointer to a kernel struct holds the object of that struct, whose
    /// fields the program loads one by one, and an integer the program
    /// computes with holds the scalar of the member. `nullable` holds
    /// `PTR_MAYBE_NULL` where the kernel may type the register so: an
    /// argument of a `struct_ops` member, which the BTF name of the argument
    /// marks (`__nullable`), an argument of an iterator past its `meta`
    /// (`bpf_iter_reg`, `ctx_arg_info`), and a member a load reads (the
    /// pointers `BTF_TYPE_SAFE_TRUSTED_OR_NULL` and the `__rcu` tags mark).
    /// `trusted` holds `PTR_TRUSTED` (`is_trusted_reg`): an argument of a
    /// program whose arguments the kernel trusts (`prog_args_trusted`) and a
    /// member the kernel keeps trusted past a trusted pointer
    /// ([`trusted_member`]). `object` names the kernel struct of the BTF
    /// type (`reg->btf_id`), the identity of that struct past
    /// `polyasm_ebpf_btf_`: the struct the kernel types the register with
    /// through its own tables, or the struct the program spells for an
    /// argument slot where it reads the slot as a pointer to that struct.
    /// `moved` holds where pointer arithmetic moves the register past the
    /// start of its object (`adjust_ptr_min_max_vals`), so the register
    /// names a member of the object at an offset the walk leaves open. `id`
    /// names a register that may hold null (`reg->id`, which the kernel
    /// gives a `PTR_MAYBE_NULL` register where it makes one): every copy of
    /// the register holds it, so a null check of one copy settles each
    /// (`mark_ptr_or_null_regs`); zero names a register of its value alone.
    BtfId { nullable: bool, trusted: bool, object: Option<Symbol>, moved: bool, id: u64 },
}

/// The kernel struct whose identity `ty` carries, past
/// `polyasm_ebpf_btf_`: the BTF type a pointer to `ty` names.
pub(super) fn kernel_struct<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<Symbol> {
    let ty::Adt(definition, _) = ty.kind() else {
        return None;
    };
    let identity = tcx.get_diagnostic_name(definition.did())?;
    identity.as_str().strip_prefix(KERNEL_OBJECT).map(Symbol::intern)
}

/// The type `T` of a per-CPU kernel variable `ty` (`PerCpu<T>`, [`PERCPU`]),
/// the BTF type of `ld_imm64` of its symbol (`__check_pseudo_btf_id`).
pub(super) fn percpu_variable<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<Ty<'tcx>> {
    let ty::Adt(definition, args) = ty.kind() else {
        return None;
    };
    tcx.is_diagnostic_item(Symbol::intern(PERCPU), definition.did()).then(|| args.type_at(0))
}

/// The direct load of a member of a kernel struct that the source spells
/// through [`BTF_MEMBER`] (`btf_member::<T, U>(base, off)`), read where the
/// probe load of its body stands: the struct `T` the load walks, the type `U`
/// the member answers as, and the operands the body holds for `base` and
/// `off`.
pub(super) struct MemberLoad<'tcx> {
    pub(super) object: Ty<'tcx>,
    pub(super) member: Ty<'tcx>,
    pub(super) base: Option<Operand<'tcx>>,
    pub(super) off: Option<Operand<'tcx>>,
}

impl<'tcx> MemberLoad<'tcx> {
    /// The bytes the load reads: the width of the integer `U`, and the 8
    /// bytes of a pointer member for a pointer.
    pub(super) fn width(&self, tcx: TyCtxt<'tcx>) -> Option<u64> {
        if self.member.is_raw_ptr() {
            return Some(8);
        }
        matches!(self.member.kind(), ty::Int(_) | ty::Uint(_))
            .then(|| super::memory_layout(tcx, self.member).map(|layout| layout.bytes))
            .flatten()
    }
}

/// Whether `def_id` is the direct member load [`BTF_MEMBER`] names.
pub(super) fn is_member_load(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    tcx.is_diagnostic_item(Symbol::intern(BTF_MEMBER), def_id)
}

/// The member load [`BTF_MEMBER`] spells whose body holds the instruction of
/// `scope` in the body of `instance`: the body of the load where it stands
/// inlined, or the body `instance` itself. The debug information of the
/// inlined body names the parameters `base` and `off` (`argument_index` 1
/// and 2).
pub(super) fn member_load<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: ty::Instance<'tcx>,
    body: &Body<'tcx>,
    scope: SourceScope,
) -> Option<MemberLoad<'tcx>> {
    let identity = Symbol::intern(BTF_MEMBER);
    let data = &body.source_scopes[scope];
    let root = if data.inlined.is_some() { Some(scope) } else { data.inlined_parent_scope };
    let (def_id, args, root) = match root {
        Some(root) => {
            let (inlined, _) = body.source_scopes[root].inlined?;
            (inlined.def_id(), super::monomorphize(tcx, instance, inlined.args), Some(root))
        }
        None => (instance.def_id(), instance.args, None),
    };
    if !tcx.is_diagnostic_item(identity, def_id) || args.len() < 2 {
        return None;
    }
    let parameter = |index: u16| -> Option<Operand<'tcx>> {
        let Some(root) = root else {
            return Some(Operand::Copy(Place::from(Local::from_usize(usize::from(index)))));
        };
        body.var_debug_info.iter().find_map(|info| {
            if info.source_info.scope != root
                || info.argument_index != Some(index)
                || info.composite.is_some()
            {
                return None;
            }
            match &info.value {
                VarDebugInfoContents::Place(place) => Some(Operand::Copy(*place)),
                VarDebugInfoContents::Const(constant) => {
                    Some(Operand::Constant(Box::new(constant.clone())))
                }
            }
        })
    };
    Some(MemberLoad {
        object: args.type_at(0),
        member: args.type_at(1),
        base: parameter(1),
        off: parameter(2),
    })
}

/// `btf_struct_walk` of a load of `width` bytes at `off` of the kernel struct
/// `ty`: a member the struct names holds the bytes, stepping into a nested
/// struct and into the element of an array that holds them; a scalar member
/// admits a load inside it, and a pointer load (`pointer`) takes the 8 bytes
/// of a member from its first byte (`cannot access ptr member`). A field the
/// struct keeps private to its module spells bytes no member names (`access
/// beyond struct`).
pub(super) fn holds_member<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    off: u64,
    width: u64,
    pointer: bool,
) -> bool {
    let environment = ty::TypingEnv::fully_monomorphized();
    let bytes = |ty: Ty<'tcx>| {
        tcx.layout_of(environment.as_query_input(ty)).ok().map(|layout| layout.size.bytes())
    };
    let mut current = ty;
    let mut off = off;
    for _ in 0..NESTING {
        match *current.kind() {
            ty::Int(_) | ty::Uint(_) => {
                let Some(size) = bytes(current) else {
                    return false;
                };
                return if pointer {
                    off == 0 && size == 8
                } else {
                    off.checked_add(width).is_some_and(|end| end <= size)
                };
            }
            ty::Array(element, _) => {
                let Some(size) = bytes(element).filter(|size| *size > 0) else {
                    return false;
                };
                current = element;
                off %= size;
            }
            ty::Adt(definition, args) if definition.is_struct() => {
                let Ok(layout) = tcx.layout_of(environment.as_query_input(current)) else {
                    return false;
                };
                let module = tcx.parent(definition.did());
                let field = definition.non_enum_variant().fields.iter_enumerated().find_map(
                    |(index, field)| {
                        let start = layout.fields.offset(index.as_usize()).bytes();
                        let field_ty = field.ty(tcx, args).skip_norm_wip();
                        let size = bytes(field_ty)?;
                        (start <= off && off < start + size).then_some((field, field_ty, start))
                    },
                );
                let Some((field, field_ty, start)) = field else {
                    return false;
                };
                if field.vis.map_id(|id| id.to_def_id()) == ty::Visibility::Restricted(module) {
                    return false;
                }
                current = field_ty;
                off -= start;
            }
            _ => return false,
        }
    }
    false
}

/// The nested structs `btf_struct_ids_match` walks through at most.
const NESTING: usize = 16;

/// `btf_struct_ids_match` at the offset zero, outside the strict match of a
/// release argument: whether the kernel struct `object` is the struct
/// `need`, or holds at its first byte a member whose kernel struct matches
/// it, the nested struct `btf_struct_walk` steps into (`struct tcp_sock`
/// through `inet_conn`, `icsk_inet` and `sk` to `__sk_common` of `struct
/// sock_common`).
pub(super) fn nests(tcx: TyCtxt<'_>, object: Symbol, need: &str) -> bool {
    let environment = ty::TypingEnv::fully_monomorphized();
    let mut current = object;
    for _ in 0..NESTING {
        if current.as_str() == need {
            return true;
        }
        let Some(def_id) =
            tcx.get_diagnostic_item(Symbol::intern(&format!("{KERNEL_OBJECT}{current}")))
        else {
            return false;
        };
        let ty = tcx.type_of(def_id).instantiate_identity().skip_norm_wip();
        let ty::Adt(definition, args) = ty.kind() else {
            return false;
        };
        let Ok(layout) = tcx.layout_of(environment.as_query_input(ty)) else {
            return false;
        };
        let first =
            definition.non_enum_variant().fields.iter_enumerated().find_map(|(index, field)| {
                let field = field.ty(tcx, args).skip_norm_wip();
                let bytes = tcx.layout_of(environment.as_query_input(field)).ok()?.size.bytes();
                (layout.fields.offset(index.as_usize()).bytes() == 0 && bytes > 0).then_some(field)
            });
        let Some(next) = first.and_then(|field| kernel_struct(tcx, field)) else {
            return false;
        };
        current = next;
    }
    false
}

/// The members the kernel keeps trusted past a trusted or RCU pointer
/// (`type_is_trusted`, `type_is_trusted_or_null`, the lists of
/// `BTF_TYPE_SAFE_TRUSTED` and `BTF_TYPE_SAFE_TRUSTED_OR_NULL`,
/// `kernel/bpf/verifier.c:5909` to `:5937`): the kernel struct, the member,
/// the kernel struct the member points to, and whether the load answers
/// `PTR_MAYBE_NULL` beside `PTR_TRUSTED`.
const TRUSTED_MEMBERS: &[(&str, &str, &str, bool)] = &[
    ("bpf_iter_meta", "seq", "seq_file", false),
    ("bpf_iter__task", "meta", "bpf_iter_meta", false),
    ("bpf_iter__task", "task", "task_struct", false),
    ("linux_binprm", "file", "file", false),
    ("file", "f_inode", "inode", false),
    ("dentry", "d_inode", "inode", true),
    ("socket", "sk", "sock", true),
    ("vm_area_struct", "vm_mm", "mm_struct", true),
    ("vm_area_struct", "vm_file", "file", true),
];

/// `check_ptr_to_btf_access` of a trusted or RCU register: the load of the
/// member `member` of the kernel struct `ty` reads the register of the
/// kernel struct the member points to, `PTR_TRUSTED`, `PTR_MAYBE_NULL`
/// where the second element holds, for a member of [`TRUSTED_MEMBERS`],
/// read through the identity of `ty` and the member name its BTF gives.
pub(super) fn trusted_member<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    member: Symbol,
) -> Option<(Symbol, bool)> {
    let structure = kernel_struct(tcx, ty)?;
    TRUSTED_MEMBERS.iter().find_map(|(owner, name, object, nullable)| {
        (*owner == structure.as_str() && *name == member.as_str())
            .then(|| (Symbol::intern(object), *nullable))
    })
}

/// The BTF register a context load of `size` bytes at `off` reads where it
/// reads an argument slot that BTF types (`btf_ctx_access`): the 8 bytes at
/// a multiple of 8 of the context of a BTF program
/// (`BPF_PROG_TYPE_TRACING`, `BPF_PROG_TYPE_STRUCT_OPS`,
/// `BPF_PROG_TYPE_LSM`), which hold a pointer to a kernel struct
/// (`PTR_TO_BTF_ID`) or a scalar as the BTF of the attach function types the
/// argument, `PTR_MAYBE_NULL` for an argument of a `struct_ops` member and
/// for an argument of an iterator past its `meta`, and `PTR_TRUSTED` for an
/// argument of a program whose arguments the kernel trusts
/// (`prog_args_trusted`: a tracing program of `BPF_TRACE_RAW_TP` or
/// `BPF_TRACE_ITER` and a `struct_ops` program; an LSM program reads the
/// trust of its hook, which its context leaves open).
pub(super) fn context_btf_slot(context: Context, off: i64, size: i64) -> Option<RegisterType> {
    if context.structure == Structure::BpfRawTracepointArgs
        && context.program == TRACING
        && context.attach == TRACE_ITER
        && size == 8
        && let Some(buffer) = iterator_buffer(context.hook, off)
    {
        return Some(RegisterType::BtfId {
            nullable: true,
            trusted: false,
            object: Some(Symbol::intern(buffer)),
            moved: false,
            id: 0,
        });
    }
    (context.structure == Structure::BpfRawTracepointArgs
        && matches!(context.program, TRACING | STRUCT_OPS | LSM)
        && size == 8
        && context_access(context, off, size, false) == Some(Scalar))
    .then_some(RegisterType::BtfId {
        nullable: context.program == STRUCT_OPS
            || (context.program == TRACING && context.attach == TRACE_ITER && off >= 8),
        trusted: context.program == STRUCT_OPS
            || (context.program == TRACING && matches!(context.attach, TRACE_RAW_TP | TRACE_ITER)),
        object: None,
        moved: false,
        id: 0,
    })
}

/// The name a BTF register takes in place of a kernel struct where it holds
/// the read-only buffer of an iterator argument (`PTR_TO_BUF | MEM_RDONLY`),
/// which no kernel struct identity spells.
pub(super) const RDONLY_BUFFER: &str = "rdonly_buf";

/// The name a BTF register takes in place of a kernel struct where it holds
/// the buffer of an iterator argument the program reads and writes
/// (`PTR_TO_BUF`).
pub(super) const RDWR_BUFFER: &str = "rdwr_buf";

/// The buffer the argument at `off` of the context of an iterator of the
/// target `hook` holds (`ctx_arg_info` of `bpf_iter_reg`, `PTR_TO_BUF |
/// PTR_MAYBE_NULL`): the key of a map element iterator (`bpf_map_elem`,
/// `sockmap`, `MEM_RDONLY`) and its value (`bpf_map_elem`,
/// `bpf_sk_storage_map`).
fn iterator_buffer(hook: Option<Symbol>, off: i64) -> Option<&'static str> {
    match (hook?.as_str(), off) {
        ("bpf_map_elem" | "sockmap", 16) => Some(RDONLY_BUFFER),
        ("bpf_map_elem" | "bpf_sk_storage_map", 24) => Some(RDWR_BUFFER),
        _ => None,
    }
}

/// A socket pointer register (`type_is_sk_pointer`): `PTR_TO_SOCKET`, whose
/// loads `bpf_sock_is_valid_access` admits, `PTR_TO_SOCK_COMMON`, whose
/// loads `bpf_sock_common_is_valid_access` admits, or `PTR_TO_TCP_SOCK`,
/// whose loads `bpf_tcp_sock_is_valid_access` admits, `PTR_MAYBE_NULL` where
/// the register may hold null.
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Sock {
    /// `PTR_TO_SOCK_COMMON`, which hides the fields of a full socket.
    pub(super) common: bool,
    /// `PTR_TO_TCP_SOCK`: the fields of `struct bpf_tcp_sock`.
    pub(super) tcp: bool,
    /// `PTR_MAYBE_NULL`.
    pub(super) nullable: bool,
}

impl Sock {
    /// The bytes of the struct whose fields the socket pointer reaches.
    pub(super) fn bytes(self) -> u64 {
        if self.tcp { TCP_SOCK_BYTES } else { SOCK_BYTES }
    }
}

/// The bytes of `struct bpf_sock`, the fields a socket pointer reaches.
pub(super) const SOCK_BYTES: u64 = 80;

/// The bytes of `struct bpf_tcp_sock` up to the end of `icsk_retransmits`
/// (`BPF_TCP_SOCK_GET_COMMON_LAST_FIELD`), the fields a TCP socket pointer
/// reaches.
const TCP_SOCK_BYTES: u64 = 112;

/// The offsets of `bytes_received` and `bytes_acked` in `struct
/// bpf_tcp_sock`, the two fields of 8 bytes.
const TCP_SOCK_WIDE_FIELDS: [i64; 2] = [80, 88];

/// The socket register a context load of `size` bytes at `off` answers
/// (`info->reg_type` of `is_valid_access`), where the program type admits the
/// load of that pointer field whole: `sk` of `struct bpf_sock_addr` and of
/// `struct bpf_sockopt` (`PTR_TO_SOCKET`), of `struct bpf_sock_ops`
/// (`PTR_TO_SOCKET_OR_NULL`) and of `struct __sk_buff`
/// (`PTR_TO_SOCK_COMMON_OR_NULL`).
pub(super) fn context_socket(context: Context, off: i64, size: i64) -> Option<Sock> {
    if context_access(context, off, size, false) != Some(Pointer) {
        return None;
    }
    match (context.structure, off) {
        (Structure::BpfSockAddr, 64) | (Structure::BpfSockopt, 0) => {
            Some(Sock { common: false, tcp: false, nullable: false })
        }
        (Structure::BpfSockOps, 184) => Some(Sock { common: false, tcp: false, nullable: true }),
        (Structure::SkBuff, SKB_SK) => Some(Sock { common: true, tcp: false, nullable: true }),
        _ => None,
    }
}

/// `check_sock_access`: the kernel admits loads alone through a socket
/// pointer (`R1 cannot write into sock`), each at a field of `struct
/// bpf_sock` at the width `bpf_sock_is_valid_access` admits, and a socket of
/// `PTR_TO_SOCK_COMMON` hides `type`, `protocol`, `mark` and `priority`
/// (`bpf_sock_common_is_valid_access`). A TCP socket admits each field of
/// `struct bpf_tcp_sock` whole at an offset its size divides, 8 bytes of
/// `bytes_received` and `bytes_acked` and 4 bytes of every other field
/// (`bpf_tcp_sock_is_valid_access`).
pub(super) fn socket_access(sock: Sock, off: i64, size: i64, write: bool) -> bool {
    if write
        || size <= 0
        || off < 0
        || off.checked_add(size).is_none_or(|end| end > sock.bytes() as i64)
    {
        return false;
    }
    if sock.tcp {
        return off % size == 0 && size == if TCP_SOCK_WIDE_FIELDS.contains(&off) { 8 } else { 4 };
    }
    if sock.common && matches!(off, 8..=23) {
        return false;
    }
    bpf_sock(off, size)
}

/// `check_ctx_access`: what the access of `size` bytes at `off` answers
/// where the program type of `context` admits it. Each program type reads
/// its own `is_valid_access`, for the loader that holds every capability
/// the type asks for; a context struct outside the program type admits zero
/// accesses.
pub(super) fn context_access(context: Context, off: i64, size: i64, write: bool) -> Option<Field> {
    if size <= 0 || off < 0 || off.checked_add(size)? > i64::try_from(context.bytes).ok()? {
        return None;
    }
    // A program that replaces a function of another program
    // (`BPF_PROG_TYPE_EXT`) reads the context through the rules of the type of
    // that program (`resolve_prog_type`): the program type whose context the
    // struct alone names. The `__sk_buff` of several program types and the
    // argument slots of the tracing types leave that type open.
    let program = if context.program == EXT {
        match context.structure {
            Structure::XdpMd => XDP,
            Structure::BpfSock => CGROUP_SOCK,
            Structure::BpfSockAddr => CGROUP_SOCK_ADDR,
            Structure::BpfSockOps => SOCK_OPS,
            Structure::SkMsgMd => SK_MSG,
            Structure::SkReuseportMd => SK_REUSEPORT,
            Structure::BpfSockopt => CGROUP_SOCKOPT,
            Structure::BpfSysctl => CGROUP_SYSCTL,
            Structure::BpfCgroupDevCtx => CGROUP_DEVICE,
            Structure::BpfSkLookup => SK_LOOKUP,
            Structure::PtRegs => KPROBE,
            Structure::BpfPerfEventData => PERF_EVENT,
            Structure::BpfNfCtx => NETFILTER,
            Structure::TraceEntry => TRACEPOINT,
            Structure::Syscall => SYSCALL,
            Structure::SkBuff | Structure::BpfRawTracepointArgs => return None,
        }
    } else {
        context.program
    };
    match (context.structure, program) {
        (Structure::SkBuff, SOCKET_FILTER) => sk_filter(off, size, write),
        (Structure::SkBuff, SCHED_CLS | SCHED_ACT) => tc_cls_act(off, size, write),
        (Structure::SkBuff, CGROUP_SKB) => cg_skb(off, size, write),
        (Structure::SkBuff, LWT_IN | LWT_OUT | LWT_XMIT | LWT_SEG6LOCAL) => lwt(off, size, write),
        (Structure::SkBuff, SK_SKB) => sk_skb(off, size, write),
        (Structure::SkBuff, FLOW_DISSECTOR) => flow_dissector(off, size, write),
        (Structure::XdpMd, XDP) => xdp(off, size, write, context.attach),
        (Structure::BpfSock, CGROUP_SOCK) => sock_filter(off, size, write, context.attach),
        (Structure::BpfSockAddr, CGROUP_SOCK_ADDR) => sock_addr(off, size, write, context.attach),
        (Structure::BpfSockOps, SOCK_OPS) => sock_ops(off, size, write),
        (Structure::SkMsgMd, SK_MSG) => sk_msg(off, size, write),
        (Structure::SkReuseportMd, SK_REUSEPORT) => sk_reuseport(off, size, write),
        (Structure::BpfSockopt, CGROUP_SOCKOPT) => cg_sockopt(off, size, write, context.attach),
        (Structure::BpfSysctl, CGROUP_SYSCTL) => sysctl(off, size, write),
        (Structure::BpfCgroupDevCtx, CGROUP_DEVICE) => cgroup_dev(off, size, write),
        (Structure::BpfSkLookup, SK_LOOKUP) => sk_lookup(off, size, write),
        (Structure::PtRegs, KPROBE) => kprobe(off, size),
        (Structure::BpfPerfEventData, PERF_EVENT) => perf_event(off, size, write),
        (Structure::BpfRawTracepointArgs, RAW_TRACEPOINT) => raw_tracepoint(off, size, write),
        (Structure::BpfRawTracepointArgs, RAW_TRACEPOINT_WRITABLE) => {
            if off == 0 {
                return (!write && size == 8).then_some(Pointer);
            }
            raw_tracepoint(off, size, write)
        }
        (Structure::BpfRawTracepointArgs, TRACING | STRUCT_OPS | LSM) => {
            btf_arguments(off, size, write)
        }
        (Structure::BpfNfCtx, NETFILTER) => netfilter(off, size, write),
        (Structure::TraceEntry, TRACEPOINT) => tracepoint(off, size, write),
        _ => None,
    }
}

// The fields of `struct __sk_buff`, each as the range of its bytes.
const SKB_MARK: std::ops::RangeInclusive<i64> = 8..=11;
const SKB_QUEUE_MAPPING: std::ops::RangeInclusive<i64> = 12..=15;
const SKB_PRIORITY: std::ops::RangeInclusive<i64> = 32..=35;
const SKB_TC_INDEX: std::ops::RangeInclusive<i64> = 44..=47;
const SKB_CB: std::ops::RangeInclusive<i64> = 48..=67;
const SKB_TC_CLASSID: std::ops::RangeInclusive<i64> = 72..=75;
const SKB_DATA: std::ops::RangeInclusive<i64> = 76..=79;
const SKB_DATA_END: std::ops::RangeInclusive<i64> = 80..=83;
/// `family` to `local_port`.
const SKB_SOCKET: std::ops::RangeInclusive<i64> = 88..=139;
const SKB_DATA_META: std::ops::RangeInclusive<i64> = 140..=143;
const SKB_FLOW_KEYS: std::ops::RangeInclusive<i64> = 144..=151;
const SKB_TSTAMP: std::ops::RangeInclusive<i64> = 152..=159;
const SKB_WIRE_LEN: std::ops::RangeInclusive<i64> = 160..=163;
const SKB_SK: i64 = 168;
const SKB_TSTAMP_TYPE: i64 = 180;
const SKB_HWTSTAMP: std::ops::RangeInclusive<i64> = 184..=191;

/// `bpf_skb_is_valid_access`: the checks every `__sk_buff` program type
/// shares.
fn sk_buff(off: i64, size: i64, write: bool) -> Option<Field> {
    if off % size != 0 {
        return None;
    }
    let admitted = match off {
        _ if SKB_CB.contains(&off) => off + size <= *SKB_CB.end() + 1,
        // `remote_ip4`, `local_ip4`, `remote_ip6` and `local_ip6`, and the
        // packet pointers.
        92..=131 => size == 4,
        _ if SKB_DATA.contains(&off)
            || SKB_DATA_META.contains(&off)
            || SKB_DATA_END.contains(&off) =>
        {
            size == 4
        }
        _ if SKB_FLOW_KEYS.contains(&off) => false,
        _ if SKB_HWTSTAMP.contains(&off) => !write && size == 8,
        _ if SKB_TSTAMP.contains(&off) => size == 8,
        SKB_SK => return (!write && size == 8).then_some(Pointer),
        // The upper bytes of `sk`, `tstamp_type` and the padding after it.
        169..=175 | SKB_TSTAMP_TYPE..=183 => false,
        _ if write => size == 4,
        _ => narrow(size, 4),
    };
    admitted.then_some(Scalar)
}

/// The packet pointers an `__sk_buff` load answers in the program types that
/// reach the packet.
fn sk_buff_packet(off: i64, size: i64, write: bool, meta: bool) -> Option<Field> {
    let field = sk_buff(off, size, write)?;
    if SKB_DATA.contains(&off)
        || SKB_DATA_END.contains(&off)
        || meta && SKB_DATA_META.contains(&off)
    {
        return Some(Pointer);
    }
    Some(field)
}

/// `sk_filter_is_valid_access`: `BPF_PROG_TYPE_SOCKET_FILTER`.
fn sk_filter(off: i64, size: i64, write: bool) -> Option<Field> {
    if SKB_TC_CLASSID.contains(&off)
        || SKB_DATA.contains(&off)
        || SKB_DATA_META.contains(&off)
        || SKB_DATA_END.contains(&off)
        || SKB_SOCKET.contains(&off)
        || SKB_TSTAMP.contains(&off)
        || SKB_WIRE_LEN.contains(&off)
        || SKB_HWTSTAMP.contains(&off)
    {
        return None;
    }
    if write && !SKB_CB.contains(&off) {
        return None;
    }
    sk_buff(off, size, write)
}

/// `tc_cls_act_is_valid_access`: `BPF_PROG_TYPE_SCHED_CLS` and
/// `BPF_PROG_TYPE_SCHED_ACT`.
fn tc_cls_act(off: i64, size: i64, write: bool) -> Option<Field> {
    if write
        && ![
            SKB_MARK,
            SKB_TC_INDEX,
            SKB_PRIORITY,
            SKB_TC_CLASSID,
            SKB_CB,
            SKB_TSTAMP,
            SKB_QUEUE_MAPPING,
        ]
        .iter()
        .any(|field| field.contains(&off))
    {
        return None;
    }
    if SKB_SOCKET.contains(&off) {
        return None;
    }
    if off == SKB_TSTAMP_TYPE {
        return (size == 1).then_some(Scalar);
    }
    sk_buff_packet(off, size, write, true)
}

/// `cg_skb_is_valid_access`: `BPF_PROG_TYPE_CGROUP_SKB`, for the loader
/// that holds `CAP_BPF`.
fn cg_skb(off: i64, size: i64, write: bool) -> Option<Field> {
    if SKB_TC_CLASSID.contains(&off) || SKB_DATA_META.contains(&off) || SKB_WIRE_LEN.contains(&off)
    {
        return None;
    }
    if write
        && ![SKB_MARK, SKB_PRIORITY, SKB_CB, SKB_TSTAMP].iter().any(|field| field.contains(&off))
    {
        return None;
    }
    sk_buff_packet(off, size, write, false)
}

/// `lwt_is_valid_access`: `BPF_PROG_TYPE_LWT_IN`, `BPF_PROG_TYPE_LWT_OUT`,
/// `BPF_PROG_TYPE_LWT_XMIT` and `BPF_PROG_TYPE_LWT_SEG6LOCAL`.
fn lwt(off: i64, size: i64, write: bool) -> Option<Field> {
    if SKB_TC_CLASSID.contains(&off)
        || SKB_SOCKET.contains(&off)
        || SKB_DATA_META.contains(&off)
        || SKB_TSTAMP.contains(&off)
        || SKB_WIRE_LEN.contains(&off)
        || SKB_HWTSTAMP.contains(&off)
    {
        return None;
    }
    if write && ![SKB_MARK, SKB_PRIORITY, SKB_CB].iter().any(|field| field.contains(&off)) {
        return None;
    }
    sk_buff_packet(off, size, write, false)
}

/// `sk_skb_is_valid_access`: `BPF_PROG_TYPE_SK_SKB`.
fn sk_skb(off: i64, size: i64, write: bool) -> Option<Field> {
    if SKB_TC_CLASSID.contains(&off)
        || SKB_DATA_META.contains(&off)
        || SKB_TSTAMP.contains(&off)
        || SKB_WIRE_LEN.contains(&off)
        || SKB_HWTSTAMP.contains(&off)
    {
        return None;
    }
    if write && ![SKB_TC_INDEX, SKB_PRIORITY].iter().any(|field| field.contains(&off)) {
        return None;
    }
    if SKB_MARK.contains(&off) {
        return None;
    }
    sk_buff_packet(off, size, write, false)
}

/// `flow_dissector_is_valid_access`: `BPF_PROG_TYPE_FLOW_DISSECTOR` reads
/// the packet pointers and the flow keys alone.
fn flow_dissector(off: i64, size: i64, write: bool) -> Option<Field> {
    if write {
        return None;
    }
    match off {
        76 | 80 => (size == 4).then_some(Pointer),
        144 => (size == 8).then_some(Pointer),
        _ => None,
    }
}

/// `xdp_is_valid_access` and `__is_valid_xdp_access`: `BPF_PROG_TYPE_XDP`
/// reads each field of `struct xdp_md` whole, `egress_ifindex` (20) on the
/// devmap attach type alone, and the program that runs on the host writes
/// none.
fn xdp(off: i64, size: i64, write: bool, attach: u32) -> Option<Field> {
    if attach != XDP_DEVMAP && off == 20 {
        return None;
    }
    if write || off % size != 0 || size != 4 {
        return None;
    }
    match off {
        0 | 4 | 8 => Some(Pointer),
        _ => Some(Scalar),
    }
}

/// `bpf_sock_is_valid_access`: the fields of `struct bpf_sock`.
fn bpf_sock(off: i64, size: i64) -> bool {
    if off % size != 0 {
        return false;
    }
    match off {
        // `state`, `family`, `type`, `protocol`, `src_port`,
        // `rx_queue_mapping`, `src_ip4`, `src_ip6`, `dst_ip4` and `dst_ip6`.
        72 | 4 | 8 | 12 | 44 | 76 | 24..=27 | 28..=43 | 52..=55 | 56..=71 => narrow(size, 4),
        // `dst_port`, and the 4-byte load that reads it with its padding.
        48..=49 => narrow(size, if size == 4 { 4 } else { 2 }),
        50..=51 => false,
        _ => size == 4,
    }
}

/// `sock_filter_is_valid_access` and `__sock_filter_check_attach_type`:
/// `BPF_PROG_TYPE_CGROUP_SOCK`.
fn sock_filter(off: i64, size: i64, write: bool, attach: u32) -> Option<Field> {
    if !bpf_sock(off, size) {
        return None;
    }
    let admitted = match off {
        // `bound_dev_if`, `mark` and `priority`.
        0..=3 | 16..=23 => matches!(attach, CGROUP_INET_SOCK_CREATE | CGROUP_INET_SOCK_RELEASE),
        24..=27 => attach == CGROUP_INET4_POST_BIND && !write,
        28..=43 => attach == CGROUP_INET6_POST_BIND && !write,
        44..=47 => matches!(attach, CGROUP_INET4_POST_BIND | CGROUP_INET6_POST_BIND) && !write,
        _ => !write,
    };
    admitted.then_some(Scalar)
}

/// `sock_addr_is_valid_access`: `BPF_PROG_TYPE_CGROUP_SOCK_ADDR`, whose
/// addresses follow the family of the attach type.
fn sock_addr(off: i64, size: i64, write: bool, attach: u32) -> Option<Field> {
    if off % size != 0 {
        return None;
    }
    let inet4 = matches!(
        attach,
        CGROUP_INET4_BIND
            | CGROUP_INET4_CONNECT
            | CGROUP_INET4_GETPEERNAME
            | CGROUP_INET4_GETSOCKNAME
            | CGROUP_UDP4_SENDMSG
            | CGROUP_UDP4_RECVMSG
    );
    let inet6 = matches!(
        attach,
        CGROUP_INET6_BIND
            | CGROUP_INET6_CONNECT
            | CGROUP_INET6_GETPEERNAME
            | CGROUP_INET6_GETSOCKNAME
            | CGROUP_UDP6_SENDMSG
            | CGROUP_UDP6_RECVMSG
    );
    let family = match off {
        4..=7 => inet4,
        8..=23 => inet6,
        40..=43 => attach == CGROUP_UDP4_SENDMSG,
        44..=59 => attach == CGROUP_UDP6_SENDMSG,
        _ => true,
    };
    if !family {
        return None;
    }
    // `bpf_ctx_wide_access_ok` on `user_ip6` (8) and `msg_src_ip6` (44).
    let wide = |start: i64, end: i64| size == 8 && off >= start && off + 8 <= end && off % 8 == 0;
    let admitted = match off {
        // `user_ip4`, `user_ip6`, `user_port`, `msg_src_ip4` and
        // `msg_src_ip6`.
        4..=27 | 40..=59 => {
            wide(8, 24) || wide(44, 60) || if write { size == 4 } else { narrow(size, 4) }
        }
        64 => return (!write && size == 8).then_some(Pointer),
        // The padding before `sk` and its upper bytes.
        60..=63 | 65..=71 => false,
        _ => !write && size == 4,
    };
    admitted.then_some(Scalar)
}

/// `sock_ops_is_valid_access`: `BPF_PROG_TYPE_SOCK_OPS`.
fn sock_ops(off: i64, size: i64, write: bool) -> Option<Field> {
    if off % size != 0 {
        return None;
    }
    if write {
        // `reply` (4) and the transmit field at 164.
        return (matches!(off, 4 | 164) && size == 4).then_some(Scalar);
    }
    match off {
        // `bytes_received` and `bytes_acked`.
        168..=183 => (size == 8).then_some(Scalar),
        // `sk`, `skb_data` and `skb_data_end`.
        184 | 192 | 200 => (size == 8).then_some(Pointer),
        // `skb_tcp_flags`.
        212 => narrow(size, 4).then_some(Scalar),
        // `skb_hwtstamp`.
        216 => (size == 8).then_some(Scalar),
        // The upper bytes of the 8-byte fields.
        185..=191 | 193..=199 | 201..=207 | 217..=223 => None,
        _ => (size == 4).then_some(Scalar),
    }
}

/// `sk_msg_is_valid_access`: `BPF_PROG_TYPE_SK_MSG` reads alone.
fn sk_msg(off: i64, size: i64, write: bool) -> Option<Field> {
    if write || off % size != 0 {
        return None;
    }
    match off {
        // `data`, `data_end` and `sk`.
        0 | 8 | 72 => (size == 8).then_some(Pointer),
        // `family` to `size`.
        16..=71 => (size == 4).then_some(Scalar),
        _ => None,
    }
}

/// `sk_reuseport_is_valid_access`: `BPF_PROG_TYPE_SK_REUSEPORT` reads alone.
fn sk_reuseport(off: i64, size: i64, write: bool) -> Option<Field> {
    if write || off % size != 0 {
        return None;
    }
    match off {
        // `data`, `data_end`, `sk` and `migrating_sk`.
        0 | 8 | 40 | 48 => (size == 8).then_some(Pointer),
        // The 4 bytes at 32, read whole.
        32 => (size == 4).then_some(Scalar),
        // `eth_protocol`, which reads at least the 2 bytes of
        // `skb->protocol`.
        20..=23 => (size >= 2 && narrow(size, 4)).then_some(Scalar),
        // `len`, `ip_protocol` and `bind_inany`.
        16..=19 | 24..=31 => narrow(size, 4).then_some(Scalar),
        _ => None,
    }
}

/// `cg_sockopt_is_valid_access`: `BPF_PROG_TYPE_CGROUP_SOCKOPT`.
fn cg_sockopt(off: i64, size: i64, write: bool, attach: u32) -> Option<Field> {
    if off % size != 0 {
        return None;
    }
    let admitted = match off {
        // `retval`.
        36 => size == 4 && attach == CGROUP_GETSOCKOPT,
        // `level` and `optname`.
        24 | 28 if write => size == 4 && attach == CGROUP_SETSOCKOPT,
        // `optlen`.
        32 if write => size == 4,
        _ if write => false,
        // `sk`, `optval` and `optval_end`.
        0 | 8 | 16 => return (size == 8).then_some(Pointer),
        1..=7 | 9..=15 | 17..=23 => false,
        _ => size == 4,
    };
    admitted.then_some(Scalar)
}

/// `sysctl_is_valid_access`: `BPF_PROG_TYPE_CGROUP_SYSCTL`.
fn sysctl(off: i64, size: i64, write: bool) -> Option<Field> {
    if off % size != 0 {
        return None;
    }
    let admitted = match off {
        // `write`.
        0..=3 => !write && narrow(size, 4),
        // `file_pos`.
        4..=7 if write => size == 4,
        4..=7 => narrow(size, 4),
        _ => false,
    };
    admitted.then_some(Scalar)
}

/// `cgroup_dev_is_valid_access`: `BPF_PROG_TYPE_CGROUP_DEVICE` reads alone.
fn cgroup_dev(off: i64, size: i64, write: bool) -> Option<Field> {
    if write || off % size != 0 {
        return None;
    }
    let admitted = match off {
        // `access_type`.
        0..=3 => narrow(size, 4),
        _ => size == 4,
    };
    admitted.then_some(Scalar)
}

/// `sk_lookup_is_valid_access`: `BPF_PROG_TYPE_SK_LOOKUP` reads alone.
fn sk_lookup(off: i64, size: i64, write: bool) -> Option<Field> {
    if write || off % size != 0 {
        return None;
    }
    match off {
        // `sk` and `cookie`.
        0 => (size == 8).then_some(Pointer),
        // `family`, `protocol`, `remote_ip4`, `remote_ip6`, `local_ip4`,
        // `local_ip6`, `local_port` and `ingress_ifindex`.
        8..=35 | 40..=67 => narrow(size, 4).then_some(Scalar),
        // `remote_port`, which a 4-byte load reads with its padding.
        36..=37 => (size == 4 || narrow(size, 2)).then_some(Scalar),
        // The zero padding after `remote_port`.
        38..=39 => narrow(size, 2).then_some(Scalar),
        _ => None,
    }
}

/// `kprobe_prog_is_valid_access`: `BPF_PROG_TYPE_KPROBE` reads and writes
/// `struct pt_regs` at any aligned offset; a write marks the program
/// (`kprobe_write_ctx`), which the attach of a kprobe ends later.
fn kprobe(off: i64, size: i64) -> Option<Field> {
    (off % size == 0).then_some(Scalar)
}

/// `tp_prog_is_valid_access`: a load of a tracepoint record past its common
/// header (`sizeof(void *)`) and inside `PERF_MAX_TRACE_SIZE`, aligned to its
/// size.
fn tracepoint(off: i64, size: i64, write: bool) -> Option<Field> {
    (!write && (8..8192).contains(&off) && off % size == 0).then_some(Scalar)
}

/// `pe_prog_is_valid_access`: `BPF_PROG_TYPE_PERF_EVENT` reads the registers
/// whole and `sample_period` (168) and `addr` (176) narrow.
fn perf_event(off: i64, size: i64, write: bool) -> Option<Field> {
    if write || off % size != 0 {
        return None;
    }
    let admitted = match off {
        168..=183 => narrow(size, 8),
        _ => size == 8,
    };
    admitted.then_some(Scalar)
}

/// `raw_tp_prog_is_valid_access` and `bpf_tracing_ctx_access`:
/// `BPF_PROG_TYPE_RAW_TRACEPOINT` reads its 12 argument slots at any aligned
/// offset.
fn raw_tracepoint(off: i64, size: i64, write: bool) -> Option<Field> {
    (!write && off < TRACING_BYTES && off % size == 0).then_some(Scalar)
}

/// `bpf_tracing_btf_ctx_access` and `btf_ctx_access`: the BTF programs
/// (`BPF_PROG_TYPE_TRACING`, `BPF_PROG_TYPE_STRUCT_OPS`,
/// `BPF_PROG_TYPE_LSM`) read each argument slot of the attach function at
/// an offset that is a multiple of 8 (`func '%s' offset %d is not multiple
/// of 8`), with a load of 1, 2, 4 or 8 bytes aligned to its width
/// (`bpf_tracing_ctx_access`); the context names the slots and leaves their
/// types to BTF, so a load from the start of a slot reads its value.
fn btf_arguments(off: i64, size: i64, write: bool) -> Option<Field> {
    (!write
        && off < TRACING_BYTES
        && off % 8 == 0
        && matches!(size, 1 | 2 | 4 | 8)
        && off % size == 0)
        .then_some(Scalar)
}

/// `nf_is_valid_access`: `BPF_PROG_TYPE_NETFILTER` reads the two kernel
/// object pointers whole.
fn netfilter(off: i64, size: i64, write: bool) -> Option<Field> {
    (!write && matches!(off, 0 | 8) && size == 8).then_some(Pointer)
}
