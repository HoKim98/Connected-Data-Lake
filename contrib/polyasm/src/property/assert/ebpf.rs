//! eBPF arithmetic, control flow and memory safety requirements.
//!
//! Every positive and negative requirement is evaluated by the default build.
//! Inputs describe scalar registers and borrowed memory regions. Each family
//! keeps its source program names and its positive or negative expectation.

mod alignment;
mod arithmetic;
mod atomic;
mod bounds;
mod byte_swap;
mod call;
mod checkers;
mod classic;
mod control_flow;
mod division;
mod dynptr;
mod exception;
mod global_function;
mod helper;
mod immediate;
mod initialization;
mod iterator;
mod jump;
mod liveness;
mod load;
mod r#loop;
mod map_value;
mod null_pointer;
mod packet;
mod precision;
mod scalar;
mod sign_extension;
mod spill_fill;
mod stack;
mod subregister;

use super::*;

unsafe extern "C" {

    /// An instruction every eBPF checker ends wherever it stands.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_ebpf_ended"
    )]
    safe fn polyasm_assert_ebpf_ended() -> u64;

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
}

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

/// The type of a kernel member [`btf_member`] loads: an integer of the
/// width of the member, or the pointer the 8 bytes of a pointer member hold.
trait Member {
    /// The bytes of the member.
    const WIDTH: u32;

    /// The member the low [`Member::WIDTH`] bytes of `word` hold.
    fn from_word(word: u64) -> Self;
}

impl Member for i64 {
    const WIDTH: u32 = 8;

    #[inline(always)]
    fn from_word(word: u64) -> Self {
        word.cast_signed()
    }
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

/// A scalar stream supplied by the caller, followed by zeroes.
#[inline(never)]
fn next_scalar(scalars: &mut &[u64]) -> u64 {
    if let Some((&value, rest)) = scalars.split_first() {
        *scalars = rest;
        value
    } else {
        0
    }
}

struct ScalarCall<'a, 'b> {
    memory: *mut u8,
    scalars: &'a mut &'b [u64],
}

/// A synchronous numeric callback shares its caller's scalar stream.
#[inline(never)]
fn scalar_loop(
    count: u64,
    callback: extern "C" fn(u64, *mut u8) -> i64,
    memory: *mut u8,
    flags: u64,
    scalars: &mut &[u64],
) -> u64 {
    let mut call = ScalarCall { memory, scalars };
    bpf_loop(count, callback, (&raw mut call).cast(), flags)
}

/// Each successful step writes one signed integer into the caller's four-byte
/// slot.
#[inline(never)]
fn next_number(
    numbers: &mut core::ops::Range<i32>,
    value: &mut i32,
) -> *const u8 {
    match numbers.next() {
        Some(next) => {
            *value = next;
            core::ptr::from_ref(value).cast::<u8>()
        }
        None => core::ptr::null(),
    }
}
