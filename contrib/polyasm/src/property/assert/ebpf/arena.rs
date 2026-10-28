//! Arenas: the pages of a `BPF_MAP_TYPE_ARENA` map that a program maps into
//! user space too, allocates, reserves and frees through
//! `bpf_arena_alloc_pages`, `bpf_arena_reserve_pages` and
//! `bpf_arena_free_pages`, and addresses through arena pointers, which the
//! kernel admits at any offset and size and through any arithmetic, the JIT
//! turning each access into a probe access at the low 32 bits of the
//! pointer; an instruction takes arena pointers on all its paths or on none
//! of them, and a kfunc takes an arena pointer in a register of a program
//! that addresses an arena.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_arena.c`: `basic_alloc1_nosleep`, `basic_alloc1`,
//!   `free_scalar_below_arena`, `basic_alloc2_nosleep`, `basic_alloc2`,
//!   `basic_alloc3_nosleep`, `basic_alloc3`, `basic_reserve1_nosleep`,
//!   `basic_reserve1`, `basic_reserve2_nosleep`, `basic_reserve2`,
//!   `reserve_twice_nosleep`, `reserve_twice`,
//!   `reserve_invalid_region_nosleep`, `reserve_invalid_region`, `iter_maps1`
//!   to `iter_maps3`, `arena_kfuncs_under_bpf_lock`, `scalar_add_arena_ptr`,
//!   `arena_ptr_add_arena_ptr`, `mixed_arena_scalar_alu64_scalar_first`,
//!   `mixed_arena_scalar_alu64_arena_first`, `scalar_xor_arena_ptr`,
//!   `arena_ptr_add_to_non_arena_ptr`, `non_arena_ptr_add_to_arena_ptr`,
//!   `mixed_arena_stack_atomic` ("arena and stack atomic at the same
//!   instruction"), `check_arena_arg_ret`.
//! - `progs/verifier_arena_globals1.c`: `check_reserve1`, `check_relocation`.
//! - `progs/verifier_arena_globals2.c`: `check_reserve2`.
//! - `progs/verifier_arena_large.c`: `big_alloc1`, `access_reserved`,
//!   `request_partially_reserved`, `free_reserved`, `big_alloc2`, `big_alloc3`.
//! - `progs/arena_kfunc.c`: `arena_arg_forms`, `arena_arg_rebase`,
//!   `arena_args5`, `arena_arg_mixed`, `arena_arg_unpopulated`,
//!   `arena_arg_no_arena`, `arena_arg_bad_reg`, `arena_arg_stack`.
//! - `progs/arena_kfunc_jit.c`: `arena_arg_jit_rebase`,
//!   `arena_arg_jit_nullable`, `arena_arg_jit_args5`.
//! - `progs/verifier_ldsx.c`: "Arena LDSX Disasm" (`arena_ldsx_disasm`), "Arena
//!   LDSX Exception" (`arena_ldsx_exception`), "Arena LDSX, S8" to "Arena LDSX,
//!   S32" (`arena_ldsx_s8` to `arena_ldsx_s32`).
//! - `progs/verifier_zext.c`: `arena_ptr`, `zext_arena_cmpxchg32`.
//! - `progs/compute_live_registers.c`: `addr_space_cast`.
//! - `prog_tests/arena_direct_value.c`: `arena_direct_value/one_past_end`.
//!
//! `__PAGE_SIZE` and `PAGE_SIZE` read as 4096, the page of x86-64, and
//! `NUMA_NO_NODE` as `-1`. The arena of `progs/verifier_arena.c` starts at
//! `ARENA_VM_START`, `(1ull << 44) | (~0u - __PAGE_SIZE * 2 + 1)` on x86-64.
//! A program the source guards by `__BPF_FEATURE_ADDR_SPACE_CAST` or
//! `__BPF_FEATURE_STACK_ARGUMENT` reads as the program a compiler with the
//! feature emits, the program the kernel selftests load. A program without
//! a verdict annotation takes the success the loader takes by default. A
//! `.bss` global a program writes reads as a `&mut` argument of its type,
//! and as a `static mut` of the block where a global function reaches it;
//! the arena map a global function reaches reads as a `static` byte of the
//! block, handed through `&raw const`.

use core::{
    mem::MaybeUninit,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

use super::*;

/// `bpf_for(i, start, end) body`: a `bpf_iter_num` iterator over `start` to
/// `end`, the body run with `i` the number each step answers while the
/// answer stands non-null and `i` lies in `start..end`, and the iterator
/// destroyed past the loop.
#[rustc_macro_transparency = "semiopaque"]
macro bpf_for($i:ident in $start:expr, $end:expr => $body:block) {{
    let mut it = MaybeUninit::<u64>::uninit();
    let it = it.as_mut_ptr().cast::<u8>();
    bpf_iter_num_new(it, $start, $end);
    loop {
        let t = bpf_iter_num_next(it);
        if t.is_null() {
            break;
        }
        let $i = low32(load32(t, 0)).cast_signed();
        if !($start..$end).contains(&$i) {
            break;
        }
        $body
    }
    bpf_iter_num_destroy(it);
}}

/// `progs/verifier_arena.c:28` to `:122`: two pages allocated and written,
/// a third allocation of the two-page arena answering null, the pages read
/// back, the second freed and read again; the same with a third page
/// allocated into the freed one; and a free of the scalar
/// `ARENA_VM_START - __PAGE_SIZE` below the arena between two allocations
/// that answer null. `SEC("socket")`, `SEC("syscall")` and
/// `SEC("syscall")` with `__success __retval(0)`: the kernel loads the three
/// programs.
const _: () = {
    #[inline(never)]
    fn basic_alloc1_nosleep(arena: *const u8) -> u64 {
        let page1 = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if page1 == 0 {
            return 1;
        }
        arena_store(page1, 4, 1);
        let page2 = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if page2 == 0 {
            return 2;
        }
        arena_store(page2, 4, 2);
        let no_page = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if no_page != 0 {
            return 3;
        }
        if arena_load(page1, 4) != 1 {
            return 4;
        }
        if arena_load(page2, 4) != 2 {
            return 5;
        }
        bpf_arena_free_pages(arena, page2, 1);
        if arena_load(page1, 4) != 1 {
            return 6;
        }
        if arena_load(page2, 4) != 0 && arena_load(page2, 4) != 2 {
            return 7;
        }
        0
    }

    #[inline(never)]
    fn basic_alloc1(arena: *const u8) -> u64 {
        let page1 = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if page1 == 0 {
            return 1;
        }
        arena_store(page1, 4, 1);
        let page2 = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if page2 == 0 {
            return 2;
        }
        arena_store(page2, 4, 2);
        let no_page = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if no_page != 0 {
            return 3;
        }
        if arena_load(page1, 4) != 1 {
            return 4;
        }
        if arena_load(page2, 4) != 2 {
            return 5;
        }
        bpf_arena_free_pages(arena, page2, 1);
        if arena_load(page1, 4) != 1 {
            return 6;
        }
        if arena_load(page2, 4) != 0 {
            return 7;
        }
        let page3 = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if page3 == 0 {
            return 8;
        }
        arena_store(page3, 4, 3);
        if page2 != page3 {
            return 9;
        }
        if arena_load(page1, 4) != 1 {
            return 10;
        }
        0
    }

    #[inline(never)]
    fn free_scalar_below_arena(arena: *const u8) -> u64 {
        let bad_addr: u64 =
            ((1_u64 << 44) | u64::from(!0_u32 - 4096 * 2 + 1)) - 4096;
        let page1 = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if page1 == 0 {
            return 1;
        }
        let page2 = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if page2 == 0 {
            return 2;
        }
        let page3 = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if page3 != 0 {
            return 3;
        }
        bpf_arena_free_pages(arena, bad_addr, 1);
        let page3 = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if page3 != 0 {
            return 4;
        }
        0
    }

    holds!(
        basic_alloc1_nosleep,
        basic_alloc1,
        free_scalar_below_arena,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_arena.c:126` to `:202`: two pages allocated at `page1`,
/// the bytes at `page1`, `page1 + __PAGE_SIZE`, `page1 + __PAGE_SIZE * 2`
/// and `page1 - __PAGE_SIZE` written and read back, the last two outside
/// the allocation and reading zero, then the two pages freed and the four
/// bytes read again. `SEC("socket")` and `SEC("syscall")` with `__success
/// __retval(0)`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn basic_alloc2_nosleep(arena: *const u8) -> u64 {
        let page1 = bpf_arena_alloc_pages(arena, 0, 2, -1, 0);
        if page1 == 0 {
            return 1;
        }
        let page2 = page1.wrapping_add(4096);
        let page3 = page1.wrapping_add(4096 * 2);
        let page4 = page1.wrapping_sub(4096);
        arena_store(page1, 1, 1);
        arena_store(page2, 1, 2);
        arena_store(page3, 1, 3);
        arena_store(page4, 1, 4);
        if arena_load(page1, 1) != 1 {
            return 1;
        }
        if arena_load(page2, 1) != 2 {
            return 2;
        }
        if arena_load(page3, 1) != 0 {
            return 3;
        }
        if arena_load(page4, 1) != 0 {
            return 4;
        }
        bpf_arena_free_pages(arena, page1, 2);
        if arena_load(page1, 1) != 0 && arena_load(page1, 1) != 1 {
            return 5;
        }
        if arena_load(page2, 1) != 0 && arena_load(page2, 1) != 2 {
            return 6;
        }
        if arena_load(page3, 1) != 0 {
            return 7;
        }
        if arena_load(page4, 1) != 0 {
            return 8;
        }
        0
    }

    #[inline(never)]
    fn basic_alloc2(arena: *const u8) -> u64 {
        let page1 = bpf_arena_alloc_pages(arena, 0, 2, -1, 0);
        if page1 == 0 {
            return 1;
        }
        let page2 = page1.wrapping_add(4096);
        let page3 = page1.wrapping_add(4096 * 2);
        let page4 = page1.wrapping_sub(4096);
        arena_store(page1, 1, 1);
        arena_store(page2, 1, 2);
        arena_store(page3, 1, 3);
        arena_store(page4, 1, 4);
        if arena_load(page1, 1) != 1 {
            return 1;
        }
        if arena_load(page2, 1) != 2 {
            return 2;
        }
        if arena_load(page3, 1) != 0 {
            return 3;
        }
        if arena_load(page4, 1) != 0 {
            return 4;
        }
        bpf_arena_free_pages(arena, page1, 2);
        if arena_load(page1, 1) != 0 {
            return 5;
        }
        if arena_load(page2, 1) != 0 {
            return 6;
        }
        if arena_load(page3, 1) != 0 {
            return 7;
        }
        if arena_load(page4, 1) != 0 {
            return 8;
        }
        0
    }

    holds!(basic_alloc2_nosleep, basic_alloc2, => [LinuxSafe, XDP]);
};

/// `progs/verifier_arena.c:206` to `:229`: `max_entries` pages of the
/// `struct bpf_map` the arena holds at offset 0 (`&ar->map`, the field
/// `ar->map.max_entries` loaded through the map pointer) allocated and
/// checked against null. `SEC("socket")` and `SEC("syscall")` with
/// `__success __retval(0) __log_level(2)`: the kernel loads both programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro alloc3($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(arena: *const u8, max_entries: u32) -> u64 {
                let ar = arena;
                let pages = bpf_arena_alloc_pages(ar, 0, max_entries, -1, 0);
                if pages == 0 {
                    return 1;
                }
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    alloc3!(basic_alloc3_nosleep, basic_alloc3);
};

/// `progs/verifier_arena.c:232` to `:293`: a page allocated, the page past
/// it reserved, then an allocation at the reserved page and an allocation
/// anywhere, both answering null. `SEC("socket")` and `SEC("syscall")` with
/// `__success __retval(0)`: the kernel loads both programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro reserve1($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(arena: *const u8) -> u64 {
                let mut page = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
                if page == 0 {
                    return 1;
                }
                page = page.wrapping_add(4096);
                let ret = bpf_arena_reserve_pages(arena, page, 1);
                if ret != 0 {
                    return 2;
                }
                page = bpf_arena_alloc_pages(arena, page, 1, -1, 0);
                if page != 0 {
                    return 3;
                }
                page = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
                if page != 0 {
                    return 4;
                }
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    reserve1!(basic_reserve1_nosleep, basic_reserve1);
};

/// `progs/verifier_arena.c:296` to `:333`: the first page of the arena
/// (`arena_base(&arena)`) reserved, then an allocation at it answering
/// null. `SEC("socket")` and `SEC("syscall")` with `__success __retval(0)`:
/// the kernel loads both programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro reserve2($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(arena: *const u8, user_vm_start: u64) -> u64 {
                let mut page = user_vm_start;
                let ret = bpf_arena_reserve_pages(arena, page, 1);
                if ret != 0 {
                    return 1;
                }
                page = bpf_arena_alloc_pages(arena, page, 1, -1, 0);
                if page != 0 {
                    return 2;
                }
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    reserve2!(basic_reserve2_nosleep, basic_reserve2);
};

/// `progs/verifier_arena.c:337` to `:376`: the first page of the arena
/// reserved twice, the second reservation answering `-EBUSY` (`-16`).
/// `SEC("socket")` and `SEC("syscall")` with `__success __retval(0)`: the
/// kernel loads both programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro twice($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(arena: *const u8, user_vm_start: u64) -> u64 {
                let page = user_vm_start;
                let mut ret = bpf_arena_reserve_pages(arena, page, 1);
                if ret != 0 {
                    return 1;
                }
                ret = bpf_arena_reserve_pages(arena, page, 1);
                if ret != -16 {
                    return 2;
                }
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    twice!(reserve_twice_nosleep, reserve_twice);
};

/// `progs/verifier_arena.c:380` to `:437`: reservations of 3 pages at
/// `NULL` and of 3, 4096 and `(1ULL << 32) - 1` pages at the first page of
/// the two-page arena, each answering `-EINVAL` (`-22`). `SEC("socket")` and
/// `SEC("syscall")` with `__success __retval(0)`: the kernel loads both
/// programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro invalid_region($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(arena: *const u8, user_vm_start: u64) -> u64 {
                let mut ret = bpf_arena_reserve_pages(arena, 0, 3);
                if ret != -22 {
                    return 1;
                }
                let page = user_vm_start;
                ret = bpf_arena_reserve_pages(arena, page, 3);
                if ret != -22 {
                    return 2;
                }
                ret = bpf_arena_reserve_pages(arena, page, 4096);
                if ret != -22 {
                    return 3;
                }
                ret = bpf_arena_reserve_pages(arena, page, low32((1_u64 << 32) - 1));
                if ret != -22 {
                    return 4;
                }
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    invalid_region!(reserve_invalid_region_nosleep, reserve_invalid_region);
};

/// `progs/verifier_arena.c:440` to `:473`, the map of a `bpf_map` iterator
/// handed to `bpf_arena_alloc_pages`: `ctx->map` past its null check with
/// its `max_entries` pages; `ctx->meta->seq`, a `struct seq_file`; and the
/// `inner_map_meta` of `ctx->map`, an untrusted pointer.
/// `SEC("iter.s/bpf_map")` with `__success __log_level(2)`, `__failure
/// __msg("expected pointer to STRUCT bpf_map")` and `__failure
/// __msg("untrusted_ptr_bpf_map")`: the kernel loads the first program and ends
/// the other two calls.
const _: () = {
    #[inline(never)]
    fn iter_maps1(map: *const u8, max_entries: u32) -> u64 {
        if map.is_null() {
            return 0;
        }
        bpf_arena_alloc_pages(map, 0, max_entries, 0, 0);
        0
    }

    #[inline(never)]
    fn iter_maps2() -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn iter_maps3(map: *const u8) -> u64 {
        if map.is_null() {
            return 0;
        }
        ended();
        0
    }

    holds!(iter_maps1 => [LinuxSafe, XDP]);
    breaks!(iter_maps2, iter_maps3, => [LinuxSafe, XDP]);
};

/// `progs/verifier_arena.c:477` to `:513`: under `bpf_spin_lock` of the
/// global `arena_bpf_test_lock` (`.bss.ARENA_TESTS`), the first page of the
/// arena reserved and freed, a page allocated and freed, and the lock
/// released on every path. `SEC("syscall")` with `__success __retval(0)`:
/// the kernel loads the program, the three kfuncs being safe under a spin
/// lock.
const _: () = {
    #[inline(never)]
    fn arena_kfuncs_under_bpf_lock(
        arena: *const u8,
        user_vm_start: u64,
        arena_bpf_test_lock: &mut [u8; 4],
    ) -> u64 {
        bpf_spin_lock(arena_bpf_test_lock.as_mut_ptr());
        let mut page = user_vm_start;
        let ret = bpf_arena_reserve_pages(arena, page, 1);
        if ret != 0 {
            bpf_spin_unlock(arena_bpf_test_lock.as_mut_ptr());
            return 1;
        }
        bpf_arena_free_pages(arena, page, 1);
        page = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if page == 0 {
            bpf_spin_unlock(arena_bpf_test_lock.as_mut_ptr());
            return 2;
        }
        bpf_arena_free_pages(arena, page, 1);
        bpf_spin_unlock(arena_bpf_test_lock.as_mut_ptr());
        0
    }

    holds!(arena_kfuncs_under_bpf_lock => [LinuxSafe, XDP]);
};

/// `progs/verifier_arena.c:517` to `:686`, arithmetic on arena pointers:
/// `12 += addr_space_cast(8192, 0x0, 0x1)`; `addr_space_cast(4096, 0x0,
/// 0x1) += addr_space_cast(8192, 0x0, 0x1)`; one 64-bit `reg += 1` reached
/// with the scalar `1ULL << 32` on one side of `bpf_get_prandom_u32()` and
/// with `addr_space_cast(0, 0x0, 0x1)` on the other, in either order;
/// `12 ^= addr_space_cast(8192, 0x0, 0x1)`; the context pointer `+=` an
/// arena pointer; and an arena pointer `+=` the context pointer; each past
/// `arena_base(&arena)` kept in a volatile local. `SEC("syscall")` with
/// `__success __retval(0)` for the four programs that keep each instruction
/// on one kind of operand, and `__failure __msg("same insn cannot be used
/// with and without arena pointer")` for the two mixed ones: the kernel
/// loads the four programs and ends the one `reg += 1` of the other two.
const _: () = {
    #[inline(never)]
    fn scalar_add_arena_ptr(user_vm_start: u64) -> u64 {
        let _base = user_vm_start;
        let mut arena_ptr: u64 = 8192;
        arena_ptr = u64::from(low32(arena_ptr));
        let mut scalar: u64 = 12;
        scalar = scalar.wrapping_add(arena_ptr);
        let _scalar = scalar;
        0
    }

    #[inline(never)]
    fn arena_ptr_add_arena_ptr(user_vm_start: u64) -> u64 {
        let _base = user_vm_start;
        let mut arena_ptr1: u64 = 8192;
        arena_ptr1 = u64::from(low32(arena_ptr1));
        let mut arena_ptr2: u64 = 4096;
        arena_ptr2 = u64::from(low32(arena_ptr2));
        arena_ptr2 = arena_ptr2.wrapping_add(arena_ptr1);
        let _arena_ptr2 = arena_ptr2;
        0
    }

    #[inline(never)]
    fn mixed_arena_scalar_alu64_scalar_first(
        arena: *const u8,
        pick_arena: u32,
    ) -> u64 {
        let mut reg: u64 = 1 << 32;
        let mut arena_pointer = false;
        if pick_arena != 0 {
            let _r9 = arena;
            reg = 0;
            reg = u64::from(low32(reg));
            arena_pointer = true;
        }
        if arena_pointer {
            ended();
        }
        let _reg = reg.wrapping_add(1);
        0
    }

    #[inline(never)]
    fn mixed_arena_scalar_alu64_arena_first(
        arena: *const u8,
        pick_scalar: u32,
    ) -> u64 {
        let _r9 = arena;
        let mut reg: u64 = 0;
        reg = u64::from(low32(reg));
        let mut arena_pointer = true;
        if pick_scalar != 0 {
            reg = 1 << 32;
            arena_pointer = false;
        }
        if arena_pointer {
            ended();
        }
        let _reg = reg.wrapping_add(1);
        0
    }

    #[inline(never)]
    fn scalar_xor_arena_ptr(user_vm_start: u64) -> u64 {
        let _base = user_vm_start;
        let mut arena_ptr: u64 = 8192;
        arena_ptr = u64::from(low32(arena_ptr));
        let mut scalar: u64 = 12;
        scalar ^= arena_ptr;
        let _scalar = scalar;
        0
    }

    #[inline(never)]
    fn arena_ptr_add_to_non_arena_ptr(
        context: *const u8,
        user_vm_start: u64,
    ) -> u64 {
        let _base = user_vm_start;
        let mut arena_ptr: u64 = 8192;
        arena_ptr = u64::from(low32(arena_ptr));
        let mut dst = address(context);
        dst = dst.wrapping_add(arena_ptr);
        let _dst = dst;
        0
    }

    #[inline(never)]
    fn non_arena_ptr_add_to_arena_ptr(
        context: *const u8,
        user_vm_start: u64,
    ) -> u64 {
        let _base = user_vm_start;
        let mut arena_ptr: u64 = 8192;
        arena_ptr = u64::from(low32(arena_ptr));
        let src = address(context);
        arena_ptr = arena_ptr.wrapping_add(src);
        let _arena_ptr = arena_ptr;
        0
    }

    holds!(
        scalar_add_arena_ptr,
        arena_ptr_add_arena_ptr,
        scalar_xor_arena_ptr,
        arena_ptr_add_to_non_arena_ptr,
        non_arena_ptr_add_to_arena_ptr,
        => [LinuxSafe, XDP]
    );
    breaks!(
        mixed_arena_scalar_alu64_scalar_first,
        mixed_arena_scalar_alu64_arena_first,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_arena.c:687` to `:713`, "arena and stack atomic at the
/// same instruction": `r6 = r10 - 8` with the slot written 0, `r7 =
/// addr_space_cast(8192, 0, 1)`, then `r8` set to `r6` where
/// `bpf_get_prandom_u32()` answers 0 in its low 32 bits and to `r7`
/// otherwise, and one `lock *(u64 *)(r8 + 0) += r9` with `r9 = 1`.
/// `SEC("socket")` with `__failure __msg("same insn cannot be used with
/// different pointers")`, `__arch_x86_64 __load_if_JITed()`: the kernel ends
/// the atomic it reaches with the frame pointer and the arena pointer.
const _: () = {
    #[inline(never)]
    fn mixed_arena_stack_atomic(arena: *const u8, r0: u32) -> u64 {
        let _r1 = arena;
        let slot = AtomicU64::new(0);
        let r7 = u64::from(low32(8192));
        if r0 != 0 {
            let _r8 = r7;
            ended();
        }
        slot.fetch_add(1, Relaxed);
        0
    }

    breaks!(mixed_arena_stack_atomic => [LinuxSafe, XDP]);
};

/// `progs/verifier_arena.c:717` to `:782`: an arena page handed to the
/// static `check_arena_arg_nonglobal` and the `__weak` global
/// `check_arena_arg_global`, each reading the `u32` at its argument and
/// writing it back plus 1 before returning the argument, and to the global
/// `check_arena_arg_quals1` and `check_arena_arg_quals2`, which add 1 across
/// their two arguments and return the second; the program returns
/// `-EINVAL` where both answers read zero. `SEC("syscall")` with `__success
/// __retval(0)`: the kernel loads the program, arena pointers passing
/// between functions.
const _: () = {
    #[inline(never)]
    fn check_arena_arg_nonglobal(arg: u64) -> u64 {
        let val = low32(arena_load(arg, 4));
        arena_store(arg, 4, u64::from(val.wrapping_add(1)));
        arg
    }

    #[inline(never)]
    fn check_arena_arg_global(arg: u64) -> u64 {
        let val = low32(arena_load(arg, 4));
        arena_store(arg, 4, u64::from(val.wrapping_add(1)));
        arg
    }

    #[inline(never)]
    fn check_arena_arg_quals1(arg1: u64, arg2: u64) -> u64 {
        arena_store(
            arg1,
            4,
            u64::from(low32(arena_load(arg1, 4)).wrapping_add(1)),
        );
        arena_store(
            arg2,
            4,
            u64::from(low32(arena_load(arg1, 4)).wrapping_add(1)),
        );
        arg2
    }

    #[inline(never)]
    fn check_arena_arg_quals2(arg1: u64, arg2: u64) -> u64 {
        arena_store(
            arg1,
            4,
            u64::from(low32(arena_load(arg1, 4)).wrapping_add(1)),
        );
        arena_store(
            arg2,
            4,
            u64::from(low32(arena_load(arg2, 4)).wrapping_add(1)),
        );
        arg2
    }

    #[inline(never)]
    fn check_arena_arg_ret(arena: *const u8) -> u64 {
        let page = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        let mut arg = page;
        if arg == 0 {
            return 1;
        }
        arg = check_arena_arg_nonglobal(page);
        let _arg = check_arena_arg_global(arg);
        let arg1 = page;
        let arg2 = page;
        let ret1 = check_arena_arg_quals1(arg1, arg2);
        let ret2 = check_arena_arg_quals2(arg1, arg2);
        if !(arena_load(ret1, 4) != 0 || arena_load(ret2, 4) != 0) {
            return (-22_i64).cast_unsigned();
        }
        0
    }

    holds!(check_arena_arg_ret => [LinuxSafe, XDP]);
};

/// `addr_space_cast(r, 0x1, 0x0)`: the user address of the arena pointer
/// `r`, the upper 32 bits of `user_vm_start` over the low 32 bits of `r`,
/// and zero where those low bits are zero; the kernel takes the answer as a
/// scalar.
#[inline(always)]
fn user_address(user_vm_start: u64, r: u64) -> u64 {
    let low = u64::from(low32(r));
    if low == 0 {
        0
    } else {
        (user_vm_start & 0xffff_ffff_0000_0000) | low
    }
}

/// `progs/verifier_arena_globals1.c:31` to `:85`, the arena global
/// `global_data[GLOBAL_PAGES][PAGE_SIZE]` (16 pages) the loader places at
/// the end of an arena of `ARENA_PAGES` pages, `1UL << (32 -
/// __builtin_ffs(__PAGE_SIZE) + 1)` with `__builtin_ffs(4096)` 13: the
/// `ARENA_PAGES - GLOBAL_PAGES` pages below the globals reserved, a
/// reservation of the first page of the globals answering an error, and the
/// middle byte of each global page written with `0x5a` and read back; and
/// the middle byte of the last global page written with `0xfa` and read
/// back through the scalar `ARENA_PAGES * PAGE_SIZE - PAGE_SIZE / 2` cast to
/// an arena pointer. `SEC("syscall")` with `__success __retval(0)`: the
/// kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn check_reserve1(
        arena: *const u8,
        user_vm_start: u64,
        global_data: u64,
    ) -> u64 {
        let magic: u8 = 0x5a;
        let guard = user_vm_start;
        let globals =
            user_vm_start.wrapping_add(((1_u64 << (32 - 13 + 1)) - 16) * 4096);
        let mut ret = bpf_arena_reserve_pages(
            arena,
            guard,
            (1_u32 << (32 - 13 + 1)) - 16,
        );
        if ret != 0 {
            return 1;
        }
        ret = bpf_arena_reserve_pages(arena, globals, 1);
        if ret == 0 {
            return 2;
        }
        let mut i: i32 = 0;
        while i < 16 {
            let ptr = global_data
                .wrapping_add(i64::from(i).cast_unsigned().wrapping_mul(4096))
                .wrapping_add(4096 / 2);
            arena_store(ptr, 1, u64::from(magic));
            if arena_load(ptr, 1) != u64::from(magic) {
                return i64::from(i + 3).cast_unsigned();
            }
            i += 1;
        }
        0
    }

    #[inline(never)]
    fn check_relocation(global_data: u64) -> u64 {
        let magic: u8 = 0xfa;
        arena_store(
            global_data
                .wrapping_add((16 - 1) * 4096)
                .wrapping_add(4096 / 2),
            1,
            u64::from(magic),
        );
        let ptr: u64 = (1_u64 << (32 - 13 + 1)) * 4096 - 4096 / 2;
        if arena_load(ptr, 1) != u64::from(magic) {
            return 1;
        }
        0
    }

    holds!(check_reserve1, check_relocation, => [LinuxSafe, XDP]);
};

/// `progs/verifier_arena_globals2.c:31` to `:47`: the arena global
/// `global_data[ARENA_PAGES][PAGE_SIZE]` filling the 32 pages of the arena,
/// so a reservation of the first page answers an error. `SEC("syscall")`
/// with `__success __retval(0)`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn check_reserve2(arena: *const u8, user_vm_start: u64) -> u64 {
        let guard = user_vm_start;
        let ret = bpf_arena_reserve_pages(arena, guard, 1);
        if ret == 0 {
            return 1;
        }
        0
    }

    holds!(check_reserve2 => [LinuxSafe, XDP]);
};

/// `progs/verifier_arena_large.c:20` to `:179`, an arena of `ARENA_SIZE /
/// PAGE_SIZE` pages for `ARENA_SIZE` `1ull << 32`: the first page allocated
/// at the arena base, a page allocated at `ARENA_SIZE - 2 * PAGE_SIZE`,
/// allocations at the guard page `ARENA_SIZE - PAGE_SIZE` and at
/// `ARENA_SIZE` answering null, the bytes read back around a free and a
/// reallocation and the bytes a page past and below each page reading zero;
/// 4 pages reserved at page 16384, written under `can_loop` and read back
/// zero page by page; 4 pages reserved at page 4096 + 3 and an allocation
/// of 5 pages at page 4096 answering null; and 2 pages allocated at page
/// 32768, the 2 past them reserved, the middle 2 freed in one call and
/// allocated again. `SEC("syscall")` with `__success __retval(0)`: the
/// kernel loads the four programs.
const _: () = {
    #[inline(never)]
    fn big_alloc1(arena: *const u8, user_vm_start: u64) -> u64 {
        let base = user_vm_start;
        let page1 = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if page1 == 0 {
            return 1;
        }
        if page1 != base {
            return 15;
        }
        arena_store(page1, 1, 1);
        let page2 =
            bpf_arena_alloc_pages(arena, (1_u64 << 32) - 2 * 4096, 1, -1, 0);
        if page2 == 0 {
            return 2;
        }
        arena_store(page2, 1, 2);
        let mut no_page =
            bpf_arena_alloc_pages(arena, (1_u64 << 32) - 4096, 1, -1, 0);
        if no_page != 0 {
            return 16;
        }
        no_page = bpf_arena_alloc_pages(arena, 1_u64 << 32, 1, -1, 0);
        if no_page != 0 {
            return 3;
        }
        if arena_load(page1, 1) != 1 {
            return 4;
        }
        if arena_load(page2, 1) != 2 {
            return 5;
        }
        bpf_arena_free_pages(arena, page1, 1);
        if arena_load(page2, 1) != 2 {
            return 6;
        }
        if arena_load(page1, 1) != 0 {
            return 7;
        }
        let page3 = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if page3 == 0 {
            return 8;
        }
        arena_store(page3, 1, 3);
        if page1 != page3 {
            return 9;
        }
        if arena_load(page2, 1) != 2 {
            return 10;
        }
        if arena_load(page1.wrapping_add(4096), 1) != 0 {
            return 11;
        }
        if arena_load(page1.wrapping_sub(4096), 1) != 0 {
            return 12;
        }
        if arena_load(page2.wrapping_add(4096), 1) != 0 {
            return 13;
        }
        if arena_load(page2.wrapping_sub(4096), 1) != 0 {
            return 14;
        }
        0
    }

    #[inline(never)]
    fn access_reserved(
        arena: *const u8,
        user_vm_start: u64,
        mut count: u64,
    ) -> u64 {
        let base = user_vm_start.wrapping_add(16384 * 4096);
        let mut page = base;
        let len: u64 = 4;
        let ret = bpf_arena_reserve_pages(arena, base, low32(len));
        if ret != 0 {
            return 1;
        }
        let mut i: i32 = 0;
        while i64::from(i).cast_unsigned() < len && !may_goto(&mut count) {
            arena_store(page, 1, 0x5a);
            i += 1;
        }
        i = 0;
        while i64::from(i).cast_unsigned() < len && !may_goto(&mut count) {
            page = base.wrapping_add(i64::from(i * 4096).cast_unsigned());
            if arena_load(page, 1) == 0x5a {
                return i64::from(2 + 2 * i).cast_unsigned();
            }
            if arena_load(page, 1) != 0 {
                return i64::from(2 + 2 * i + 1).cast_unsigned();
            }
            i += 1;
        }
        0
    }

    #[inline(never)]
    fn request_partially_reserved(arena: *const u8, user_vm_start: u64) -> u64 {
        let base = user_vm_start.wrapping_add(4096 * 4096);
        let _page = base;
        let ret =
            bpf_arena_reserve_pages(arena, base.wrapping_add(3 * 4096), 4);
        if ret != 0 {
            return 1;
        }
        let page = bpf_arena_alloc_pages(arena, base, 5, -1, 0);
        if page != 0 {
            return 2;
        }
        0
    }

    #[inline(never)]
    fn free_reserved(arena: *const u8, user_vm_start: u64) -> u64 {
        let addr = user_vm_start.wrapping_add(32768 * 4096);
        let mut page = bpf_arena_alloc_pages(arena, addr, 2, -1, 0);
        if page == 0 {
            return 1;
        }
        let ret =
            bpf_arena_reserve_pages(arena, addr.wrapping_add(2 * 4096), 2);
        if ret != 0 {
            return 2;
        }
        bpf_arena_free_pages(arena, addr.wrapping_add(4096), 2);
        page = bpf_arena_alloc_pages(arena, addr.wrapping_add(4096), 2, -1, 0);
        if page == 0 {
            return 3;
        }
        0
    }

    holds!(
        big_alloc1,
        access_reserved,
        request_partially_reserved,
        free_reserved,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_arena_large.c:182` to `:314`, the arena global `__u8
/// __arena *page[PAGE_CNT]` (`PAGE_CNT` 100, the one page of arena globals
/// the loader places at the last page of the `1ull << 32` bytes of the
/// arena) and the `.bss` global `__u8 __arena *base`: the global function
/// `alloc_pages` allocating `page_cnt` runs of `pages_atonce` pages, checking
/// each page index `(unsigned long)(pg - base) / PAGE_SIZE` against the run
/// count on the first pass and against the gaps on later passes, and
/// recording each page under `cond_break`; `big_alloc2` freeing the even
/// pages, then pairs of pages, refilling the gaps through `alloc_pages` and
/// checking a last page above the first `PAGE_CNT`; and `big_alloc3`
/// allocating 2051 pages in one call, writing and reading the first byte of
/// each through two `bpf_for(i, 0, 2051)` loops and freeing them.
/// `SEC("syscall")` and `SEC("socket")` with `__success __retval(0)`: the
/// kernel loads both programs.
const _: () = {
    static ARENA: u8 = 0;
    static mut BASE: u64 = 0;
    const PAGE: u64 = (1 << 32) - 4096;

    /// `&page[i]`: the arena address of the slot `i` of `page`.
    #[inline(always)]
    fn page_slot(i: i32) -> u64 {
        PAGE.wrapping_add(i64::from(i).cast_unsigned().wrapping_mul(8))
    }

    #[inline(never)]
    fn alloc_pages(
        page_cnt: i32,
        pages_atonce: i32,
        first_pass: bool,
        max_idx: i32,
        step: i32,
        mut count: u64,
    ) -> i32 {
        let mut i: i32 = 0;
        while i < page_cnt {
            let pg = bpf_arena_alloc_pages(
                &raw const ARENA,
                0,
                pages_atonce.cast_unsigned(),
                -1,
                0,
            );
            if pg == 0 {
                return step;
            }
            // SAFETY: `BASE` names the global `base` of the program, which
            // the program writes before this function reads it.
            let base = unsafe { *(&raw const BASE) };
            let pg_idx =
                low32(div64(pg.wrapping_sub(base), 4096)).cast_signed();
            if first_pass {
                if pg_idx != i {
                    return step.wrapping_add(100);
                }
            } else if pg_idx >= max_idx || (pg_idx & 1) != 0 {
                return step.wrapping_add(200);
            }
            arena_store(pg, 1, i64::from(pg_idx).cast_unsigned());
            arena_store(page_slot(pg_idx), 8, pg);
            if may_goto(&mut count) {
                break;
            }
            i += 1;
        }
        0
    }

    #[inline(never)]
    fn big_alloc2(mut count: u64) -> u64 {
        let arena = &raw const ARENA;
        let first = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        // SAFETY: `BASE` names the global `base` of the program, which the
        // program and `alloc_pages` reach alone.
        unsafe { *(&raw mut BASE) = first };
        if first == 0 {
            return 1;
        }
        bpf_arena_free_pages(arena, first, 1);
        let mut err = alloc_pages(100, 1, true, 100, 2, count);
        if err != 0 {
            return i64::from(err).cast_unsigned();
        }
        let mut i: i32 = 0;
        while i < 100 {
            let pg = arena_load(page_slot(i), 8);
            if arena_load(pg, 1).cast_signed() != i64::from(i) {
                return 3;
            }
            bpf_arena_free_pages(arena, pg, 1);
            arena_store(page_slot(i), 8, 0);
            if may_goto(&mut count) {
                break;
            }
            i += 2;
        }
        err = alloc_pages(100 / 2, 1, false, 100, 4, count);
        if err != 0 {
            return i64::from(err).cast_unsigned();
        }
        i = 0;
        while i < 100 {
            let pg = arena_load(page_slot(i), 8);
            if arena_load(pg, 1).cast_signed() != i64::from(i) {
                return 5;
            }
            bpf_arena_free_pages(arena, pg, 2);
            arena_store(page_slot(i), 8, 0);
            arena_store(page_slot(i + 1), 8, 0);
            if may_goto(&mut count) {
                break;
            }
            i += 4;
        }
        err = alloc_pages(100 / 4, 2, false, 100, 6, count);
        if err != 0 {
            return i64::from(err).cast_unsigned();
        }
        i = 0;
        while i < 100 {
            let pg = arena_load(page_slot(i), 8);
            if arena_load(pg, 1).cast_signed() != i64::from(i) {
                return 7;
            }
            if may_goto(&mut count) {
                break;
            }
            i += 2;
        }
        let pg = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if pg == 0 {
            return 8;
        }
        // SAFETY: `BASE` names the global `base` of the program, which the
        // program and `alloc_pages` reach alone.
        let base = unsafe { *(&raw const BASE) };
        if sdiv64(pg.wrapping_sub(base).cast_signed(), 4096) < 100 {
            return 9;
        }
        0
    }

    #[inline(never)]
    fn big_alloc3(arena: *const u8) -> u64 {
        let pages = bpf_arena_alloc_pages(arena, 0, 2051, -1, 0);
        if pages == 0 {
            return 0;
        }
        bpf_for!(i in 0, 2051 => {
            let i = i64::from(i).cast_unsigned();
            arena_store(pages.wrapping_add(i.wrapping_mul(4096)), 1, 123);
        });
        bpf_for!(i in 0, 2051 => {
            let i = i64::from(i).cast_unsigned();
            if arena_load(pages.wrapping_add(i.wrapping_mul(4096)), 1) != 123 {
                return i;
            }
        });
        bpf_arena_free_pages(arena, pages, 2051);
        0
    }

    holds!(big_alloc2, big_alloc3, => [LinuxSafe, XDP]);
};

/// `progs/arena_kfunc.c:28` to `:171`, arena pointers handed to the
/// `bpf_testmod` kfuncs whose parameters carry `__arena` or
/// `__arena__nullable`, past an allocation of a page: the arena pointer
/// itself, its low 32 bits and its full user address
/// (`bpf_addr_space_cast(stash, 1, 0)`) each through the volatile `.bss`
/// global `stash`; the kernel address the capture kfuncs receive for
/// `NULL`, for `0xbadc0ffe00000000` and for the page, through both
/// suffixes; five and two arena pointers into the page, the last one
/// `NULL`; and the address a page past the allocation. `SEC("syscall")`
/// with `__arch_x86_64 __arch_arm64 __success __retval(0)`: the kernel loads
/// the five programs.
const _: () = {
    #[inline(never)]
    fn arena_arg_forms(
        arena: *const u8,
        user_vm_start: u64,
        stash: &mut u64,
    ) -> u64 {
        let val = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if val == 0 {
            return 1;
        }
        arena_store(val, 8, 41);
        let mut ret = bpf_kfunc_arena_arg_test(val);
        if ret != 41 || arena_load(val, 8) != 42 {
            return 2;
        }
        *stash = u64::from(low32(val));
        ret = bpf_kfunc_arena_arg_test(*stash);
        if ret != 42 || arena_load(val, 8) != 43 {
            return 3;
        }
        *stash = val;
        *stash = user_address(user_vm_start, *stash);
        ret = bpf_kfunc_arena_arg_test(*stash);
        if ret != 43 || arena_load(val, 8) != 44 {
            return 4;
        }
        bpf_arena_free_pages(arena, val, 1);
        0
    }

    #[inline(never)]
    fn arena_arg_rebase(arena: *const u8, stash: &mut u64) -> u64 {
        let val = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if val == 0 {
            return 1;
        }
        let base = bpf_kfunc_arena_cap_test(0);
        if base == 0 {
            return 2;
        }
        *stash = 0xbadc0ffe00000000;
        if bpf_kfunc_arena_cap_test(*stash) != base {
            return 3;
        }
        let off = u64::from(low32(val));
        if bpf_kfunc_arena_cap_test(val) != base.wrapping_add(off) {
            return 4;
        }
        if bpf_kfunc_arena_cap_nullable_test(0) != 0 {
            return 5;
        }
        *stash = 0xbadc0ffe00000000;
        if bpf_kfunc_arena_cap_nullable_test(*stash) != 0 {
            return 6;
        }
        if bpf_kfunc_arena_cap_nullable_test(val) != base.wrapping_add(off) {
            return 7;
        }
        bpf_arena_free_pages(arena, val, 1);
        0
    }

    #[inline(never)]
    fn arena_args5(arena: *const u8) -> u64 {
        let val = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if val == 0 {
            return 1;
        }
        arena_store(val, 8, 1);
        arena_store(val.wrapping_add(8), 8, 2);
        arena_store(val.wrapping_add(16), 8, 4);
        arena_store(val.wrapping_add(24), 8, 8);
        arena_store(val.wrapping_add(32), 8, 16);
        if bpf_kfunc_arena_args5_test(
            val,
            val.wrapping_add(8),
            val.wrapping_add(16),
            val.wrapping_add(24),
            val.wrapping_add(32),
        ) != 31
        {
            return 2;
        }
        if bpf_kfunc_arena_args5_test(
            val,
            val.wrapping_add(8),
            val.wrapping_add(16),
            val.wrapping_add(24),
            0,
        ) != 15
        {
            return 3;
        }
        bpf_arena_free_pages(arena, val, 1);
        0
    }

    #[inline(never)]
    fn arena_arg_mixed(arena: *const u8) -> u64 {
        let val = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if val == 0 {
            return 1;
        }
        arena_store(val, 8, 7);
        arena_store(val.wrapping_add(8), 8, 5);
        if bpf_kfunc_arena_mixed_test(val, 0) != 7 {
            return 2;
        }
        if bpf_kfunc_arena_mixed_test(val, val.wrapping_add(8)) != 12 {
            return 3;
        }
        bpf_arena_free_pages(arena, val, 1);
        0
    }

    #[inline(never)]
    fn arena_arg_unpopulated(arena: *const u8, stash: &mut u64) -> u64 {
        let val = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if val == 0 {
            return 1;
        }
        *stash = val.wrapping_add(4096);
        bpf_kfunc_arena_arg_test(*stash);
        bpf_arena_free_pages(arena, val, 1);
        0
    }

    holds!(
        arena_arg_forms,
        arena_arg_rebase,
        arena_args5,
        arena_arg_mixed,
        arena_arg_unpopulated,
        => [LinuxSafe, XDP]
    );
};

/// `progs/arena_kfunc.c:174` to `:230`, the arena kfunc arguments the kernel
/// ends wherever they stand: the scalar `(u64 *)1` handed to
/// `bpf_kfunc_arena_arg_test` by a program that addresses no arena; the
/// frame address `&buf` handed to it past an allocation; and the scalar
/// `(u64 *)1` handed as the sixth argument of
/// `bpf_kfunc_arena_stack_arg_test`, a stack argument, past an allocation.
/// `SEC("syscall")` with `__arch_x86_64 __arch_arm64 __failure` and
/// `__msg("arena pointer requires a program with an associated arena")`,
/// `__msg("is not a pointer to arena or scalar")` and `__msg("arena
/// pointer cannot be a stack argument")`: the kernel ends the three calls.
const _: () = {
    #[inline(never)]
    fn arena_arg_no_arena() -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn arena_arg_bad_reg(arena: *const u8) -> u64 {
        let _buf: u64 = 0;
        bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        ended();
        0
    }

    #[inline(never)]
    fn arena_arg_stack(arena: *const u8) -> u64 {
        bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        ended();
        0
    }

    breaks!(
        arena_arg_no_arena,
        arena_arg_bad_reg,
        arena_arg_stack,
        => [LinuxSafe, XDP]
    );
};

/// `progs/arena_kfunc_jit.c:28` to `:114`, the rebase sequences the JIT
/// emits for arena kfunc arguments (`__jited("movl %edi, %edi")`,
/// `__jited("addq %r12, %rdi")` and the null check of a `__arena__nullable`
/// argument): the address of a fresh page kept in the volatile `.bss` global
/// `stash` and handed to `bpf_kfunc_arena_cap_test` and to
/// `bpf_kfunc_arena_cap_nullable_test`, and five arena pointers into a page
/// handed to `bpf_kfunc_arena_args5_test`. `SEC("syscall")` with
/// `__arch_x86_64 __arch_arm64 __success`: the kernel loads the three
/// programs.
const _: () = {
    #[inline(never)]
    fn arena_arg_jit_rebase(arena: *const u8, stash: &mut u64) -> u64 {
        *stash = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        bpf_kfunc_arena_cap_test(*stash);
        0
    }

    #[inline(never)]
    fn arena_arg_jit_nullable(arena: *const u8, stash: &mut u64) -> u64 {
        *stash = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        bpf_kfunc_arena_cap_nullable_test(*stash);
        0
    }

    #[inline(never)]
    fn arena_arg_jit_args5(arena: *const u8) -> u64 {
        let val = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        if val == 0 {
            return 1;
        }
        arena_store(val, 8, 1);
        arena_store(val.wrapping_add(8), 8, 2);
        arena_store(val.wrapping_add(16), 8, 4);
        arena_store(val.wrapping_add(24), 8, 8);
        arena_store(val.wrapping_add(32), 8, 16);
        bpf_kfunc_arena_args5_test(
            val,
            val.wrapping_add(8),
            val.wrapping_add(16),
            val.wrapping_add(24),
            val.wrapping_add(32),
        );
        0
    }

    holds!(
        arena_arg_jit_rebase,
        arena_arg_jit_nullable,
        arena_arg_jit_args5,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ldsx.c:266` to `:427`, sign-extending loads through arena
/// pointers: "Arena LDSX Disasm", `*(s32 *)`, `*(s16 *)` and `*(s8 *)` at
/// offsets 16, 24 and 32 of a fresh page through two registers holding it
/// (`__jited("movslq 0x10(%rax,%r12), %r14")` and the rest); "Arena LDSX
/// Exception", the 8 bytes `0x3fe` stored and `*(s8 *)` loaded through the
/// unallocated arena pointer `addr_space_cast(0xdeadbeef, 0x0, 0x1)`; and
/// "Arena LDSX, S8" to "Arena LDSX, S32", `0x3fe`, `0x3fffe` and
/// `0xfffffffe` stored into a fresh page, loaded back through `*(s8 *)`,
/// `*(s16 *)` and `*(s32 *)` at offset 0 and shifted right by 1.
/// `SEC("syscall")` with `__success`, `__success __retval(0)` and `__success
/// __retval(-1)`, `__arch_x86_64 __arch_arm64`: the kernel loads the five
/// programs.
const _: () = {
    #[inline(never)]
    fn arena_ldsx_disasm(arena: *const u8) -> u64 {
        let mut r0 = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        r0 = u64::from(low32(r0));
        let r1 = r0;
        let _r8 =
            i64::from(low32(arena_load(r0.wrapping_add(16), 4)).cast_signed());
        let _r8 =
            i64::from(low16(arena_load(r0.wrapping_add(24), 2)).cast_signed());
        let _r8 =
            i64::from(low8(arena_load(r0.wrapping_add(32), 1)).cast_signed());
        let _r9 =
            i64::from(low32(arena_load(r1.wrapping_add(16), 4)).cast_signed());
        let _r9 =
            i64::from(low16(arena_load(r1.wrapping_add(24), 2)).cast_signed());
        let _r9 =
            i64::from(low8(arena_load(r1.wrapping_add(32), 1)).cast_signed());
        0
    }

    #[inline(never)]
    fn arena_ldsx_exception(arena: *const u8) -> u64 {
        let _r1 = arena;
        let mut r0 = i64::from(0xdeadbeef_u32.cast_signed()).cast_unsigned();
        r0 = u64::from(low32(r0));
        let r1: u64 = 0x3fe;
        arena_store(r0, 8, r1);
        i64::from(low8(arena_load(r0, 1)).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn arena_ldsx_s8(arena: *const u8) -> u64 {
        let mut r0 = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        r0 = u64::from(low32(r0));
        let r1: u64 = 0x3fe;
        arena_store(r0, 8, r1);
        r0 = i64::from(low8(arena_load(r0, 1)).cast_signed()).cast_unsigned();
        r0 >> 1
    }

    #[inline(never)]
    fn arena_ldsx_s16(arena: *const u8) -> u64 {
        let mut r0 = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        r0 = u64::from(low32(r0));
        let r1: u64 = 0x3fffe;
        arena_store(r0, 8, r1);
        r0 = i64::from(low16(arena_load(r0, 2)).cast_signed()).cast_unsigned();
        r0 >> 1
    }

    #[inline(never)]
    fn arena_ldsx_s32(arena: *const u8) -> u64 {
        let mut r0 = bpf_arena_alloc_pages(arena, 0, 1, -1, 0);
        r0 = u64::from(low32(r0));
        let r1 = i64::from(0xfffffffe_u32.cast_signed()).cast_unsigned();
        arena_store(r0, 8, r1);
        r0 = i64::from(low32(arena_load(r0, 4)).cast_signed()).cast_unsigned();
        r0 >> 1
    }

    holds!(
        arena_ldsx_disasm,
        arena_ldsx_exception,
        arena_ldsx_s8,
        arena_ldsx_s16,
        arena_ldsx_s32,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_zext.c:329` to `:383` and
/// `progs/compute_live_registers.c:374` to `:397`: a fresh page cast to
/// its 32-bit arena pointer, moved by 8, cast back to its user address and
/// stored at itself (`__xlated("8: w1 = w1")`, `__arch_s390x`); a 32-bit
/// `cmpxchg` through the arena pointer `addr_space_cast(0, 0, 1)` with the
/// answer shifted right by 32 (`__xlated("probe r0 =
/// atomic_cmpxchg((u32 *)(r1 +0), r0, r2)")`, `__xlated("w0 = w0")`); and a
/// fresh page cast to its arena pointer with 42 stored at it
/// (`__msg(" 7: 0......... (bf) r1 = addr_space_cast(r0, 0, 1)")`).
/// `SEC("?fentry.s/" SYS_PREFIX "sys_getpgid")` without a verdict
/// annotation, `SEC("socket")` with `__success` and `SEC("?fentry.s/"
/// SYS_PREFIX "sys_getpgid")` with `__log_level(2)`: the kernel loads the
/// three programs.
const _: () = {
    #[inline(never)]
    fn arena_ptr(arena: *const u8, user_vm_start: u64) -> u64 {
        let r0 = bpf_arena_alloc_pages(arena, 0, 1, 0, 0);
        let mut r1 = u64::from(low32(r0));
        r1 = r1.wrapping_add(8);
        let r2 = user_address(user_vm_start, r1);
        arena_store(r1, 8, r2);
        0
    }

    #[inline(never)]
    fn zext_arena_cmpxchg32(arena: *const u8) -> u64 {
        let _r9 = arena;
        let r1 = u64::from(low32(0));
        let r0: u64 = 0;
        let r2: u64 = 0;
        let r0 = polyasm_assert_ebpf_arena_cmpxchg(r1, 4, r0, r2);
        r0 >> 32
    }

    #[inline(never)]
    fn addr_space_cast(arena: *const u8) -> u64 {
        let r0 = bpf_arena_alloc_pages(arena, 0, 1, 0, 0);
        let r1 = u64::from(low32(r0));
        let r2: u64 = 42;
        arena_store(r1, 8, r2);
        0
    }

    holds!(arena_ptr, zext_arena_cmpxchg32, addr_space_cast, => [LinuxSafe, XDP]);
};

/// `prog_tests/arena_direct_value.c:13`, `arena_direct_value/one_past_end`
/// (`test_arena_direct_value_one_past_end`): a `BPF_PSEUDO_MAP_VALUE` load
/// (`BPF_LD_IMM64_RAW`) of the arena map (`BPF_MAP_TYPE_ARENA`,
/// `ARENA_PAGES` 32 pages, `BPF_F_MMAPABLE`) at the offset `arena_sz`, one
/// byte past the arena, then `r0 = 0` of a `BPF_PROG_TYPE_RAW_TRACEPOINT`
/// program. `ASSERT_LT(prog_fd, 0)` with the log line "invalid access to map
/// value pointer, value_size=0 off=%u" (`arena_sz`): the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn arena_direct_value_one_past_end() -> u64 {
        ended()
    }

    breaks!(arena_direct_value_one_past_end => [LinuxSafe, XDP]);
};
