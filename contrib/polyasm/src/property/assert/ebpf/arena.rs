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
//! - `progs/arena_mem_usage.c`, with the verdict `prog_tests/arena_mem_usage.c`
//!   states: `alloc`, `free_pages`.
//! - `progs/arena_atomics.c`, with the verdict `prog_tests/arena_atomics.c`
//!   states on `arena_atomics__load`: `add`, `sub`, `and`, `or`, `xor`,
//!   `cmpxchg`, `xchg`, `uaf`, `load_acquire`, `store_release`.
//! - `progs/arena_htab.c` and `progs/arena_htab_asm.c` with `bpf_arena_htab.h`,
//!   `bpf_arena_alloc.h` and `bpf_arena_list.h`, with the verdicts
//!   `prog_tests/arena_htab.c` states: `arena_htab_llvm`, `arena_htab_asm`.
//! - `progs/arena_list.c` with `bpf_arena_alloc.h` and `bpf_arena_list.h`, with
//!   the verdict `prog_tests/arena_list.c` states on `arena_list__load`:
//!   `arena_list_add`, `arena_list_del`.
//! - `progs/arena_strsearch.c` with `bpf_arena_strsearch.h`, with the verdict
//!   `prog_tests/arena_strsearch.c` states: `arena_strsearch`.
//! - `progs/arena_spin_lock.c` with `libarena/include/bpf_arena_spin_lock.h`
//!   and `libarena/include/bpf_atomic.h`, with the verdict
//!   `prog_tests/arena_spin_lock.c` states: `prog`.
//! - `libarena/src/*.bpf.c` and `libarena/selftests/*.bpf.c` with
//!   `libarena/include` (the buddy allocator, the bitmap, the queue and the
//!   red-black tree over the arena, and the arena address sanitizer), linked
//!   into `libarena.bpf.o` and, under `-fsanitize=kernel-address`, into
//!   `libarena_asan.bpf.o`, with the verdicts `prog_tests/libarena.c` and
//!   `prog_tests/libarena_asan.c` state, once per object: `arena_get_info`,
//!   `arena_alloc_reserve`, `arena_buddy_reset`, `arena_buddy_destroy`,
//!   `test_buddy_create`, `test_buddy_alloc`, `test_buddy_alloc_free`,
//!   `test_buddy_alloc_multiple`, `test_buddy_alignment`,
//!   `test_bitmap_alloc_free`, `test_bitmap_bit_ops`,
//!   `test_bitmap_test_and_clear_bit`, `test_bitmap_test_and_set_bit`,
//!   `test_bitmap_and`, `test_bitmap_or`, `test_bitmap_subset`,
//!   `test_bitmap_intersects`, `test_bitmap_copy`,
//!   `parallel_test_bitmap__enabled`, `__init`, `__fini`, `__0` and `__1`,
//!   `test_spmc_remove_empty`, `test_spmc_steal_empty`, `test_spmc_steal_one`,
//!   `test_spmc_remove_one`, `test_spmc_remove_many`, `test_spmc_steal_many`,
//!   the `__enabled`, `__init`, `__fini`, `__0`, `__1` and `__2` programs of
//!   `parallel_test_spmc_singleval`, `parallel_test_spmc_resize` and
//!   `parallel_test_spmc_burst`, `test_rbtree_find_nonexistent`,
//!   `test_rbtree_insert_existing`, `test_rbtree_update_existing`,
//!   `test_rbtree_insert_one`, `test_rbtree_insert_ten`,
//!   `test_rbtree_duplicate`, `test_rbtree_remove_one`,
//!   `test_rbtree_insert_many_update`, `test_rbtree_insert_many_noalloc`,
//!   `test_rbtree_remove_many_update`, `test_rbtree_remove_many_noalloc`,
//!   `test_rbtree_add_remove_circular`,
//!   `test_rbtree_add_remove_circular_reverse`, `test_rbtree_least_pop`,
//!   `test_rbtree_noalloc_pop`, `test_rbtree_alloc_check`; and, in
//!   `libarena_asan.bpf.o` alone, `asan_init`, `asan_test_buddy_oob`,
//!   `asan_test_buddy_uaf` and `asan_test_buddy_blob`.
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
//! block, handed through `&raw const`. An `__arena` global (`__arena_global`,
//! `.addr_space.1`) reads as its arena address, an argument of the body or a
//! `static mut` of the block where a global function reaches it; an atomic
//! through an arena pointer reads as the probe atomic the JIT emits
//! ([`polyasm_assert_ebpf_arena_fetch_add`] and its `and`, `or` and `xor`
//! forms, the exchanges), a load-acquire or store-release through one as
//! [`arena_load`] or [`arena_store`], and `can_loop`, `cond_break` and
//! `cond_break_label` as [`may_goto`] on the counter the body takes.

use core::{
    convert::identity,
    mem::MaybeUninit,
    ptr,
    sync::atomic::{
        AtomicU32, AtomicU64,
        Ordering::{Relaxed, SeqCst},
    },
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
    bpf_iter_num_new(
        it,
        i64::from($start).cast_unsigned(),
        i64::from($end).cast_unsigned(),
    );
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
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 2, BPF_F_MMAPABLE)
            .extra(0x1000ffffe000);

    #[inline(never)]
    fn basic_alloc1_nosleep(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let arena = &raw const ARENA;
        let page1 =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
        if page1 == 0 {
            return 1;
        }
        arena_store(page1, 4, 1);
        let page2 =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
        if page2 == 0 {
            return 2;
        }
        arena_store(page2, 4, 2);
        let no_page =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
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
    fn basic_alloc1(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let page1 =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
        if page1 == 0 {
            return 1;
        }
        arena_store(page1, 4, 1);
        let page2 =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
        if page2 == 0 {
            return 2;
        }
        arena_store(page2, 4, 2);
        let no_page =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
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
        let page3 =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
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
    fn free_scalar_below_arena(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let bad_addr: u64 =
            ((1_u64 << 44) | u64::from(!0_u32 - 4096 * 2 + 1)) - 4096;
        let page1 =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
        if page1 == 0 {
            return 1;
        }
        let page2 =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
        if page2 == 0 {
            return 2;
        }
        let page3 =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
        if page3 != 0 {
            return 3;
        }
        bpf_arena_free_pages(arena, bad_addr, 1);
        let page3 =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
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
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 2, BPF_F_MMAPABLE)
            .extra(0x1000ffffe000);

    #[inline(never)]
    fn basic_alloc2_nosleep(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let arena = &raw const ARENA;
        let page1 =
            bpf_arena_alloc_pages(arena, 0, 2, (-1_i64).cast_unsigned(), 0);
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
    fn basic_alloc2(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let page1 =
            bpf_arena_alloc_pages(arena, 0, 2, (-1_i64).cast_unsigned(), 0);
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

    holds!(basic_alloc2_nosleep, basic_alloc2 => [LinuxSafe, XDP]);
};

/// `progs/verifier_arena.c:206` to `:229`: `max_entries` pages of the
/// `struct bpf_map` the arena holds at offset 0 (`&ar->map`, the field
/// `ar->map.max_entries` loaded through the map pointer) allocated and
/// checked against null. `SEC("socket")` and `SEC("syscall")` with
/// `__success __retval(0) __log_level(2)`: the kernel loads both programs.
const _: () = {
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 2, BPF_F_MMAPABLE)
            .extra(0x1000ffffe000);

    #[rustc_macro_transparency = "semiopaque"]
    macro alloc3($($name:ident: $context:ty $([$loader:ident])?),+) {
        $(
            #[inline(never)]
            fn $name(_context: &$context, max_entries: u32) -> u64 {
                $($loader();)?
                let arena = &raw const ARENA;
                let ar = arena;
                let pages = bpf_arena_alloc_pages(ar, 0, u64::from(max_entries), (-1_i64).cast_unsigned(), 0);
                if pages == 0 {
                    return 1;
                }
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    alloc3!(
        basic_alloc3_nosleep: SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        basic_alloc3: Syscall<BPF_PROG_TYPE_SYSCALL> [sleepable]
    );
};

/// `progs/verifier_arena.c:232` to `:293`: a page allocated, the page past
/// it reserved, then an allocation at the reserved page and an allocation
/// anywhere, both answering null. `SEC("socket")` and `SEC("syscall")` with
/// `__success __retval(0)`: the kernel loads both programs.
const _: () = {
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 2, BPF_F_MMAPABLE)
            .extra(0x1000ffffe000);

    #[rustc_macro_transparency = "semiopaque"]
    macro reserve1($($name:ident: $context:ty $([$loader:ident])?),+) {
        $(
            #[inline(never)]
            fn $name(_context: &$context) -> u64 {
                $($loader();)?
                let arena = &raw const ARENA;
                let mut page = bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
                if page == 0 {
                    return 1;
                }
                page = page.wrapping_add(4096);
                let ret = low32(bpf_arena_reserve_pages(arena, page, 1)).cast_signed();
                if ret != 0 {
                    return 2;
                }
                page = bpf_arena_alloc_pages(arena, page, 1, (-1_i64).cast_unsigned(), 0);
                if page != 0 {
                    return 3;
                }
                page = bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
                if page != 0 {
                    return 4;
                }
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    reserve1!(
        basic_reserve1_nosleep: SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        basic_reserve1: Syscall<BPF_PROG_TYPE_SYSCALL> [sleepable]
    );
};

/// `progs/verifier_arena.c:296` to `:333`: the first page of the arena
/// (`arena_base(&arena)`) reserved, then an allocation at it answering
/// null. `SEC("socket")` and `SEC("syscall")` with `__success __retval(0)`:
/// the kernel loads both programs.
const _: () = {
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 2, BPF_F_MMAPABLE)
            .extra(0x1000ffffe000);

    #[rustc_macro_transparency = "semiopaque"]
    macro reserve2($($name:ident: $context:ty $([$loader:ident])?),+) {
        $(
            #[inline(never)]
            fn $name(_context: &$context, user_vm_start: u64) -> u64 {
                $($loader();)?
                let arena = &raw const ARENA;
                let mut page = user_vm_start;
                let ret = low32(bpf_arena_reserve_pages(arena, page, 1)).cast_signed();
                if ret != 0 {
                    return 1;
                }
                page = bpf_arena_alloc_pages(arena, page, 1, (-1_i64).cast_unsigned(), 0);
                if page != 0 {
                    return 2;
                }
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    reserve2!(
        basic_reserve2_nosleep: SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        basic_reserve2: Syscall<BPF_PROG_TYPE_SYSCALL> [sleepable]
    );
};

/// `progs/verifier_arena.c:337` to `:376`: the first page of the arena
/// reserved twice, the second reservation answering `-EBUSY` (`-16`).
/// `SEC("socket")` and `SEC("syscall")` with `__success __retval(0)`: the
/// kernel loads both programs.
const _: () = {
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 2, BPF_F_MMAPABLE)
            .extra(0x1000ffffe000);

    #[rustc_macro_transparency = "semiopaque"]
    macro twice($($name:ident: $context:ty $([$loader:ident])?),+) {
        $(
            #[inline(never)]
            fn $name(_context: &$context, user_vm_start: u64) -> u64 {
                $($loader();)?
                let arena = &raw const ARENA;
                let page = user_vm_start;
                let mut ret = low32(bpf_arena_reserve_pages(arena, page, 1)).cast_signed();
                if ret != 0 {
                    return 1;
                }
                ret = low32(bpf_arena_reserve_pages(arena, page, 1)).cast_signed();
                if ret != -16 {
                    return 2;
                }
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    twice!(
        reserve_twice_nosleep: SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        reserve_twice: Syscall<BPF_PROG_TYPE_SYSCALL> [sleepable]
    );
};

/// `progs/verifier_arena.c:380` to `:437`: reservations of 3 pages at
/// `NULL` and of 3, 4096 and `(1ULL << 32) - 1` pages at the first page of
/// the two-page arena, each answering `-EINVAL` (`-22`). `SEC("socket")` and
/// `SEC("syscall")` with `__success __retval(0)`: the kernel loads both
/// programs.
const _: () = {
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 2, BPF_F_MMAPABLE)
            .extra(0x1000ffffe000);

    #[rustc_macro_transparency = "semiopaque"]
    macro invalid_region($($name:ident: $context:ty $([$loader:ident])?),+) {
        $(
            #[inline(never)]
            fn $name(_context: &$context, user_vm_start: u64) -> u64 {
                $($loader();)?
                let arena = &raw const ARENA;
                let mut ret = low32(bpf_arena_reserve_pages(arena, 0, 3)).cast_signed();
                if ret != -22 {
                    return 1;
                }
                let page = user_vm_start;
                ret = low32(bpf_arena_reserve_pages(arena, page, 3)).cast_signed();
                if ret != -22 {
                    return 2;
                }
                ret = low32(bpf_arena_reserve_pages(arena, page, 4096)).cast_signed();
                if ret != -22 {
                    return 3;
                }
                ret = low32(bpf_arena_reserve_pages(arena, page, u64::from(low32((1_u64 << 32) - 1)))).cast_signed();
                if ret != -22 {
                    return 4;
                }
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    invalid_region!(
        reserve_invalid_region_nosleep: SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        reserve_invalid_region: Syscall<BPF_PROG_TYPE_SYSCALL> [sleepable]
    );
};

/// `progs/verifier_arena.c:440` to `:473`, the map of a `bpf_map` iterator
/// handed to `bpf_arena_alloc_pages`: `ctx->map` past its null check with
/// its `max_entries` pages; `ctx->meta->seq`, a `struct seq_file`; and the
/// `inner_map_meta` of `ctx->map`, an untrusted pointer. Each program takes
/// the `meta` and `map` slots of `struct bpf_iter__bpf_map` as its context.
/// `SEC("iter.s/bpf_map")` with `__success __log_level(2)`, `__failure
/// __msg("expected pointer to STRUCT bpf_map")` and `__failure
/// __msg("untrusted_ptr_bpf_map")`: the kernel loads the first program and ends
/// the other two calls.
const _: () = {
    #[inline(never)]
    fn iter_maps1(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMap,
        >,
        max_entries: u32,
    ) -> u64 {
        sleepable();
        let map = nullable_argument::<kernel::BpfMap>(
            ptr::from_ref(context).cast::<u8>(),
            1,
        )
        .map_or(ptr::null(), Trusted::as_ptr);
        if map.is_null() {
            return 0;
        }
        bpf_arena_alloc_pages(map.cast(), 0, u64::from(max_entries), 0, 0);
        0
    }

    #[inline(never)]
    fn iter_maps2(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMap,
        >,
    ) -> u64 {
        sleepable();
        ended();
        0
    }

    #[inline(never)]
    fn iter_maps3(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMap,
        >,
    ) -> u64 {
        sleepable();
        let map = nullable_argument::<kernel::BpfMap>(
            ptr::from_ref(context).cast::<u8>(),
            1,
        )
        .map_or(ptr::null(), Trusted::as_ptr);
        if map.is_null() {
            return 0;
        }
        ended();
        0
    }

    pending!(iter_maps1 => [LinuxSafe, XDP]);
    breaks!(iter_maps2, iter_maps3, => [LinuxSafe, XDP]);
};

/// `progs/verifier_arena.c:477` to `:513`: under `bpf_spin_lock` of the
/// global `arena_bpf_test_lock` (`.bss.ARENA_TESTS`), the first page of the
/// arena reserved and freed, a page allocated and freed, and the lock
/// released on every path. `SEC("syscall")` with `__success __retval(0)`:
/// the kernel loads the program, the three kfuncs being safe under a spin
/// lock.
const _: () = {
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 2, BPF_F_MMAPABLE)
            .extra(0x1000ffffe000);

    #[inline(never)]
    fn arena_kfuncs_under_bpf_lock(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        user_vm_start: u64,
        arena_bpf_test_lock: &mut [u8; 4],
    ) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        bpf_spin_lock(arena_bpf_test_lock.as_mut_ptr());
        let mut page = user_vm_start;
        let ret = low32(bpf_arena_reserve_pages(arena, page, 1)).cast_signed();
        if ret != 0 {
            bpf_spin_unlock(arena_bpf_test_lock.as_mut_ptr());
            return 1;
        }
        bpf_arena_free_pages(arena, page, 1);
        page = bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
        if page == 0 {
            bpf_spin_unlock(arena_bpf_test_lock.as_mut_ptr());
            return 2;
        }
        bpf_arena_free_pages(arena, page, 1);
        bpf_spin_unlock(arena_bpf_test_lock.as_mut_ptr());
        0
    }

    pending!(arena_kfuncs_under_bpf_lock => [LinuxSafe, XDP]);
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
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 2, BPF_F_MMAPABLE)
            .extra(0x1000ffffe000);

    #[inline(never)]
    fn scalar_add_arena_ptr(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        user_vm_start: u64,
    ) -> u64 {
        sleepable();
        let _base = user_vm_start;
        let mut arena_ptr: u64 = 8192;
        arena_ptr = u64::from(low32(arena_ptr));
        let mut scalar: u64 = 12;
        scalar = scalar.wrapping_add(arena_ptr);
        let _scalar = scalar;
        0
    }

    #[inline(never)]
    fn arena_ptr_add_arena_ptr(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        user_vm_start: u64,
    ) -> u64 {
        sleepable();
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
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        pick_arena: u32,
    ) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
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
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        pick_scalar: u32,
    ) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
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
    fn scalar_xor_arena_ptr(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        user_vm_start: u64,
    ) -> u64 {
        sleepable();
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
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        user_vm_start: u64,
    ) -> u64 {
        sleepable();
        let context = ptr::from_ref(context).cast::<u8>();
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
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        user_vm_start: u64,
    ) -> u64 {
        sleepable();
        let context = ptr::from_ref(context).cast::<u8>();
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
        => [LinuxSafe, XDP]
    );
    pending!(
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
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 2, BPF_F_MMAPABLE)
            .extra(0x1000ffffe000);

    #[inline(never)]
    fn mixed_arena_stack_atomic(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        r0: u64,
    ) -> u64 {
        let arena = &raw const ARENA;
        let _r1 = arena;
        let slot = AtomicU64::new(0);
        let r7 = u64::from(low32(8192));
        if low32(r0) != 0 {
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
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 2, BPF_F_MMAPABLE)
            .extra(0x1000ffffe000);

    #[inline(never)]
    fn check_arena_arg_nonglobal(arg: u64) -> u64 {
        let val = low32(arena_load(arg, 4));
        arena_store(arg, 4, u64::from(val.wrapping_add(1)));
        arg
    }

    #[inline(never)]
    fn check_arena_arg_global(arg: u64) -> u64 {
        global();
        let val = low32(arena_load(arg, 4));
        arena_store(arg, 4, u64::from(val.wrapping_add(1)));
        arg
    }

    #[inline(never)]
    fn check_arena_arg_quals1(arg1: u64, arg2: u64) -> u64 {
        global();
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
        global();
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
    fn check_arena_arg_ret(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let page =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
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
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 1048576, BPF_F_MMAPABLE)
            .extra(0x100000000000);

    #[inline(never)]
    fn check_reserve1(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        user_vm_start: u64,
        global_data: u64,
    ) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let magic: u8 = 0x5a;
        let guard = user_vm_start;
        let globals =
            user_vm_start.wrapping_add(((1_u64 << (32 - 13 + 1)) - 16) * 4096);
        let mut ret = low32(bpf_arena_reserve_pages(
            arena,
            guard,
            u64::from((1_u32 << (32 - 13 + 1)) - 16),
        ))
        .cast_signed();
        if ret != 0 {
            return 1;
        }
        ret = low32(bpf_arena_reserve_pages(arena, globals, 1)).cast_signed();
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
    fn check_relocation(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        global_data: u64,
    ) -> u64 {
        sleepable();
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

    holds!(check_relocation, check_reserve1 => [LinuxSafe, XDP]);
};

/// `progs/verifier_arena_globals2.c:31` to `:47`: the arena global
/// `global_data[ARENA_PAGES][PAGE_SIZE]` filling the 32 pages of the arena,
/// so a reservation of the first page answers an error. `SEC("syscall")`
/// with `__success __retval(0)`: the kernel loads the program.
const _: () = {
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 32, BPF_F_MMAPABLE)
            .extra(0x1000fffe0000);

    #[inline(never)]
    fn check_reserve2(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        user_vm_start: u64,
    ) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let guard = user_vm_start;
        let ret = low32(bpf_arena_reserve_pages(arena, guard, 1)).cast_signed();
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
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 1048576, BPF_F_MMAPABLE);

    #[inline(never)]
    fn big_alloc1(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        user_vm_start: u64,
    ) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let base = user_vm_start;
        let page1 =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
        if page1 == 0 {
            return 1;
        }
        if page1 != base {
            return 15;
        }
        arena_store(page1, 1, 1);
        let page2 = bpf_arena_alloc_pages(
            arena,
            (1_u64 << 32) - 2 * 4096,
            1,
            (-1_i64).cast_unsigned(),
            0,
        );
        if page2 == 0 {
            return 2;
        }
        arena_store(page2, 1, 2);
        let mut no_page = bpf_arena_alloc_pages(
            arena,
            (1_u64 << 32) - 4096,
            1,
            (-1_i64).cast_unsigned(),
            0,
        );
        if no_page != 0 {
            return 16;
        }
        no_page = bpf_arena_alloc_pages(
            arena,
            1_u64 << 32,
            1,
            (-1_i64).cast_unsigned(),
            0,
        );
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
        let page3 =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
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
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        user_vm_start: u64,
        mut count: u64,
    ) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let base = user_vm_start.wrapping_add(16384 * 4096);
        let mut page = base;
        let len: u64 = 4;
        let ret =
            low32(bpf_arena_reserve_pages(arena, base, u64::from(low32(len))))
                .cast_signed();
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
    fn request_partially_reserved(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        user_vm_start: u64,
    ) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let base = user_vm_start.wrapping_add(4096 * 4096);
        let _page = base;
        let ret = low32(bpf_arena_reserve_pages(
            arena,
            base.wrapping_add(3 * 4096),
            4,
        ))
        .cast_signed();
        if ret != 0 {
            return 1;
        }
        let page =
            bpf_arena_alloc_pages(arena, base, 5, (-1_i64).cast_unsigned(), 0);
        if page != 0 {
            return 2;
        }
        0
    }

    #[inline(never)]
    fn free_reserved(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        user_vm_start: u64,
    ) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let addr = user_vm_start.wrapping_add(32768 * 4096);
        let mut page =
            bpf_arena_alloc_pages(arena, addr, 2, (-1_i64).cast_unsigned(), 0);
        if page == 0 {
            return 1;
        }
        let ret = low32(bpf_arena_reserve_pages(
            arena,
            addr.wrapping_add(2 * 4096),
            2,
        ))
        .cast_signed();
        if ret != 0 {
            return 2;
        }
        bpf_arena_free_pages(arena, addr.wrapping_add(4096), 2);
        page = bpf_arena_alloc_pages(
            arena,
            addr.wrapping_add(4096),
            2,
            (-1_i64).cast_unsigned(),
            0,
        );
        if page == 0 {
            return 3;
        }
        0
    }

    holds!(
        big_alloc1,
        request_partially_reserved,
        free_reserved,
        => [LinuxSafe, XDP]
    );
    pending!(access_reserved => [LinuxSafe, XDP]);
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
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 1048576, BPF_F_MMAPABLE);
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
        global();
        let mut i: i32 = 0;
        while i < page_cnt {
            let pg = bpf_arena_alloc_pages(
                &raw const ARENA,
                0,
                u64::from(pages_atonce.cast_unsigned()),
                (-1_i64).cast_unsigned(),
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
    fn big_alloc2(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        mut count: u64,
    ) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let first =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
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
        let pg =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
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
    fn big_alloc3(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let arena = &raw const ARENA;
        let pages =
            bpf_arena_alloc_pages(arena, 0, 2051, (-1_i64).cast_unsigned(), 0);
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

    pending!(big_alloc2, big_alloc3 => [LinuxSafe, XDP]);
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
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 2, BPF_F_MMAPABLE);

    #[inline(never)]
    fn arena_arg_forms(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        user_vm_start: u64,
        stash: &mut u64,
    ) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let val =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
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
    fn arena_arg_rebase(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        stash: &mut u64,
    ) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let val =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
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
    fn arena_args5(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let val =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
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
    fn arena_arg_mixed(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let val =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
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
    fn arena_arg_unpopulated(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        stash: &mut u64,
    ) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let val =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
        if val == 0 {
            return 1;
        }
        *stash = val.wrapping_add(4096);
        bpf_kfunc_arena_arg_test(*stash);
        bpf_arena_free_pages(arena, val, 1);
        0
    }

    pending!(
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
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 2, BPF_F_MMAPABLE);

    #[inline(never)]
    fn arena_arg_no_arena(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        ended();
        0
    }

    #[inline(never)]
    fn arena_arg_bad_reg(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let _buf: u64 = 0;
        bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
        ended();
        0
    }

    #[inline(never)]
    fn arena_arg_stack(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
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
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 1, BPF_F_MMAPABLE);

    #[inline(never)]
    fn arena_arg_jit_rebase(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        stash: &mut u64,
    ) -> u64 {
        let arena = &raw const ARENA;
        *stash =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
        bpf_kfunc_arena_cap_test(*stash);
        0
    }

    #[inline(never)]
    fn arena_arg_jit_nullable(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        stash: &mut u64,
    ) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        *stash =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
        bpf_kfunc_arena_cap_nullable_test(*stash);
        0
    }

    #[inline(never)]
    fn arena_arg_jit_args5(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let val =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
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

    pending!(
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
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 1, BPF_F_MMAPABLE);

    #[inline(never)]
    fn arena_ldsx_disasm(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        let arena = &raw const ARENA;
        let mut r0 =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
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
    fn arena_ldsx_exception(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let _r1 = arena;
        let mut r0 = i64::from(0xdeadbeef_u32.cast_signed()).cast_unsigned();
        r0 = u64::from(low32(r0));
        let r1: u64 = 0x3fe;
        arena_store(r0, 8, r1);
        i64::from(low8(arena_load(r0, 1)).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn arena_ldsx_s8(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let mut r0 =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
        r0 = u64::from(low32(r0));
        let r1: u64 = 0x3fe;
        arena_store(r0, 8, r1);
        r0 = i64::from(low8(arena_load(r0, 1)).cast_signed()).cast_unsigned();
        r0 >> 1
    }

    #[inline(never)]
    fn arena_ldsx_s16(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let mut r0 =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
        r0 = u64::from(low32(r0));
        let r1: u64 = 0x3fffe;
        arena_store(r0, 8, r1);
        r0 = i64::from(low16(arena_load(r0, 2)).cast_signed()).cast_unsigned();
        r0 >> 1
    }

    #[inline(never)]
    fn arena_ldsx_s32(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        let mut r0 =
            bpf_arena_alloc_pages(arena, 0, 1, (-1_i64).cast_unsigned(), 0);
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
    static ARENA: BpfMap = BpfMap::new(
        BPF_MAP_TYPE_ARENA,
        0,
        0,
        1,
        BPF_F_MMAPABLE | BPF_F_NO_USER_CONV,
    );

    #[inline(never)]
    fn arena_ptr(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        user_vm_start: u64,
    ) -> u64 {
        let arena = &raw const ARENA;
        let r0 = bpf_arena_alloc_pages(arena, 0, 1, 0, 0);
        let mut r1 = u64::from(low32(r0));
        r1 = r1.wrapping_add(8);
        let r2 = user_address(user_vm_start, r1);
        arena_store(r1, 8, r2);
        0
    }

    #[inline(never)]
    fn zext_arena_cmpxchg32(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let arena = &raw const ARENA;
        let _r9 = arena;
        let r1 = u64::from(low32(0));
        let r0: u64 = 0;
        let r2: u64 = 0;
        let r0 = polyasm_assert_ebpf_arena_cmpxchg(r1, 4, r0, r2);
        r0 >> 32
    }

    #[inline(never)]
    fn addr_space_cast(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let arena = &raw const ARENA;
        let r0 = bpf_arena_alloc_pages(arena, 0, 1, 0, 0);
        let r1 = u64::from(low32(r0));
        let r2: u64 = 42;
        arena_store(r1, 8, r2);
        0
    }

    holds!(
        arena_ptr,
        zext_arena_cmpxchg32,
        addr_space_cast,
        => [LinuxSafe, XDP]
    );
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
    fn arena_direct_value_one_past_end(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    breaks!(arena_direct_value_one_past_end => [LinuxSafe, XDP]);
};

/// `progs/arena_mem_usage.c:7` to `:38`: `alloc`, a `syscall` program that
/// stores into the `.bss` arena pointer `ptr` the pages
/// `bpf_arena_alloc_pages(&arena, NULL, alloc_cnt, NUMA_NO_NODE, 0)`
/// answers, and `free_pages`, which returns 1 at a null `ptr` and frees
/// `free_cnt` pages at `ptr + free_byte_off`. `prog_tests/arena_mem_usage.c`
/// states `ASSERT_OK_PTR(skel, "open_load")` on
/// `arena_mem_usage__open_and_load()`: the kernel loads both programs.
const _: () = {
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 1000, BPF_F_MMAPABLE)
            .extra(0x100000000000);

    #[inline(never)]
    fn alloc(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        alloc_cnt: &i32,
        ptr: &mut u64,
    ) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        *ptr = bpf_arena_alloc_pages(
            arena,
            0,
            u64::from(alloc_cnt.cast_unsigned()),
            (-1_i64).cast_unsigned(),
            0,
        );
        0
    }

    #[inline(never)]
    fn free_pages(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        ptr: &u64,
        free_byte_off: &i64,
        free_cnt: &i32,
    ) -> u64 {
        sleepable();
        let arena = &raw const ARENA;
        if *ptr == 0 {
            return 1;
        }
        bpf_arena_free_pages(
            arena,
            ptr.wrapping_add(free_byte_off.cast_unsigned()),
            u64::from(free_cnt.cast_unsigned()),
        );
        0
    }

    holds!(alloc, free_pages => [LinuxSafe, XDP]);
};

/// `progs/arena_atomics.c:12` to `:403`, the atomics of the selftests'
/// `ENABLE_ATOMICS_TESTS` build with `__BPF_FEATURE_ADDR_SPACE_CAST` and
/// `__BPF_FEATURE_ATOMIC_MEM_ORDERING` on x86-64, over `__arena_global`
/// variables at the arena addresses the loader places them at (arguments
/// of the bodies under their own names): `add` and `sub`, which store the
/// answers of `__sync_fetch_and_add` and `__sync_fetch_and_sub` with 2 on
/// a 64-bit and a 32-bit arena variable and on a frame slot, copy the slot
/// and add or subtract 2 without the answer; `and`, `or` and `xor`, the
/// relaxed `__c11_atomic_fetch_*` of `0x011ull << 32` and `0x011` on the
/// 64-bit and 32-bit variables; `cmpxchg`, four
/// `__sync_val_compare_and_swap` (0 to 3 failing, 1 to 2 succeeding, on 64
/// and 32 bits); `xchg`, two `__sync_lock_test_and_set` of 2; `uaf`, a
/// `syscall` program whose body the x86-64 build keeps empty; and
/// `load_acquire` and `store_release`, the load-acquire and store-release
/// instructions of 1, 2, 4 and 8 bytes on arena variables reached through
/// `addr_space_cast(r, 0x0, 0x1)`. Each of the nine `raw_tp/sys_enter`
/// programs and `uaf` returns 0 past a current pid apart from the global
/// `pid` (`load_acquire` and `store_release` check no pid).
/// `prog_tests/arena_atomics.c` states `ASSERT_OK(err, "arena atomics
/// skeleton load")` on `arena_atomics__load`: the kernel loads the ten
/// programs.
const _: () = {
    #[inline(never)]
    fn add(
        _ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid_tgid: u64,
        pid: &u32,
        add64_value: u64,
        add64_result: u64,
        add32_value: u64,
        add32_result: u64,
        add_stack_value_copy: u64,
        add_stack_result: u64,
        add_noreturn_value: u64,
    ) -> u64 {
        if u64::from(*pid) != pid_tgid >> 32 {
            return 0;
        }
        let add_stack_value = AtomicU64::new(1);
        arena_store(
            add64_result,
            8,
            polyasm_assert_ebpf_arena_fetch_add(add64_value, 8, 2),
        );
        arena_store(
            add32_result,
            4,
            polyasm_assert_ebpf_arena_fetch_add(add32_value, 4, 2),
        );
        arena_store(add_stack_result, 8, add_stack_value.fetch_add(2, SeqCst));
        arena_store(add_stack_value_copy, 8, add_stack_value.load(Relaxed));
        polyasm_assert_ebpf_arena_fetch_add(add_noreturn_value, 8, 2);
        0
    }

    #[inline(never)]
    fn sub(
        _ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid_tgid: u64,
        pid: &u32,
        sub64_value: u64,
        sub64_result: u64,
        sub32_value: u64,
        sub32_result: u64,
        sub_stack_value_copy: u64,
        sub_stack_result: u64,
        sub_noreturn_value: u64,
    ) -> u64 {
        if u64::from(*pid) != pid_tgid >> 32 {
            return 0;
        }
        let sub_stack_value = AtomicU64::new(1);
        arena_store(
            sub64_result,
            8,
            polyasm_assert_ebpf_arena_fetch_add(
                sub64_value,
                8,
                2_u64.wrapping_neg(),
            ),
        );
        arena_store(
            sub32_result,
            4,
            polyasm_assert_ebpf_arena_fetch_add(
                sub32_value,
                4,
                2_u64.wrapping_neg(),
            ),
        );
        arena_store(sub_stack_result, 8, sub_stack_value.fetch_sub(2, SeqCst));
        arena_store(sub_stack_value_copy, 8, sub_stack_value.load(Relaxed));
        polyasm_assert_ebpf_arena_fetch_add(
            sub_noreturn_value,
            8,
            2_u64.wrapping_neg(),
        );
        0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro bitwise($($name:ident: $fetch:ident;)+) {
        $(
            #[inline(never)]
            fn $name(
                _ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
                pid_tgid: u64,
                pid: &u32,
                value64: u64,
                value32: u64,
            ) -> u64 {
                if u64::from(*pid) != pid_tgid >> 32 {
                    return 0;
                }
                $fetch(value64, 8, 0x011_u64 << 32);
                $fetch(value32, 4, 0x011);
                0
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    bitwise!(
        and: polyasm_assert_ebpf_arena_fetch_and;
        or: polyasm_assert_ebpf_arena_fetch_or;
        xor: polyasm_assert_ebpf_arena_fetch_xor;
    );

    #[inline(never)]
    fn cmpxchg(
        _ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid_tgid: u64,
        pid: &u32,
        cmpxchg32_value: u64,
        cmpxchg32_result_fail: u64,
        cmpxchg32_result_succeed: u64,
        cmpxchg64_value: u64,
        cmpxchg64_result_fail: u64,
        cmpxchg64_result_succeed: u64,
    ) -> u64 {
        if u64::from(*pid) != pid_tgid >> 32 {
            return 0;
        }
        arena_store(
            cmpxchg64_result_fail,
            8,
            polyasm_assert_ebpf_arena_cmpxchg(cmpxchg64_value, 8, 0, 3),
        );
        arena_store(
            cmpxchg64_result_succeed,
            8,
            polyasm_assert_ebpf_arena_cmpxchg(cmpxchg64_value, 8, 1, 2),
        );
        arena_store(
            cmpxchg32_result_fail,
            4,
            polyasm_assert_ebpf_arena_cmpxchg(cmpxchg32_value, 4, 0, 3),
        );
        arena_store(
            cmpxchg32_result_succeed,
            4,
            polyasm_assert_ebpf_arena_cmpxchg(cmpxchg32_value, 4, 1, 2),
        );
        0
    }

    #[inline(never)]
    fn xchg(
        _ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid_tgid: u64,
        pid: &u32,
        xchg64_value: u64,
        xchg64_result: u64,
        xchg32_value: u64,
        xchg32_result: u64,
    ) -> u64 {
        if u64::from(*pid) != pid_tgid >> 32 {
            return 0;
        }
        let val64: u64 = 2;
        let val32: u32 = 2;
        arena_store(
            xchg64_result,
            8,
            polyasm_assert_ebpf_arena_xchg(xchg64_value, 8, val64),
        );
        arena_store(
            xchg32_result,
            4,
            polyasm_assert_ebpf_arena_xchg(xchg32_value, 4, u64::from(val32)),
        );
        0
    }

    #[inline(never)]
    fn uaf(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        pid_tgid: u64,
        pid: &u32,
    ) -> u64 {
        sleepable();
        if u64::from(*pid) != pid_tgid >> 32 {
            return 0;
        }
        0
    }

    #[inline(never)]
    fn load_acquire(
        _ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        values: [u64; 4],
        results: [u64; 4],
    ) -> u64 {
        let sizes: [u32; 4] = [1, 2, 4, 8];
        let mut i = 0;
        while i < 4 {
            let r2 = arena_load(values[i], sizes[i]);
            arena_store(results[i], sizes[i], r2);
            i += 1;
        }
        0
    }

    #[inline(never)]
    fn store_release(
        _ctx: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        results: [u64; 4],
    ) -> u64 {
        arena_store(results[0], 1, 0x12);
        arena_store(results[1], 2, 0x1234);
        arena_store(results[2], 4, 0x12345678);
        arena_store(results[3], 8, 0x1234567890abcdef);
        0
    }

    holds!(uaf => [LinuxSafe, XDP]);
    holds!(store_release => [LinuxSafe, XDP]);
    holds!(add, sub, cmpxchg, xchg => [LinuxSafe, XDP]);
    pending!(load_acquire => [LinuxSafe, XDP]);
};

/// `bpf_alloc(size)` of `bpf_arena_alloc.h:20` to `:53`, the page fragment
/// allocator: for the current CPU it takes the page `page_frag_cur_page[cpu]`
/// and the offset `page_frag_cur_offset[cpu]` through the functions
/// `frag_page`, `set_frag_page`, `cur_offset` and `set_cur_offset` of the
/// block that expands it (the arena arrays of `NR_CPUS` 8192 entries, or the
/// `.bss` arrays where `BPF_ARENA_FORCE_ASM` leaves `__arena` a type tag),
/// rounds `size` up to 8, answers 0 at `PAGE_SIZE - 8` or more, allocates a
/// fresh page from the static `ARENA` of the block where the CPU holds none
/// or the offset falls below 0 (`goto refill`), keeps the count of objects
/// in the last 8 bytes of the page and answers the arena address of the
/// object; and `bpf_free(addr)` of `bpf_arena_alloc.h:55` to `:63`, which
/// frees the page of `addr` (`addr & ~(PAGE_SIZE - 1)`) back to the static
/// `ARENA` of the block once its count of objects drops to 0. Each object
/// that includes the header compiles both functions over its own `arena`,
/// so each block that expands the macro names its own map.
#[rustc_macro_transparency = "semiopaque"]
macro arena_alloc() {
    #[inline(always)]
    fn bpf_alloc(size: u32) -> u64 {
        let cpu = low32(bpf_get_smp_processor_id());
        let mut page = frag_page(cpu);
        let size = (size.wrapping_sub(1) | (8 - 1)).wrapping_add(1);
        if size >= 4096 - 8 {
            return 0;
        }
        let mut refill = page == 0;
        loop {
            let obj_cnt;
            if refill {
                page = bpf_arena_alloc_pages(
                    &raw const ARENA,
                    0,
                    1,
                    (-1_i64).cast_unsigned(),
                    0,
                );
                if page == 0 {
                    return 0;
                }
                set_frag_page(cpu, page);
                set_cur_offset(cpu, 4096 - 8);
                obj_cnt = page.wrapping_add(4096 - 8);
                arena_store(obj_cnt, 8, 0);
            } else {
                obj_cnt = page.wrapping_add(4096 - 8);
            }
            let offset = cur_offset(cpu).wrapping_sub(size.cast_signed());
            if offset < 0 {
                refill = true;
                continue;
            }
            arena_store(obj_cnt, 8, arena_load(obj_cnt, 8).wrapping_add(1));
            set_cur_offset(cpu, offset);
            return page.wrapping_add(i64::from(offset).cast_unsigned());
        }
    }

    #[inline(always)]
    fn bpf_free(addr: u64) {
        let addr = addr & !(4096 - 1);
        let obj_cnt = addr.wrapping_add(4096 - 8);
        let count = arena_load(obj_cnt, 8).wrapping_sub(1);
        arena_store(obj_cnt, 8, count);
        if count == 0 {
            bpf_arena_free_pages(&raw const ARENA, addr, 1);
        }
    }
}

/// `list_add_head(n, h)` of `bpf_arena_list.h:43` to `:63` over `struct
/// arena_list_node` (`next` 0, `pprev` 8) and `struct arena_list_head`
/// (`first` 0), with `cast_kern` and `cast_user` the identity of the
/// compiler path, which keeps the low 32 bits of each arena pointer.
#[inline(always)]
fn list_add_head(n: u64, h: u64) {
    let first = arena_load(h, 8);
    arena_store(n, 8, first);
    if first != 0 {
        arena_store(first.wrapping_add(8), 8, n);
    }
    arena_store(h, 8, n);
    arena_store(n.wrapping_add(8), 8, h);
}

/// `list_del(n)` of `bpf_arena_list.h:65` to `:90`: `*pprev = next`,
/// `next->pprev = pprev` for a non-null `next`, and the poison values
/// `LIST_POISON1` (0x100) and `LIST_POISON2` (0x122) in the node.
#[inline(always)]
fn list_del(n: u64) {
    let next = arena_load(n, 8);
    let pprev = arena_load(n.wrapping_add(8), 8);
    arena_store(pprev, 8, next);
    if next != 0 {
        arena_store(next.wrapping_add(8), 8, pprev);
    }
    arena_store(n, 8, 0x100);
    arena_store(n.wrapping_add(8), 8, 0x122);
}

/// The table of `bpf_arena_htab.h` over `struct htab` (`buckets` 0,
/// `n_buckets` 8, 16 bytes) and `struct hashtab_elem` (`hash` 0, `key` 4,
/// `value` 8, `hash_node` 16, 32 bytes): the global function `htab_init`,
/// which allocates two pages of buckets and sets `n_buckets` to `2 *
/// PAGE_SIZE / 8`; and the `__weak` global function `htab_update_elem`,
/// which finds the old element of `key` in its bucket (`key & (n_buckets -
/// 1)`) through `list_for_each_entry` under `can_loop`, allocates the new
/// element (`-ENOMEM` -12 at 0), links it first and unlinks and frees the
/// old one.
#[rustc_macro_transparency = "semiopaque"]
macro arena_htab() {
    #[inline(never)]
    fn htab_init(htab: u64) {
        let buckets = bpf_arena_alloc_pages(
            &raw const ARENA,
            0,
            2,
            (-1_i64).cast_unsigned(),
            0,
        );
        arena_store(htab, 8, buckets);
        arena_store(htab.wrapping_add(8), 4, 2 * 4096 / 8);
    }

    #[inline(never)]
    fn htab_update_elem(
        htab: u64,
        key: i32,
        value: i32,
        mut count: u64,
    ) -> i32 {
        let buckets = arena_load(htab, 8);
        let n_buckets = low32(arena_load(htab.wrapping_add(8), 4));
        let head = buckets.wrapping_add(
            u64::from(key.cast_unsigned() & n_buckets.wrapping_sub(1)) * 8,
        );
        let mut l_old: u64 = 0;
        let first = arena_load(head, 8);
        let mut pos = if first == 0 {
            0
        } else {
            first.wrapping_sub(16)
        };
        while pos != 0 {
            let tmp = arena_load(pos.wrapping_add(16), 8);
            if may_goto(&mut count) {
                break;
            }
            if low32(arena_load(pos, 4)) == key.cast_unsigned()
                && low32(arena_load(pos.wrapping_add(4), 4))
                    == key.cast_unsigned()
            {
                l_old = pos;
                break;
            }
            pos = if tmp == 0 { 0 } else { tmp.wrapping_sub(16) };
        }
        let l_new = bpf_alloc(32);
        if l_new == 0 {
            return -12;
        }
        arena_store(l_new.wrapping_add(4), 4, u64::from(key.cast_unsigned()));
        arena_store(l_new, 4, u64::from(key.cast_unsigned()));
        arena_store(l_new.wrapping_add(8), 4, u64::from(value.cast_unsigned()));
        list_add_head(l_new.wrapping_add(16), head);
        if l_old != 0 {
            list_del(l_old.wrapping_add(16));
            bpf_free(l_old);
        }
        0
    }
}

/// `progs/arena_htab.c:7` to `:59` with `bpf_arena_htab.h`,
/// `bpf_arena_alloc.h` and `bpf_arena_list.h`, `arena_htab_llvm`: a
/// `syscall` program over an arena of 100 pages that allocates a `struct
/// htab`, initializes it, updates the keys `zero` to 99999 under `can_loop`
/// while writing each `i` into the 100000-byte arena global `arr1`, updates
/// the keys `zero` to 999 under `can_loop` while writing each `i` into the
/// 1000-byte `.bss` global `arr2`, and stores the table into the `.bss`
/// `htab_for_user`; `progs/arena_htab_asm.c`, `arena_htab_asm`, the same
/// program under `BPF_ARENA_FORCE_ASM`, where the casts read
/// `bpf_addr_space_cast` and `__arena` leaves `arr1` and the page fragments
/// in `.bss`, `cast_kern(arr)` turning the `.bss` address of `arr1` into an
/// arena pointer. `prog_tests/arena_htab.c` states `ASSERT_OK_PTR(skel,
/// "arena_htab__open_and_load")` and `ASSERT_OK_PTR(skel,
/// "arena_htab_asm__open_and_load")`: the kernel loads both programs.
const _: () = {
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 100, BPF_F_MMAPABLE);
    static mut PAGE_FRAG_CUR_PAGE: u64 = 0;
    static mut PAGE_FRAG_CUR_OFFSET: u64 = 0;

    #[inline(always)]
    fn frag_page(cpu: u32) -> u64 {
        arena_load(
            load64((&raw const PAGE_FRAG_CUR_PAGE).cast(), 0)
                .wrapping_add(u64::from(cpu) * 8),
            8,
        )
    }

    #[inline(always)]
    fn set_frag_page(cpu: u32, page: u64) {
        arena_store(
            load64((&raw const PAGE_FRAG_CUR_PAGE).cast(), 0)
                .wrapping_add(u64::from(cpu) * 8),
            8,
            page,
        );
    }

    #[inline(always)]
    fn cur_offset(cpu: u32) -> i32 {
        low32(arena_load(
            load64((&raw const PAGE_FRAG_CUR_OFFSET).cast(), 0)
                .wrapping_add(u64::from(cpu) * 4),
            4,
        ))
        .cast_signed()
    }

    #[inline(always)]
    fn set_cur_offset(cpu: u32, offset: i32) {
        arena_store(
            load64((&raw const PAGE_FRAG_CUR_OFFSET).cast(), 0)
                .wrapping_add(u64::from(cpu) * 4),
            4,
            u64::from(offset.cast_unsigned()),
        );
    }

    arena_alloc!();
    arena_htab!();

    #[inline(never)]
    fn arena_htab_llvm(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        zero: &i32,
        arr1: u64,
        arr2: &mut [u8; 1000],
        htab_for_user: &mut u64,
        mut count: u64,
    ) -> u64 {
        sleepable();
        let htab = bpf_alloc(16);
        htab_init(htab);
        let arr = arr1;
        let mut i = i64::from(*zero).cast_unsigned();
        while i < 100000 && !may_goto(&mut count) {
            htab_update_elem(
                htab,
                low32(i).cast_signed(),
                low32(i).cast_signed(),
                count,
            );
            arena_store(arr.wrapping_add(i), 1, i);
            i += 1;
        }
        let mut i = i64::from(*zero).cast_unsigned();
        while i < 1000 && !may_goto(&mut count) {
            htab_update_elem(
                htab,
                low32(i).cast_signed(),
                low32(i).cast_signed(),
                count,
            );
            arr2[offset(i)] = low8(i);
            i += 1;
        }
        *htab_for_user = htab;
        0
    }

    pending!(arena_htab_llvm => [LinuxSafe, XDP]);
};

const _: () = {
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 100, BPF_F_MMAPABLE);
    static mut PAGE_FRAG_CUR_PAGE: [u64; 8192] = [0; 8192];
    static mut PAGE_FRAG_CUR_OFFSET: [i32; 8192] = [0; 8192];

    #[inline(always)]
    fn frag_page(cpu: u32) -> u64 {
        load64(
            (&raw const PAGE_FRAG_CUR_PAGE).cast(),
            (offset(u64::from(cpu)) * 8).cast_signed(),
        )
    }

    #[inline(always)]
    fn set_frag_page(cpu: u32, page: u64) {
        store64(
            (&raw mut PAGE_FRAG_CUR_PAGE).cast(),
            (offset(u64::from(cpu)) * 8).cast_signed(),
            page,
        );
    }

    #[inline(always)]
    fn cur_offset(cpu: u32) -> i32 {
        low32(load32(
            (&raw const PAGE_FRAG_CUR_OFFSET).cast(),
            (offset(u64::from(cpu)) * 4).cast_signed(),
        ))
        .cast_signed()
    }

    #[inline(always)]
    fn set_cur_offset(cpu: u32, offset_value: i32) {
        store32(
            (&raw mut PAGE_FRAG_CUR_OFFSET).cast(),
            (offset(u64::from(cpu)) * 4).cast_signed(),
            u64::from(offset_value.cast_unsigned()),
        );
    }

    arena_alloc!();
    arena_htab!();

    #[inline(never)]
    fn arena_htab_asm(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        zero: &i32,
        arr1: &mut [u8; 100000],
        arr2: &mut [u8; 1000],
        htab_for_user: &mut u64,
        mut count: u64,
    ) -> u64 {
        sleepable();
        let htab = bpf_alloc(16);
        htab_init(htab);
        let arr = address(arr1.as_ptr());
        let mut i = i64::from(*zero).cast_unsigned();
        while i < 100000 && !may_goto(&mut count) {
            htab_update_elem(
                htab,
                low32(i).cast_signed(),
                low32(i).cast_signed(),
                count,
            );
            arena_store(arr.wrapping_add(i), 1, i);
            i += 1;
        }
        let mut i = i64::from(*zero).cast_unsigned();
        while i < 1000 && !may_goto(&mut count) {
            htab_update_elem(
                htab,
                low32(i).cast_signed(),
                low32(i).cast_signed(),
                count,
            );
            arr2[offset(i)] = low8(i);
            i += 1;
        }
        *htab_for_user = htab;
        0
    }

    pending!(arena_htab_asm => [LinuxSafe, XDP]);
};

/// `progs/arena_list.c:7` to `:99` with `bpf_arena_alloc.h` and
/// `bpf_arena_list.h`: `arena_list_add`, a `syscall` program that points the
/// `.bss` `list_head` at the arena global `global_head` and for each `i` from
/// `zero` below `cnt` under `can_loop` allocates a 24-byte `struct elem`
/// (`node` 0, `value` 16), adds 1 to the arena global `test_val`, writes `i`
/// into `value`, adds it to the arena global `arena_sum` and links the node
/// first; and `arena_list_del`, which inside an RCU region where the `const
/// volatile` `nonsleepable` holds zeroes `arena_sum`, walks the list through
/// `list_for_each_entry` under `can_loop`, adding each `value` to `sum` and
/// `arena_sum`, unlinking and freeing each element, and stores `sum` into
/// `list_sum`. `prog_tests/arena_list.c` states `ASSERT_OK(ret,
/// "arena_list__load")`: the kernel loads both programs.
const _: () = {
    static ARENA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARENA, 0, 0, 100, BPF_F_MMAPABLE)
            .extra(0x100000000000);
    static mut PAGE_FRAG_CUR_PAGE: u64 = 0;
    static mut PAGE_FRAG_CUR_OFFSET: u64 = 0;

    #[inline(always)]
    fn frag_page(cpu: u32) -> u64 {
        arena_load(
            load64((&raw const PAGE_FRAG_CUR_PAGE).cast(), 0)
                .wrapping_add(u64::from(cpu) * 8),
            8,
        )
    }

    #[inline(always)]
    fn set_frag_page(cpu: u32, page: u64) {
        arena_store(
            load64((&raw const PAGE_FRAG_CUR_PAGE).cast(), 0)
                .wrapping_add(u64::from(cpu) * 8),
            8,
            page,
        );
    }

    #[inline(always)]
    fn cur_offset(cpu: u32) -> i32 {
        low32(arena_load(
            load64((&raw const PAGE_FRAG_CUR_OFFSET).cast(), 0)
                .wrapping_add(u64::from(cpu) * 4),
            4,
        ))
        .cast_signed()
    }

    #[inline(always)]
    fn set_cur_offset(cpu: u32, offset: i32) {
        arena_store(
            load64((&raw const PAGE_FRAG_CUR_OFFSET).cast(), 0)
                .wrapping_add(u64::from(cpu) * 4),
            4,
            u64::from(offset.cast_unsigned()),
        );
    }

    arena_alloc!();

    #[inline(never)]
    fn arena_list_add(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        zero: &i32,
        cnt: &i32,
        list_head: &mut u64,
        global_head: u64,
        test_val: u64,
        arena_sum: u64,
        mut count: u64,
    ) -> u64 {
        sleepable();
        *list_head = global_head;
        let mut i = i64::from(*zero).cast_unsigned();
        while i < i64::from(*cnt).cast_unsigned() && !may_goto(&mut count) {
            let n = bpf_alloc(24);
            arena_store(test_val, 4, arena_load(test_val, 4).wrapping_add(1));
            arena_store(n.wrapping_add(16), 8, i);
            arena_store(arena_sum, 8, arena_load(arena_sum, 8).wrapping_add(i));
            list_add_head(n, *list_head);
            i += 1;
        }
        0
    }

    #[inline(never)]
    fn arena_list_del(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        nonsleepable: &bool,
        list_head: &u64,
        list_sum: &mut i32,
        arena_sum: u64,
        mut count: u64,
    ) -> u64 {
        sleepable();
        let mut sum: i32 = 0;
        if *nonsleepable {
            bpf_rcu_read_lock();
        }
        arena_store(arena_sum, 8, 0);
        let first = arena_load(*list_head, 8);
        let mut n = first;
        while n != 0 {
            let tmp = arena_load(n, 8);
            if may_goto(&mut count) {
                break;
            }
            let value = arena_load(n.wrapping_add(16), 8);
            sum = sum.wrapping_add(low32(value).cast_signed());
            arena_store(
                arena_sum,
                8,
                arena_load(arena_sum, 8).wrapping_add(value),
            );
            list_del(n);
            bpf_free(n);
            n = tmp;
        }
        *list_sum = sum;
        if *nonsleepable {
            bpf_rcu_read_unlock();
        }
        0
    }

    pending!(arena_list_add, arena_list_del => [LinuxSafe, XDP]);
};

/// `progs/arena_strsearch.c:7` to `:206` with `bpf_arena_strsearch.h`,
/// `arena_strsearch`: a `syscall` program that walks the arena constant
/// `glob_tests` (records of an expected `'1'` or `'0'`, a pattern and a
/// string, closed by a zero byte) under `cond_break`, measuring each string
/// through the global function `bpf_arena_strlen` and matching each record
/// through the global function `glob_match` (the wildcards `?` and `*` with
/// backtracking, the character classes `[...]` with ranges and `!`, and the
/// escape `\`, each loop under `cond_break`), and returns -1 where any
/// record fails and 0 otherwise. `prog_tests/arena_strsearch.c` states
/// `ASSERT_OK_PTR` on `arena_strsearch__open_and_load()`: the kernel loads
/// the program.
const _: () = {
    #[inline(never)]
    fn bpf_arena_strlen(s: u64, mut count: u64) -> i32 {
        let mut sc = s;
        while arena_load(sc, 1) != 0 {
            if may_goto(&mut count) {
                break;
            }
            sc = sc.wrapping_add(1);
        }
        low32(sc.wrapping_sub(s)).cast_signed()
    }

    #[inline(never)]
    fn glob_match(mut pat: u64, mut str: u64, mut count: u64) -> bool {
        let mut back_pat: u64 = 0;
        let mut back_str: u64 = 0;
        loop {
            let c = low8(arena_load(str, 1));
            str = str.wrapping_add(1);
            let mut d = low8(arena_load(pat, 1));
            pat = pat.wrapping_add(1);
            'step: {
                'backtrack: {
                    'literal: {
                        match d {
                            b'?' => {
                                if c == 0 {
                                    return false;
                                }
                                break 'step;
                            }
                            b'*' => {
                                if arena_load(pat, 1) == 0 {
                                    return true;
                                }
                                back_pat = pat;
                                str = str.wrapping_sub(1);
                                back_str = str;
                                break 'step;
                            }
                            b'[' => {
                                let mut matched = false;
                                let inverted =
                                    arena_load(pat, 1) == u64::from(b'!');
                                let mut class =
                                    pat.wrapping_add(u64::from(inverted));
                                let mut a = low8(arena_load(class, 1));
                                class = class.wrapping_add(1);
                                loop {
                                    let mut b = a;
                                    if a == 0 {
                                        break 'literal;
                                    }
                                    if arena_load(class, 1) == u64::from(b'-')
                                        && arena_load(class.wrapping_add(1), 1)
                                            != u64::from(b']')
                                    {
                                        b = low8(arena_load(
                                            class.wrapping_add(1),
                                            1,
                                        ));
                                        if b == 0 {
                                            break 'literal;
                                        }
                                        class = class.wrapping_add(2);
                                    }
                                    matched |= a <= c && c <= b;
                                    if may_goto(&mut count) {
                                        break;
                                    }
                                    a = low8(arena_load(class, 1));
                                    class = class.wrapping_add(1);
                                    if a == b']' {
                                        break;
                                    }
                                }
                                if matched == inverted {
                                    break 'backtrack;
                                }
                                pat = class;
                                break 'step;
                            }
                            b'\\' => {
                                d = low8(arena_load(pat, 1));
                                pat = pat.wrapping_add(1);
                            }
                            _ => {}
                        }
                    }
                    if c == d {
                        if d == 0 {
                            return true;
                        }
                        break 'step;
                    }
                }
                if c == 0 || back_pat == 0 {
                    return false;
                }
                pat = back_pat;
                back_str = back_str.wrapping_add(1);
                str = back_str;
            }
            if may_goto(&mut count) {
                break;
            }
        }
        false
    }

    #[inline(never)]
    fn arena_strsearch(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        glob_tests: u64,
        mut count: u64,
    ) -> u64 {
        sleepable();
        let mut successes: u32 = 0;
        let mut n: u32 = 0;
        let mut p = glob_tests;
        while arena_load(p, 1) != 0 {
            let expected = arena_load(p, 1) & 1 != 0;
            p = p.wrapping_add(1);
            let pat = p;
            if may_goto(&mut count) {
                break;
            }
            p = p.wrapping_add(
                i64::from(bpf_arena_strlen(p, count) + 1).cast_unsigned(),
            );
            let matched = glob_match(pat, p, count);
            successes = successes.wrapping_add(u32::from(matched == expected));
            p = p.wrapping_add(
                i64::from(bpf_arena_strlen(p, count) + 1).cast_unsigned(),
            );
            n = n.wrapping_add(1);
        }
        n = n.wrapping_sub(successes);
        if n != 0 { (-1_i64).cast_unsigned() } else { 0 }
    }

    pending!(arena_strsearch => [LinuxSafe, XDP]);
};

/// `progs/arena_spin_lock.c:7` to `:60` with
/// `libarena/include/bpf_arena_spin_lock.h` and
/// `libarena/include/bpf_atomic.h`, `prog`: a `tc` program that takes the
/// queued spin lock `lock` (`arena_spinlock_t`, the 4-byte `val` with
/// `locked` 0, `pending` 1, `locked_pending` 0 and `tail` 2) through
/// `arena_spin_lock_irqsave` (`bpf_local_irq_save`, `-EOPNOTSUPP` (-95) for a
/// `CONFIG_NR_CPUS` past 1024, `bpf_preempt_disable`, the fast
/// `try_cmpxchg_acquire` of 0 to `_Q_LOCKED_VAL` (1), and the `__weak`
/// global function `arena_spin_lock_slowpath`: the pending bit
/// `_Q_PENDING_VAL` (0x100), the MCS queue of the arena global `qnodes`
/// (`_Q_MAX_CPUS` 1024 by `_Q_MAX_NODES` 4 nodes of 16 bytes, `next` 0,
/// `locked` 8, `count` 12), the tail `(cpu + 1) << 18 | idx << 16`, every
/// wait a loop under `cond_break_label`, `-EBUSY` (-16) past four nodes and
/// `-ETIMEDOUT` (-110) at an expired wait), returning the error and setting
/// `test_skip` to 3 for `-EOPNOTSUPP`; it adds 1 to `counter` short of
/// `limit`, spins `cs_count` empty `bpf_repeat` steps and releases the lock
/// through `arena_spin_unlock_irqrestore`, returning 0. `CONFIG_NR_CPUS`
/// reads as an argument and `CONFIG_X86_64` as `true`, the `__kconfig`
/// values of x86-64. `prog_tests/arena_spin_lock.c` states `ASSERT_OK_PTR`
/// on `arena_spin_lock__open_and_load()`: the kernel loads the program.
const _: () = {
    const CONFIG_X86_64: bool = true;

    static mut QNODES: u64 = 0;

    #[inline(always)]
    fn smp_mb() {
        let val = AtomicU64::new(0);
        val.fetch_add(0, SeqCst);
    }

    #[inline(always)]
    fn smp_rmb() {
        if !CONFIG_X86_64 {
            smp_mb();
        }
    }

    #[inline(always)]
    fn try_cmpxchg(p: u64, pold: &mut u32, new: u32) -> bool {
        let o = *pold;
        let r = low32(polyasm_assert_ebpf_arena_cmpxchg(
            p,
            4,
            u64::from(o),
            u64::from(new),
        ));
        if r != o {
            *pold = r;
        }
        r == o
    }

    #[inline(always)]
    fn qnode(cpu: u32, idx: u32) -> u64 {
        load64((&raw const QNODES).cast(), 0).wrapping_add(
            u64::from(cpu)
                .wrapping_mul(4)
                .wrapping_add(u64::from(idx))
                .wrapping_mul(16),
        )
    }

    #[inline(always)]
    fn xchg_tail(lock: u64, tail: u32, count: &mut u64) -> u32 {
        let mut old = low32(arena_load(lock, 4));
        loop {
            let new = (old & 0xffff) | tail;
            if may_goto(count) {
                let fmt = *b"RUNTIME ERROR: %s unexpected cond_break exit!!!\0";
                bpf_trace_printk(fmt.as_ptr(), 48);
                return old;
            }
            if try_cmpxchg(lock, &mut old, new) {
                break;
            }
        }
        old
    }

    #[inline(always)]
    fn arena_fetch_set_pending_acquire(lock: u64, count: &mut u64) -> u32 {
        let mut old = low32(arena_load(lock, 4));
        loop {
            let new = old | 0x100;
            if may_goto(count) {
                let fmt = *b"RUNTIME ERROR: %s unexpected cond_break exit!!!\0";
                bpf_trace_printk(fmt.as_ptr(), 48);
                return old;
            }
            if try_cmpxchg(lock, &mut old, new) {
                break;
            }
        }
        old
    }

    #[inline(always)]
    fn arena_spin_trylock(lock: u64) -> bool {
        let mut val = low32(arena_load(lock, 4));
        if val != 0 {
            return false;
        }
        try_cmpxchg(lock, &mut val, 1)
    }

    #[inline(never)]
    fn arena_spin_lock_slowpath(
        lock: u64,
        mut val: u32,
        mut count: u64,
    ) -> i32 {
        let mut ret: i32 = -110;
        let node0: u64;
        'release_err: {
            'release_node_err: {
                'release: {
                    'queue: {
                        if val == 0x100 {
                            let mut cnt: i32 = 1;
                            loop {
                                let v = low32(arena_load(lock, 4));
                                let c = cnt;
                                cnt -= 1;
                                if v != 0x100 || c == 0 {
                                    val = v;
                                    break;
                                }
                                if may_goto(&mut count) {
                                    break 'release_err;
                                }
                            }
                        }
                        if val & !0xff != 0 {
                            break 'queue;
                        }
                        val = arena_fetch_set_pending_acquire(lock, &mut count);
                        if val & !0xff != 0 {
                            if val & 0xff00 == 0 {
                                arena_store(lock.wrapping_add(1), 1, 0);
                            }
                            break 'queue;
                        }
                        if val & 0xff != 0 {
                            loop {
                                if arena_load(lock, 1) == 0 {
                                    break;
                                }
                                if may_goto(&mut count) {
                                    break 'release_err;
                                }
                            }
                            smp_rmb();
                        }
                        arena_store(lock, 2, 1);
                        return 0;
                    }
                    let cpu = low32(bpf_get_smp_processor_id());
                    node0 = qnode(cpu, 0);
                    let idx = low32(arena_load(node0.wrapping_add(12), 4));
                    arena_store(
                        node0.wrapping_add(12),
                        4,
                        u64::from(idx.wrapping_add(1)),
                    );
                    let tail = (low32(bpf_get_smp_processor_id())
                        .wrapping_add(1)
                        << 18)
                        | (idx << 16);
                    if idx.cast_signed() >= 4 {
                        ret = -16;
                        break 'release_node_err;
                    }
                    let node = node0.wrapping_add(u64::from(idx) * 16);
                    arena_store(node.wrapping_add(8), 4, 0);
                    arena_store(node, 8, 0);
                    if arena_spin_trylock(lock) {
                        break 'release;
                    }
                    if !CONFIG_X86_64 {
                        smp_mb();
                    }
                    let old = xchg_tail(lock, tail, &mut count);
                    let mut next: u64 = 0;
                    if old & 0xffff_0000 != 0 {
                        let prev = qnode(
                            (old >> 18).wrapping_sub(1),
                            (old & 0x30000) >> 16,
                        );
                        arena_store(prev, 8, node);
                        loop {
                            if arena_load(node.wrapping_add(8), 4) != 0 {
                                break;
                            }
                            if may_goto(&mut count) {
                                break 'release_node_err;
                            }
                        }
                        smp_rmb();
                        next = arena_load(node, 8);
                    }
                    loop {
                        let v = low32(arena_load(lock, 4));
                        if v & 0xffff == 0 {
                            val = v;
                            break;
                        }
                        if may_goto(&mut count) {
                            break 'release_node_err;
                        }
                    }
                    smp_rmb();
                    if val & 0xffff_0000 == tail
                        && try_cmpxchg(lock, &mut val, 1)
                    {
                        break 'release;
                    }
                    arena_store(lock, 1, 1);
                    if next == 0 {
                        loop {
                            let v = arena_load(node, 8);
                            if v != 0 {
                                next = v;
                                break;
                            }
                            if may_goto(&mut count) {
                                break 'release_node_err;
                            }
                        }
                    }
                    arena_store(next.wrapping_add(8), 4, 1);
                }
                arena_store(
                    node0.wrapping_add(12),
                    4,
                    arena_load(node0.wrapping_add(12), 4).wrapping_sub(1),
                );
                return 0;
            }
            arena_store(
                node0.wrapping_add(12),
                4,
                arena_load(node0.wrapping_add(12), 4).wrapping_sub(1),
            );
        }
        ret
    }

    #[inline(always)]
    fn arena_spin_lock(lock: u64, config_nr_cpus: u64, count: u64) -> i32 {
        let mut val: u32 = 0;
        if config_nr_cpus > 1024 {
            return -95;
        }
        bpf_preempt_disable();
        if try_cmpxchg(lock, &mut val, 1) {
            return 0;
        }
        let ret = arena_spin_lock_slowpath(lock, val, count);
        if ret != 0 {
            bpf_preempt_enable();
        }
        ret
    }

    #[inline(never)]
    fn prog(
        _ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        lock: u64,
        config_nr_cpus: u64,
        cs_count: &i32,
        counter: &mut i32,
        limit: &i32,
        test_skip: &mut i32,
        count: u64,
    ) -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        let flags = flags.as_mut_ptr();
        bpf_local_irq_save(flags);
        let ret = arena_spin_lock(lock, config_nr_cpus, count);
        if ret != 0 {
            bpf_local_irq_restore(flags);
        }
        if ret != 0 {
            if ret == -95 {
                *test_skip = 3;
            }
            return i64::from(ret).cast_unsigned();
        }
        if *counter != *limit {
            *counter = counter.wrapping_add(1);
        }
        bpf_for!(_i in 0, *cs_count => {});
        arena_store(lock, 1, 0);
        bpf_preempt_enable();
        bpf_local_irq_restore(flags);
        0
    }

    holds!(prog => [LinuxSafe, XDP]);
};

/// `bpf_stream_printk(stream_id, fmt, args...)` of `bpf_helpers.h`: the
/// format with its terminating zero, a `.rodata` string, handed to
/// `bpf_stream_vprintk` with the address of the frame array `___param`, a
/// local of the arguments, 8 bytes each, and its size in bytes; a call of
/// zero arguments hands the address of the empty local and the size 0.
#[rustc_macro_transparency = "semiopaque"]
macro bpf_stream_printk($stream_id:literal, $fmt:literal $(, $arg:expr)* $(,)?) {{
    let param: [u64; _] = [$($arg),*];
    bpf_stream_vprintk(
        i64::from($stream_id).cast_unsigned(),
        concat!($fmt, "\0").as_ptr(),
        param.as_ptr().cast(),
        u64::from(u32::try_from(param.len() * 8).unwrap_or(u32::MAX)),
    )
}}

/// `arena_stdout(fmt, ...)` of `libarena/include/libarena/common.h`:
/// `bpf_stream_printk(1, fmt, ...)`, the stream `BPF_STDOUT`.
#[rustc_macro_transparency = "semiopaque"]
macro arena_stdout($fmt:literal $(, $arg:expr)* $(,)?) {
    bpf_stream_printk!(1, $fmt $(, $arg)*)
}

/// `arena_stderr(fmt, ...)` of `libarena/include/libarena/common.h`:
/// `bpf_stream_printk(2, fmt, ...)`, the stream `BPF_STDERR`.
#[rustc_macro_transparency = "semiopaque"]
macro arena_stderr($fmt:literal $(, $arg:expr)* $(,)?) {
    bpf_stream_printk!(2, $fmt $(, $arg)*)
}

/// The address of a `.rodata` string of the program, the `%s` argument of a
/// stream format (`__func__`, the `"alloc"` and `"free"` of a message).
#[inline(always)]
fn rodata(string: &'static str) -> u64 {
    address(string.as_ptr())
}

/// `libarena/include/bpf_arena_spin_lock.h` and
/// `libarena/include/bpf_atomic.h` as `libarena/src/*.bpf.c` and
/// `libarena/selftests/*.bpf.c` compile them under `ENABLE_ATOMICS_TESTS`
/// and `__BPF_FEATURE_ADDR_SPACE_CAST` for the default `-mcpu` of `clang`,
/// which leaves `__BPF_FEATURE_LOAD_ACQ_STORE_REL` unset, so
/// `smp_load_acquire` and `smp_store_release` read as plain accesses: the
/// queued spin lock `arena_spinlock_t` (the 4-byte `val` with `locked` 0,
/// `pending` 1, `locked_pending` 0 and `tail` 2) that
/// `progs/arena_spin_lock.c` takes, with the MCS nodes of the arena global
/// `qnodes` of `libarena/src/common.bpf.c` (`_Q_MAX_CPUS` 1024 by
/// `_Q_MAX_NODES` 4 nodes of 16 bytes, `next` 0, `locked` 8, `count` 12),
/// whose arena address the `static` item `QNODES` of the block holds, and
/// `CONFIG_NR_CPUS`, the `__kconfig` value the `static` item
/// `CONFIG_NR_CPUS` of the block holds. `arena_spin_lock` disables
/// preemption (`bpf_preempt_disable`), answers `-EOPNOTSUPP` (-95) for a
/// `CONFIG_NR_CPUS` past 1024 and calls the `__noinline __weak` global
/// function `arena_spin_lock_slowpath` where the fast `try_cmpxchg_acquire`
/// of 0 to `_Q_LOCKED_VAL` (1) finds the lock taken, enabling preemption
/// again at an error; `arena_spin_unlock` stores 0 into `locked` and
/// enables preemption. Every access through an arena pointer reads
/// `arena_read`, `arena_write` and `arena_cmpxchg` of the block that
/// expands the macro.
#[rustc_macro_transparency = "semiopaque"]
macro libarena_spin_lock() {
    const CONFIG_X86_64: bool = true;

    static mut QNODES: u64 = 0;
    static mut CONFIG_NR_CPUS: u64 = 0;

    #[inline(always)]
    fn smp_mb() {
        let val = AtomicU64::new(0);
        val.fetch_add(0, SeqCst);
    }

    #[inline(always)]
    fn smp_rmb() {
        if !CONFIG_X86_64 {
            smp_mb();
        }
    }

    #[inline(always)]
    fn try_cmpxchg(p: u64, pold: &mut u32, new: u32) -> bool {
        let o = *pold;
        let r = low32(arena_cmpxchg(p, 4, u64::from(o), u64::from(new)));
        if r != o {
            *pold = r;
        }
        r == o
    }

    #[inline(always)]
    fn qnode(cpu: u32, idx: u32) -> u64 {
        load64((&raw const QNODES).cast(), 0).wrapping_add(
            u64::from(cpu)
                .wrapping_mul(4)
                .wrapping_add(u64::from(idx))
                .wrapping_mul(16),
        )
    }

    #[inline(always)]
    fn xchg_tail(lock: u64, tail: u32, count: &mut u64) -> u32 {
        let mut old = low32(arena_read(lock, 4));
        loop {
            let new = (old & 0xffff) | tail;
            if may_goto(count) {
                let fmt = *b"RUNTIME ERROR: %s unexpected cond_break exit!!!\0";
                bpf_trace_printk(fmt.as_ptr(), 48);
                return old;
            }
            if try_cmpxchg(lock, &mut old, new) {
                break;
            }
        }
        old
    }

    #[inline(always)]
    fn arena_fetch_set_pending_acquire(lock: u64, count: &mut u64) -> u32 {
        let mut old = low32(arena_read(lock, 4));
        loop {
            let new = old | 0x100;
            if may_goto(count) {
                let fmt = *b"RUNTIME ERROR: %s unexpected cond_break exit!!!\0";
                bpf_trace_printk(fmt.as_ptr(), 48);
                return old;
            }
            if try_cmpxchg(lock, &mut old, new) {
                break;
            }
        }
        old
    }

    #[inline(always)]
    fn arena_spin_trylock(lock: u64) -> bool {
        let mut val = low32(arena_read(lock, 4));
        if val != 0 {
            return false;
        }
        try_cmpxchg(lock, &mut val, 1)
    }

    #[inline(never)]
    fn arena_spin_lock_slowpath(
        lock: u64,
        mut val: u32,
        mut count: u64,
    ) -> i32 {
        global();
        let mut ret: i32 = -110;
        let node0: u64;
        'release_err: {
            'release_node_err: {
                'release: {
                    'queue: {
                        if val == 0x100 {
                            let mut cnt: i32 = 1;
                            loop {
                                let v = low32(arena_read(lock, 4));
                                let c = cnt;
                                cnt -= 1;
                                if v != 0x100 || c == 0 {
                                    val = v;
                                    break;
                                }
                                if may_goto(&mut count) {
                                    break 'release_err;
                                }
                            }
                        }
                        if val & !0xff != 0 {
                            break 'queue;
                        }
                        val = arena_fetch_set_pending_acquire(lock, &mut count);
                        if val & !0xff != 0 {
                            if val & 0xff00 == 0 {
                                arena_write(lock.wrapping_add(1), 1, 0);
                            }
                            break 'queue;
                        }
                        if val & 0xff != 0 {
                            loop {
                                if arena_read(lock, 1) == 0 {
                                    break;
                                }
                                if may_goto(&mut count) {
                                    break 'release_err;
                                }
                            }
                            smp_rmb();
                        }
                        arena_write(lock, 2, 1);
                        return 0;
                    }
                    let cpu = low32(bpf_get_smp_processor_id());
                    node0 = qnode(cpu, 0);
                    let idx = low32(arena_read(node0.wrapping_add(12), 4));
                    arena_write(
                        node0.wrapping_add(12),
                        4,
                        u64::from(idx.wrapping_add(1)),
                    );
                    let tail = (low32(bpf_get_smp_processor_id())
                        .wrapping_add(1)
                        << 18)
                        | (idx << 16);
                    if idx.cast_signed() >= 4 {
                        ret = -16;
                        break 'release_node_err;
                    }
                    let node = node0.wrapping_add(u64::from(idx) * 16);
                    arena_write(node.wrapping_add(8), 4, 0);
                    arena_write(node, 8, 0);
                    if arena_spin_trylock(lock) {
                        break 'release;
                    }
                    if !CONFIG_X86_64 {
                        smp_mb();
                    }
                    let old = xchg_tail(lock, tail, &mut count);
                    let mut next: u64 = 0;
                    if old & 0xffff_0000 != 0 {
                        let prev = qnode(
                            (old >> 18).wrapping_sub(1),
                            (old & 0x30000) >> 16,
                        );
                        arena_write(prev, 8, node);
                        loop {
                            if arena_read(node.wrapping_add(8), 4) != 0 {
                                break;
                            }
                            if may_goto(&mut count) {
                                break 'release_node_err;
                            }
                        }
                        smp_rmb();
                        next = arena_read(node, 8);
                    }
                    loop {
                        let v = low32(arena_read(lock, 4));
                        if v & 0xffff == 0 {
                            val = v;
                            break;
                        }
                        if may_goto(&mut count) {
                            break 'release_node_err;
                        }
                    }
                    smp_rmb();
                    if val & 0xffff_0000 == tail
                        && try_cmpxchg(lock, &mut val, 1)
                    {
                        break 'release;
                    }
                    arena_write(lock, 1, 1);
                    if next == 0 {
                        loop {
                            let v = arena_read(node, 8);
                            if v != 0 {
                                next = v;
                                break;
                            }
                            if may_goto(&mut count) {
                                break 'release_node_err;
                            }
                        }
                    }
                    arena_write(next.wrapping_add(8), 4, 1);
                }
                arena_write(
                    node0.wrapping_add(12),
                    4,
                    arena_read(node0.wrapping_add(12), 4).wrapping_sub(1),
                );
                return 0;
            }
            arena_write(
                node0.wrapping_add(12),
                4,
                arena_read(node0.wrapping_add(12), 4).wrapping_sub(1),
            );
        }
        ret
    }

    #[inline(always)]
    fn arena_spin_lock(lock: u64, count: u64) -> i32 {
        let mut val: u32 = 0;
        if load64((&raw const CONFIG_NR_CPUS).cast(), 0) > 1024 {
            return -95;
        }
        bpf_preempt_disable();
        if try_cmpxchg(lock, &mut val, 1) {
            return 0;
        }
        let ret = arena_spin_lock_slowpath(lock, val, count);
        if ret != 0 {
            bpf_preempt_enable();
        }
        ret
    }

    #[inline(always)]
    fn arena_spin_unlock(lock: u64) {
        arena_write(lock, 1, 0);
        bpf_preempt_enable();
    }
}

/// `libarena/src/buddy.bpf.c` with `libarena/include/libarena/buddy.h`: the
/// buddy allocator over chunks of `BUDDY_CHUNK_BYTES` (1 MiB) that it carves
/// from the arena range it reserves at `BUDDY_VADDR_OFFSET` (1 MiB, the
/// `BUDDY_VADDR_SIZE` of 1 GiB), each chunk a `struct buddy_chunk` (`orders`
/// 0, two orders of 4 bits per byte; `allocated` 32768, one bit per block;
/// `freelists` 40960, 16 indices of 8 bytes; `next` 41088; 41096 bytes) whose
/// free blocks hold a `struct buddy_header` (`prev_index` 0, `next_index` 4)
/// at `BUDDY_HEADER_OFF` (8), under the lock `lock` (8) of `struct buddy`
/// (`first_chunk` 0, `vaddr` 16), taken through `arena_spin_lock`. The
/// `__weak` functions `buddy_alloc_arena_vaddr`, `idx_set_allocated`,
/// `idx_set_order`, `add_leftovers_to_freelist`, `buddy_init`,
/// `buddy_destroy`, `buddy_chunk_alloc`, `buddy_alloc` and `buddy_free` read
/// as global functions, the `static` ones as Rust functions of the block that
/// share the counter of their caller; `asan_poison` and `asan_unpoison` read
/// as the functions of the block that expands the macro, and so do the arena
/// accesses. An error message (`arena_stderr`) prints through
/// `bpf_stream_vprintk` to `BPF_STDERR`.
#[rustc_macro_transparency = "semiopaque"]
macro libarena_buddy() {
    const PAGE_SIZE: u64 = 4096;
    const BUDDY_MIN_ALLOC_SHIFT: u64 = 4;
    const BUDDY_MIN_ALLOC_BYTES: u64 = 1 << BUDDY_MIN_ALLOC_SHIFT;
    const BUDDY_CHUNK_NUM_ORDERS: u64 = 1 << 4;
    const BUDDY_CHUNK_BYTES: u64 =
        BUDDY_MIN_ALLOC_BYTES << BUDDY_CHUNK_NUM_ORDERS;
    const BUDDY_HEADER_OFF: u64 = 8;
    const BUDDY_CHUNK_ITEMS: u64 = 1 << BUDDY_CHUNK_NUM_ORDERS;
    const BUDDY_CHUNK_OFFSET_MASK: u64 = BUDDY_CHUNK_BYTES - 1;
    const BUDDY_VADDR_OFFSET: u64 = BUDDY_CHUNK_BYTES;
    const BUDDY_VADDR_SIZE: u64 = BUDDY_CHUNK_BYTES << 10;
    const BUDDY_POISONED: i8 = 0xef_u8.cast_signed();
    const BUDDY_CHUNK_PAGES: u64 = BUDDY_CHUNK_BYTES / PAGE_SIZE;

    #[inline(always)]
    fn buddy_lock(buddy: u64, count: u64) -> i32 {
        arena_spin_lock(buddy.wrapping_add(8), count)
    }

    #[inline(always)]
    fn buddy_unlock(buddy: u64) {
        arena_spin_unlock(buddy.wrapping_add(8));
    }

    fn buddy_reserve_arena_vaddr(buddy: u64) -> i32 {
        arena_write(buddy.wrapping_add(16), 8, 0);
        low32(bpf_arena_reserve_pages(
            &raw const ARENA,
            BUDDY_VADDR_OFFSET,
            u64::from(low32(BUDDY_VADDR_SIZE / PAGE_SIZE)),
        ))
        .cast_signed()
    }

    fn buddy_unreserve_arena_vaddr(buddy: u64) {
        let vaddr = arena_read(buddy.wrapping_add(16), 8);
        bpf_arena_free_pages(
            &raw const ARENA,
            BUDDY_VADDR_OFFSET.wrapping_add(vaddr),
            u64::from(low32(BUDDY_VADDR_SIZE.wrapping_sub(vaddr) / PAGE_SIZE)),
        );
        arena_write(buddy.wrapping_add(16), 8, 0);
    }

    #[inline(never)]
    fn buddy_alloc_arena_vaddr(
        buddy: u64,
        vaddrp: *mut u64,
        mut count: u64,
    ) -> i32 {
        global();
        if buddy == 0 || vaddrp.is_null() {
            return -22;
        }
        let mut vaddr;
        let mut old;
        loop {
            vaddr = arena_read(buddy.wrapping_add(16), 8);
            let new = vaddr.wrapping_add(BUDDY_CHUNK_BYTES);
            if new > BUDDY_VADDR_SIZE {
                return -22;
            }
            old = arena_cmpxchg(buddy.wrapping_add(16), 8, vaddr, new);
            if old == vaddr || may_goto(&mut count) {
                break;
            }
        }
        if old != vaddr {
            return -22;
        }
        store64(vaddrp.cast(), 0, BUDDY_VADDR_OFFSET.wrapping_add(vaddr));
        0
    }

    #[inline(always)]
    fn arena_next_pow2(n: u64) -> u64 {
        let mut n = n.wrapping_sub(1);
        n |= n >> 1;
        n |= n >> 2;
        n |= n >> 4;
        n |= n >> 8;
        n |= n >> 16;
        n |= n >> 32;
        n.wrapping_add(1)
    }

    #[inline(never)]
    fn idx_set_allocated(chunk: u64, idx: u64, allocated: bool) -> i32 {
        global();
        if idx >= BUDDY_CHUNK_ITEMS {
            arena_stderr!(
                "setting state of invalid idx (%ld, max %d)\n",
                idx,
                BUDDY_CHUNK_ITEMS,
            );
            return -22;
        }
        let byte = chunk.wrapping_add(32768).wrapping_add(idx / 8);
        let already_allocated = arena_read(byte, 1) & (1 << (idx % 8)) != 0;
        if already_allocated == allocated {
            arena_stderr!(
                "Double %s of idx %ld for chunk %p",
                rodata(if allocated { "alloc\0" } else { "free\0" }),
                idx,
                chunk,
            );
            return -22;
        }
        if allocated {
            arena_write(byte, 1, arena_read(byte, 1) | (1 << (idx % 8)));
        } else {
            arena_write(byte, 1, arena_read(byte, 1) & !(1 << (idx % 8)));
        }
        0
    }

    fn idx_is_allocated(chunk: u64, idx: u64, allocated: &mut bool) -> i32 {
        if idx >= BUDDY_CHUNK_ITEMS {
            arena_stderr!(
                "getting state of invalid idx (%llu, max %d)\n",
                idx,
                BUDDY_CHUNK_ITEMS,
            );
            return -22;
        }
        *allocated =
            arena_read(chunk.wrapping_add(32768).wrapping_add(idx / 8), 1)
                & (1 << (idx % 8))
                != 0;
        0
    }

    #[inline(never)]
    fn idx_set_order(chunk: u64, idx: u64, order: u8) -> i32 {
        global();
        if u64::from(order) >= BUDDY_CHUNK_NUM_ORDERS {
            arena_stderr!("setting invalid order %u\n", u64::from(order));
            return -22;
        }
        if idx >= BUDDY_CHUNK_ITEMS {
            arena_stderr!(
                "setting order of invalid idx (%d, max %d)\n",
                idx,
                BUDDY_CHUNK_ITEMS,
            );
            return -22;
        }
        let byte = chunk.wrapping_add(idx / 2);
        let prev_order = low8(arena_read(byte, 1));
        let order = if idx & 0x1 != 0 {
            (order & 0xf) | (prev_order & 0xf0)
        } else {
            (order << 4) | (prev_order & 0xf)
        };
        arena_write(byte, 1, u64::from(order));
        0
    }

    fn idx_get_order(chunk: u64, idx: u64) -> u8 {
        if idx >= BUDDY_CHUNK_ITEMS {
            arena_stderr!("getting order of invalid idx %u\n", idx);
            return low8(BUDDY_CHUNK_NUM_ORDERS);
        }
        let result = low8(arena_read(chunk.wrapping_add(idx / 2), 1));
        if idx & 0x1 != 0 {
            result & 0xf
        } else {
            result >> 4
        }
    }

    fn idx_to_addr(chunk: u64, idx: u64) -> u64 {
        if idx >= BUDDY_CHUNK_ITEMS {
            arena_stderr!("translating invalid idx %u\n", idx);
            return 0;
        }
        chunk.wrapping_add(idx.wrapping_mul(BUDDY_MIN_ALLOC_BYTES))
    }

    fn idx_to_header(chunk: u64, idx: u64) -> u64 {
        let mut allocated = false;
        if idx_is_allocated(chunk, idx, &mut allocated) != 0 {
            arena_stderr!("accessing invalid idx 0x%lx\n", idx);
            return 0;
        }
        if allocated {
            arena_stderr!("accessing allocated idx 0x%lx as header\n", idx);
            return 0;
        }
        let address = idx_to_addr(chunk, idx);
        if address == 0 {
            return 0;
        }
        address.wrapping_add(BUDDY_HEADER_OFF)
    }

    fn header_add_freelist(chunk: u64, header: u64, idx: u64, order: u8) {
        let freelist = chunk
            .wrapping_add(40960)
            .wrapping_add(u64::from(order).wrapping_mul(8));
        idx_set_order(chunk, idx, order);
        let next_index = low32(arena_read(freelist, 8));
        arena_write(header.wrapping_add(4), 4, u64::from(next_index));
        arena_write(header, 4, BUDDY_CHUNK_ITEMS);
        if u64::from(next_index) != BUDDY_CHUNK_ITEMS {
            let tmp_header = idx_to_header(chunk, u64::from(next_index));
            arena_write(tmp_header, 4, idx);
        }
        arena_write(freelist, 8, idx);
    }

    fn header_remove_freelist(chunk: u64, header: u64, order: u8) {
        let freelist = chunk
            .wrapping_add(40960)
            .wrapping_add(u64::from(order).wrapping_mul(8));
        let prev_index = low32(arena_read(header, 4));
        if u64::from(prev_index) != BUDDY_CHUNK_ITEMS {
            let tmp_header = idx_to_header(chunk, u64::from(prev_index));
            arena_write(
                tmp_header.wrapping_add(4),
                4,
                arena_read(header.wrapping_add(4), 4),
            );
        }
        let next_index = low32(arena_read(header.wrapping_add(4), 4));
        if u64::from(next_index) != BUDDY_CHUNK_ITEMS {
            let tmp_header = idx_to_header(chunk, u64::from(next_index));
            arena_write(tmp_header, 4, arena_read(header, 4));
        }
        if idx_to_header(chunk, arena_read(freelist, 8)) == header {
            arena_write(freelist, 8, arena_read(header.wrapping_add(4), 4));
        }
        arena_write(header, 4, BUDDY_CHUNK_ITEMS);
        arena_write(header.wrapping_add(4), 4, BUDDY_CHUNK_ITEMS);
    }

    fn size_to_order(size: u64) -> u64 {
        if size == 0 || size > (1 << 32) {
            arena_stderr!("illegal size request %lu\n", size);
            return 64;
        }
        let order = i64::from(arena_fls(arena_next_pow2(size)).wrapping_sub(1))
            .cast_unsigned();
        if order < BUDDY_MIN_ALLOC_SHIFT {
            return 0;
        }
        order.wrapping_sub(BUDDY_MIN_ALLOC_SHIFT)
    }

    #[inline(never)]
    fn add_leftovers_to_freelist(
        chunk: u64,
        cur_idx: u32,
        min_order: u64,
        max_order: u64,
        mut count: u64,
    ) -> i32 {
        global();
        let mut ord = min_order;
        while ord < max_order && !may_goto(&mut count) {
            let idx = cur_idx
                .wrapping_add(1_i32.wrapping_shl(low32(ord)).cast_unsigned());
            let header = idx_to_header(chunk, u64::from(idx));
            if header == 0 {
                arena_stderr!("idx %u has no header", u64::from(idx));
                return -22;
            }
            asan_unpoison(header, 8, count);
            header_add_freelist(chunk, header, u64::from(idx), low8(ord));
            ord = ord.wrapping_add(1);
        }
        0
    }

    fn buddy_chunk_get(buddy: u64, count: &mut u64) -> u64 {
        let mut vaddr: u64 = 0;
        let ret = buddy_alloc_arena_vaddr(buddy, &raw mut vaddr, *count);
        if ret != 0 {
            return 0;
        }
        if vaddr % BUDDY_CHUNK_BYTES != 0 {
            return 0;
        }
        bpf_arena_free_pages(
            &raw const ARENA,
            vaddr,
            u64::from(low32(BUDDY_CHUNK_PAGES)),
        );
        let chunk = bpf_arena_alloc_pages(
            &raw const ARENA,
            vaddr,
            u64::from(low32(BUDDY_CHUNK_PAGES)),
            (-1_i64).cast_unsigned(),
            0,
        );
        if chunk == 0 {
            arena_stderr!("[ALLOC FAILED]");
            return 0;
        }
        if buddy_lock(buddy, *count) != 0 {
            bpf_arena_free_pages(
                &raw const ARENA,
                vaddr,
                u64::from(low32(BUDDY_CHUNK_PAGES)),
            );
            return 0;
        }
        asan_poison(
            chunk,
            BUDDY_POISONED,
            BUDDY_CHUNK_PAGES * PAGE_SIZE,
            *count,
        );
        asan_unpoison(chunk, 41096, *count);
        let mut ord = u64::from(zero());
        while ord < BUDDY_CHUNK_NUM_ORDERS && !may_goto(count) {
            arena_write(
                chunk.wrapping_add(40960).wrapping_add(ord.wrapping_mul(8)),
                8,
                BUDDY_CHUNK_ITEMS,
            );
            ord = ord.wrapping_add(1);
        }
        let mut max_order = BUDDY_CHUNK_NUM_ORDERS;
        let mut left: u64 = 41096;
        let mut idx: u32 = 0;
        while left != 0 && !may_goto(count) {
            let power2 = arena_fls(left).wrapping_sub(1);
            if i64::from(power2) >= BUDDY_CHUNK_NUM_ORDERS.cast_signed() {
                arena_stderr!(
                    "buddy chunk metadata require allocation of order %d\n",
                    i64::from(power2).cast_unsigned(),
                );
                arena_stderr!(
                    "chunk has size of 0x%lx bytes (left %lx bytes)\n",
                    41096,
                    left,
                );
                buddy_unlock(buddy);
                return 0;
            }
            let large =
                i64::from(power2) >= BUDDY_MIN_ALLOC_SHIFT.cast_signed();
            left = left.wrapping_sub(if large { 1 << power2 } else { left });
            let order = if large {
                i64::from(power2)
                    .wrapping_sub(BUDDY_MIN_ALLOC_SHIFT.cast_signed())
                    .cast_unsigned()
            } else {
                0
            };
            if idx_set_allocated(chunk, u64::from(idx), true) != 0 {
                buddy_unlock(buddy);
                return 0;
            }
            let min_order = if left != 0 {
                order.wrapping_add(1)
            } else {
                order
            };
            if add_leftovers_to_freelist(
                chunk, idx, min_order, max_order, *count,
            ) != 0
            {
                buddy_unlock(buddy);
                return 0;
            }
            idx = idx
                .wrapping_add(1_i32.wrapping_shl(low32(order)).cast_unsigned());
            max_order = order;
        }
        buddy_unlock(buddy);
        chunk
    }

    #[inline(never)]
    fn buddy_init(buddy: u64, mut count: u64) -> i32 {
        global();
        if !asan_ready() {
            return -22;
        }
        let ret = buddy_reserve_arena_vaddr(buddy);
        if ret != 0 {
            return ret;
        }
        let chunk = buddy_chunk_get(buddy, &mut count);
        if buddy_lock(buddy, count) != 0 {
            bpf_arena_free_pages(
                &raw const ARENA,
                chunk,
                u64::from(low32(BUDDY_CHUNK_PAGES)),
            );
            return -22;
        }
        if chunk != 0 {
            arena_write(chunk.wrapping_add(41088), 8, arena_read(buddy, 8));
        }
        arena_write(buddy, 8, chunk);
        buddy_unlock(buddy);
        if chunk != 0 { 0 } else { -12 }
    }

    #[inline(never)]
    fn buddy_destroy(buddy: u64, mut count: u64) -> i32 {
        global();
        if buddy == 0 {
            return -22;
        }
        let mut chunk = arena_read(buddy, 8);
        while chunk != 0 && !may_goto(&mut count) {
            let next = arena_read(chunk.wrapping_add(41088), 8);
            asan_poison(
                chunk,
                BUDDY_POISONED,
                BUDDY_CHUNK_PAGES * PAGE_SIZE,
                count,
            );
            bpf_arena_free_pages(
                &raw const ARENA,
                chunk,
                u64::from(low32(BUDDY_CHUNK_PAGES)),
            );
            chunk = next;
        }
        buddy_unreserve_arena_vaddr(buddy);
        arena_write(buddy, 8, 0);
        0
    }

    #[inline(never)]
    fn buddy_chunk_alloc(chunk: u64, order_req: i32, mut count: u64) -> u64 {
        global();
        let freelist = |order: u64| {
            chunk
                .wrapping_add(40960)
                .wrapping_add(order.wrapping_mul(8))
        };
        let mut order = i64::from(order_req).cast_unsigned();
        while order < BUDDY_CHUNK_NUM_ORDERS && !may_goto(&mut count) {
            if arena_read(freelist(order), 8) != BUDDY_CHUNK_ITEMS {
                break;
            }
            order = order.wrapping_add(1);
        }
        if order >= BUDDY_CHUNK_NUM_ORDERS {
            return 0;
        }
        let retidx = low32(arena_read(freelist(order), 8));
        let header = idx_to_header(chunk, u64::from(retidx));
        if header == 0 {
            return 0;
        }
        let next_index = low32(arena_read(header.wrapping_add(4), 4));
        arena_write(freelist(order), 8, u64::from(next_index));
        if u64::from(next_index) != BUDDY_CHUNK_ITEMS {
            let next_header = idx_to_header(chunk, u64::from(next_index));
            arena_write(next_header, 4, BUDDY_CHUNK_ITEMS);
        }
        arena_write(header, 4, BUDDY_CHUNK_ITEMS);
        arena_write(header.wrapping_add(4), 4, BUDDY_CHUNK_ITEMS);
        let order_req_u8 = low8(i64::from(order_req).cast_unsigned());
        if idx_set_order(chunk, u64::from(retidx), order_req_u8) != 0 {
            return 0;
        }
        if idx_set_allocated(chunk, u64::from(retidx), true) != 0 {
            return 0;
        }
        let address = idx_to_addr(chunk, u64::from(retidx));
        if address == 0 {
            return 0;
        }
        let mut i = i64::from(order_req).cast_unsigned();
        while i < order && !may_goto(&mut count) {
            let idx = retidx
                .wrapping_add(1_i32.wrapping_shl(low32(i)).cast_unsigned());
            let header = idx_to_header(chunk, u64::from(idx));
            asan_unpoison(header, 8, count);
            if idx_set_order(chunk, u64::from(idx), low8(i)) != 0 {
                return 0;
            }
            let tmpidx = low32(arena_read(freelist(i), 8));
            arena_write(header, 4, BUDDY_CHUNK_ITEMS);
            arena_write(header.wrapping_add(4), 4, u64::from(tmpidx));
            if u64::from(tmpidx) != BUDDY_CHUNK_ITEMS {
                let tmp_header = idx_to_header(chunk, u64::from(tmpidx));
                arena_write(tmp_header, 4, u64::from(idx));
            }
            arena_write(freelist(i), 8, u64::from(idx));
            i = i.wrapping_add(1);
        }
        address
    }

    fn buddy_alloc_from_existing_chunks(
        buddy: u64,
        order: i32,
        count: &mut u64,
    ) -> u64 {
        let mut chunk = arena_read(buddy, 8);
        while chunk != 0 && !may_goto(count) {
            let address = buddy_chunk_alloc(chunk, order, *count);
            if address != 0 {
                return address;
            }
            chunk = arena_read(chunk.wrapping_add(41088), 8);
        }
        0
    }

    fn buddy_alloc_from_new_chunk(
        buddy: u64,
        chunk: u64,
        order: i32,
        count: &mut u64,
    ) -> u64 {
        if buddy_lock(buddy, *count) != 0 {
            return 0;
        }
        arena_write(chunk.wrapping_add(41088), 8, arena_read(buddy, 8));
        arena_write(buddy, 8, chunk);
        let address = buddy_chunk_alloc(arena_read(buddy, 8), order, *count);
        buddy_unlock(buddy);
        address
    }

    #[inline(never)]
    fn buddy_alloc(buddy: u64, size: u64, mut count: u64) -> u64 {
        global();
        if buddy == 0 {
            return 0;
        }
        let order = low32(size_to_order(size)).cast_signed();
        if i64::from(order) >= BUDDY_CHUNK_NUM_ORDERS.cast_signed() || order < 0
        {
            arena_stderr!(
                "invalid order %d (sz %lu)\n",
                i64::from(order).cast_unsigned(),
                size,
            );
            return 0;
        }
        if buddy_lock(buddy, count) != 0 {
            return 0;
        }
        let mut address =
            buddy_alloc_from_existing_chunks(buddy, order, &mut count);
        buddy_unlock(buddy);
        if address == 0 {
            let chunk = buddy_chunk_get(buddy, &mut count);
            if chunk != 0 {
                address =
                    buddy_alloc_from_new_chunk(buddy, chunk, order, &mut count);
            }
        }
        if address == 0 {
            return 0;
        }
        if size < BUDDY_HEADER_OFF + 8 {
            asan_poison(
                address.wrapping_add(BUDDY_HEADER_OFF),
                BUDDY_POISONED,
                8,
                count,
            );
        }
        asan_unpoison(address, size, count);
        address
    }

    #[inline(always)]
    fn buddy_free_unlocked(buddy: u64, addr: u64, count: &mut u64) -> i32 {
        if buddy == 0 {
            return -22;
        }
        if addr & (BUDDY_MIN_ALLOC_BYTES - 1) != 0 {
            arena_stderr!("Freeing unaligned address %llx\n", addr);
            return -22;
        }
        let chunk = addr & !BUDDY_CHUNK_OFFSET_MASK;
        let mut idx = (addr & BUDDY_CHUNK_OFFSET_MASK) / BUDDY_MIN_ALLOC_BYTES;
        let ret = idx_set_allocated(chunk, idx, false);
        if ret != 0 {
            return ret;
        }
        let mut allocated = false;
        let mut order = idx_get_order(chunk, idx);
        let header = idx_to_header(chunk, idx);
        asan_poison(
            addr,
            BUDDY_POISONED,
            i64::from(16_i32.wrapping_shl(u32::from(order))).cast_unsigned(),
            *count,
        );
        asan_unpoison(header, 8, *count);
        while u64::from(order) < BUDDY_CHUNK_NUM_ORDERS && !may_goto(count) {
            let mut buddy_idx = idx ^ (1 << order);
            idx_is_allocated(chunk, buddy_idx, &mut allocated);
            if allocated {
                break;
            }
            if idx_get_order(chunk, buddy_idx) != order {
                break;
            }
            let buddy_header = idx_to_header(chunk, buddy_idx);
            header_remove_freelist(chunk, buddy_header, order);
            if buddy_idx < idx {
                let tmp_idx = idx;
                idx = buddy_idx;
                buddy_idx = tmp_idx;
            }
            idx_set_order(chunk, buddy_idx, order);
            let buddy_header = idx_to_header(chunk, buddy_idx);
            asan_poison(buddy_header, BUDDY_POISONED, 8, *count);
            order = order.wrapping_add(1);
        }
        idx_set_order(chunk, idx, order);
        let header = idx_to_header(chunk, idx);
        header_add_freelist(chunk, header, idx, order);
        0
    }

    #[inline(never)]
    fn buddy_free(buddy: u64, addr: u64, mut count: u64) -> i32 {
        global();
        if buddy == 0 {
            return -22;
        }
        if addr == 0 {
            return 0;
        }
        let ret = buddy_lock(buddy, count);
        if ret != 0 {
            return ret;
        }
        let ret = buddy_free_unlocked(buddy, addr, &mut count);
        buddy_unlock(buddy);
        ret
    }
}

/// `libarena/src/common.bpf.c` with `libarena/include/libarena/common.h`:
/// the arena map `arena` (`ARENA_PAGES`, `1 << 21` pages of 4096 bytes from
/// `map_extra` `1 << 44`), a `static` item of the block handed through
/// `&raw const`; the arena global `buddy` (`struct buddy`, 24 bytes) and the
/// `.bss` global `zero` (`volatile u32`), which global functions reach with no
/// parameter, `static` items of the block holding the arena address of
/// `buddy` and the value of `zero`; the global function `arena_fls`, `64 -
/// __builtin_clzll(word)` for a nonzero `word` and 0 for 0; the `__weak`
/// global functions `arena_malloc` and `arena_free` over `buddy_alloc` and
/// `buddy_free`; and the four `syscall` programs: `arena_get_info`, which
/// stores `arena_base(&arena)` (`user_vm_start`, an argument of the body)
/// into `arena_base` (0) of its `struct arena_get_info_args` context,
/// `arena_alloc_reserve`, which reserves `nr_pages` (0) of its `struct
/// arena_alloc_reserve_args` context from the arena start
/// (`bpf_arena_reserve_pages(&arena, NULL, args->nr_pages)`),
/// `arena_buddy_reset`, which destroys and initializes `buddy`, and
/// `arena_buddy_destroy`.
#[rustc_macro_transparency = "semiopaque"]
macro libarena_common() {
    static ARENA: BpfMap = BpfMap::new(
        BPF_MAP_TYPE_ARENA,
        0,
        0,
        1 << 20,
        BPF_F_MMAPABLE,
    )
    .extra(1 << 44);
    static mut BUDDY: u64 = 0;
    static mut ZERO: u32 = 0;

    #[inline(always)]
    fn buddy() -> u64 {
        load64((&raw const BUDDY).cast(), 0)
    }

    #[inline(always)]
    fn zero() -> u32 {
        low32(load32((&raw const ZERO).cast(), 0))
    }

    #[inline(never)]
    fn arena_fls(word: u64) -> i32 {
        global();
        if word == 0 {
            return 0;
        }
        64_i32.wrapping_sub(word.leading_zeros().cast_signed())
    }

    #[inline(never)]
    fn arena_malloc(size: u64, count: u64) -> u64 {
        global();
        buddy_alloc(buddy(), size, count)
    }

    #[inline(never)]
    fn arena_free(ptr: u64, count: u64) {
        global();
        buddy_free(buddy(), ptr, count);
    }

    #[inline(never)]
    fn arena_get_info(args: &mut Syscall<BPF_PROG_TYPE_SYSCALL>, user_vm_start: u64) -> u64 {
        sleepable();
        store64(ptr::from_mut(args).cast::<u8>(), 0, user_vm_start);
        0
    }

    #[inline(never)]
    fn arena_alloc_reserve(args: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        i64::from(low32(bpf_arena_reserve_pages(
            &raw const ARENA,
            0,
            u64::from(low32(load64(ptr::from_ref(args).cast::<u8>(), 0))),
        )).cast_signed())
        .cast_unsigned()
    }

    #[inline(never)]
    fn arena_buddy_reset(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        buddy_destroy(buddy(), count);
        i64::from(buddy_init(buddy(), count)).cast_unsigned()
    }

    #[inline(never)]
    fn arena_buddy_destroy(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        i64::from(buddy_destroy(buddy(), count)).cast_unsigned()
    }

    holds!(arena_get_info => [LinuxSafe, XDP]);
    holds!(arena_alloc_reserve => [LinuxSafe, XDP]);
    holds!(arena_buddy_reset, arena_buddy_destroy => [LinuxSafe, XDP]);
}

/// `libarena/src/bitmap.bpf.c` with `libarena/include/libarena/bitmap.h`:
/// the arena bitmap `struct arena_bitmap` (`bits`, words of 64 bits) that
/// the `__weak` global functions allocate from `arena_malloc` (`bmp_alloc`,
/// `BITS_TO_LONG_LONGS(bits)` words, null for a count of bits off a
/// multiple of 64), free (`bmp_free`), set and clear bit by bit, plainly
/// (`__bmp_set_bit`, `__bmp_clear_bit`) or through a `cmpxchg` of the word
/// repeated under `can_loop` (`bmp_test_and_clear_bit`,
/// `bmp_test_and_set_bit`, `bmp_clear_bit`, `bmp_set_bit`), read
/// (`bmp_test_bit`) and walk word by word under `can_loop` from the
/// `volatile` index `i = zero` (`bmp_clear`, `bmp_and`, `bmp_or`,
/// `bmp_empty`, `bmp_copy`, `bmp_subset`, `bmp_intersects`), the last word
/// masked by the `__always_inline` `bmp_last_word_mask`.
#[rustc_macro_transparency = "semiopaque"]
macro libarena_bitmap() {
    #[inline(always)]
    fn bits_to_long_longs(nr: u64) -> u64 {
        nr.wrapping_add(64 - 1) / 64
    }

    #[inline(never)]
    fn bmp_alloc(bits: u64, count: u64) -> u64 {
        global();
        let size = bits_to_long_longs(bits).wrapping_mul(8);
        if bits % 64 != 0 {
            return 0;
        }
        let bmp = arena_malloc(size, count);
        if bmp == 0 {
            return 0;
        }
        bmp_clear(bits, bmp, count);
        bmp
    }

    #[inline(never)]
    fn bmp_free(bmp: u64, count: u64) {
        global();
        arena_free(bmp, count);
    }

    #[inline(never)]
    fn __bmp_set_bit(bit: u32, bmp: u64) {
        global();
        let word = bmp.wrapping_add(u64::from(bit / 64).wrapping_mul(8));
        arena_write(word, 8, arena_read(word, 8) | (1_u64 << (bit % 64)));
    }

    #[inline(never)]
    fn __bmp_clear_bit(bit: u32, bmp: u64) {
        global();
        let word = bmp.wrapping_add(u64::from(bit / 64).wrapping_mul(8));
        arena_write(word, 8, arena_read(word, 8) & !(1_u64 << (bit % 64)));
    }

    #[inline(never)]
    fn bmp_test_bit(bit: u32, bmp: u64) -> bool {
        global();
        let word = bmp.wrapping_add(u64::from(bit / 64).wrapping_mul(8));
        arena_read(word, 8) & (1_u64 << (bit % 64)) != 0
    }

    #[inline(never)]
    fn bmp_test_and_clear_bit(bit: u32, bmp: u64, mut count: u64) -> bool {
        global();
        let val = 1_u64 << (bit % 64);
        let idx = bit / 64;
        let word = bmp.wrapping_add(u64::from(idx).wrapping_mul(8));
        loop {
            let old = arena_read(word, 8);
            if old & val == 0 {
                return false;
            }
            let new = old & !val;
            let actual = arena_cmpxchg(word, 8, old, new);
            if actual == old {
                return true;
            }
            if may_goto(&mut count) {
                break;
            }
        }
        false
    }

    #[inline(never)]
    fn bmp_test_and_set_bit(bit: u32, bmp: u64, mut count: u64) -> bool {
        global();
        let val = 1_u64 << (bit % 64);
        let idx = bit / 64;
        let word = bmp.wrapping_add(u64::from(idx).wrapping_mul(8));
        loop {
            let old = arena_read(word, 8);
            if old & val != 0 {
                return true;
            }
            let new = old | val;
            let actual = arena_cmpxchg(word, 8, old, new);
            if actual == old {
                return false;
            }
            if may_goto(&mut count) {
                break;
            }
        }
        false
    }

    #[inline(never)]
    fn bmp_clear_bit(bit: u32, bmp: u64, mut count: u64) {
        global();
        let val = 1_u64 << (bit % 64);
        let idx = bit / 64;
        let word = bmp.wrapping_add(u64::from(idx).wrapping_mul(8));
        loop {
            let old = arena_read(word, 8);
            let new = old & !val;
            let actual = arena_cmpxchg(word, 8, old, new);
            if actual == old || may_goto(&mut count) {
                break;
            }
        }
    }

    #[inline(never)]
    fn bmp_set_bit(bit: u32, bmp: u64, mut count: u64) {
        global();
        let val = 1_u64 << (bit % 64);
        let idx = bit / 64;
        let word = bmp.wrapping_add(u64::from(idx).wrapping_mul(8));
        loop {
            let old = arena_read(word, 8);
            let new = old | val;
            let actual = arena_cmpxchg(word, 8, old, new);
            if actual == old || may_goto(&mut count) {
                break;
            }
        }
    }

    #[inline(never)]
    fn bmp_clear(bits: u64, bmp: u64, mut count: u64) {
        global();
        let nwords = bits_to_long_longs(bits);
        let mut i = zero();
        while u64::from(i) < nwords && !may_goto(&mut count) {
            arena_write(bmp.wrapping_add(u64::from(i).wrapping_mul(8)), 8, 0);
            i = i.wrapping_add(1);
        }
    }

    #[inline(always)]
    fn bmp_last_word_mask(bits: u64) -> u64 {
        let rem = low32(bits % 64);
        if rem != 0 {
            (1_u64 << rem).wrapping_sub(1)
        } else {
            !0
        }
    }

    #[inline(never)]
    fn bmp_and(bits: u64, dst: u64, src1: u64, src2: u64, mut count: u64) {
        global();
        let nwords = bits_to_long_longs(bits);
        let mut i = zero();
        while u64::from(i) < nwords && !may_goto(&mut count) {
            let off = u64::from(i).wrapping_mul(8);
            arena_write(
                dst.wrapping_add(off),
                8,
                arena_read(src1.wrapping_add(off), 8)
                    & arena_read(src2.wrapping_add(off), 8),
            );
            i = i.wrapping_add(1);
        }
        if nwords != 0 && bits % 64 != 0 {
            let last = dst.wrapping_add(nwords.wrapping_sub(1).wrapping_mul(8));
            arena_write(
                last,
                8,
                arena_read(last, 8) & bmp_last_word_mask(bits),
            );
        }
    }

    #[inline(never)]
    fn bmp_or(bits: u64, dst: u64, src1: u64, src2: u64, mut count: u64) {
        global();
        let nwords = bits_to_long_longs(bits);
        let mut i = zero();
        while u64::from(i) < nwords && !may_goto(&mut count) {
            let off = u64::from(i).wrapping_mul(8);
            arena_write(
                dst.wrapping_add(off),
                8,
                arena_read(src1.wrapping_add(off), 8)
                    | arena_read(src2.wrapping_add(off), 8),
            );
            i = i.wrapping_add(1);
        }
        if nwords != 0 && bits % 64 != 0 {
            let last = dst.wrapping_add(nwords.wrapping_sub(1).wrapping_mul(8));
            arena_write(
                last,
                8,
                arena_read(last, 8) & bmp_last_word_mask(bits),
            );
        }
    }

    #[inline(never)]
    fn bmp_empty(bits: u64, bmp: u64, mut count: u64) -> bool {
        global();
        let nwords = bits_to_long_longs(bits);
        let mut i = zero();
        while u64::from(i) < nwords && !may_goto(&mut count) {
            let mask = if u64::from(i) == nwords.wrapping_sub(1) {
                bmp_last_word_mask(bits)
            } else {
                !0
            };
            if arena_read(bmp.wrapping_add(u64::from(i).wrapping_mul(8)), 8)
                & mask
                != 0
            {
                return false;
            }
            i = i.wrapping_add(1);
        }
        true
    }

    #[inline(never)]
    fn bmp_copy(bits: u64, dst: u64, src: u64, mut count: u64) {
        global();
        let nwords = bits_to_long_longs(bits);
        let mut i = zero();
        while u64::from(i) < nwords && !may_goto(&mut count) {
            let off = u64::from(i).wrapping_mul(8);
            arena_write(
                dst.wrapping_add(off),
                8,
                arena_read(src.wrapping_add(off), 8),
            );
            i = i.wrapping_add(1);
        }
        if nwords != 0 && bits % 64 != 0 {
            let last = dst.wrapping_add(nwords.wrapping_sub(1).wrapping_mul(8));
            arena_write(
                last,
                8,
                arena_read(last, 8) & bmp_last_word_mask(bits),
            );
        }
    }

    #[inline(never)]
    fn bmp_subset(bits: u64, big: u64, small: u64, mut count: u64) -> bool {
        global();
        let nwords = bits_to_long_longs(bits);
        let mut i = zero();
        while u64::from(i) < nwords && !may_goto(&mut count) {
            let mask = if u64::from(i) == nwords.wrapping_sub(1) {
                bmp_last_word_mask(bits)
            } else {
                !0
            };
            let off = u64::from(i).wrapping_mul(8);
            if !arena_read(big.wrapping_add(off), 8)
                & arena_read(small.wrapping_add(off), 8)
                & mask
                != 0
            {
                return false;
            }
            i = i.wrapping_add(1);
        }
        true
    }

    #[inline(never)]
    fn bmp_intersects(bits: u64, arg1: u64, arg2: u64, mut count: u64) -> bool {
        global();
        let nwords = bits_to_long_longs(bits);
        let mut i = zero();
        while u64::from(i) < nwords && !may_goto(&mut count) {
            let mask = if u64::from(i) == nwords.wrapping_sub(1) {
                bmp_last_word_mask(bits)
            } else {
                !0
            };
            let off = u64::from(i).wrapping_mul(8);
            if arena_read(arg1.wrapping_add(off), 8)
                & arena_read(arg2.wrapping_add(off), 8)
                & mask
                != 0
            {
                return true;
            }
            i = i.wrapping_add(1);
        }
        false
    }
}

/// `libarena/src/spmc.bpf.c` with `libarena/include/libarena/spmc.h` and
/// `libarena/include/bpf_atomic.h`: the single-producer, multi-consumer
/// queue `struct spmc` (`cur` 0, `top` 8, `bottom` 16, and `arr` 24, the
/// `SPMC_ARR_ORDERS` (10) arrays `struct spmc_arr` of 16 bytes, `data` 0 and
/// `order` 8; 184 bytes) that the `__weak` global functions create from
/// `arena_malloc` with the array of order 0 (`spmc_create`), destroy
/// (`spmc_destroy`), push at `bottom`, growing into the array of the next
/// order (`SPMC_ARR_BASESZ << order` words, 128 at order 0) through
/// `spmc_arr_copy` where the queue fills its array (`spmc_owned_add`), pop
/// at `bottom` (`spmc_owned_remove`, `-ENOENT` (-2) for an empty queue,
/// `-EAGAIN` (-11) for a `cmpxchg` of `top` that loses), and steal at `top`
/// (`spmc_steal`). `smp_mb` reads as a fetching add of 0 on a frame atomic,
/// and `READ_ONCE`, `WRITE_ONCE`, `smp_load_acquire` and
/// `smp_store_release` as plain arena accesses.
#[rustc_macro_transparency = "semiopaque"]
macro libarena_spmc() {
    #[inline(always)]
    fn spmc_arr_size(spmc_arr: u64) -> u64 {
        128_u64.wrapping_shl(low32(arena_read(spmc_arr.wrapping_add(8), 8)))
    }

    #[inline(always)]
    fn spmc_arr_get(spmc_arr: u64, ind: u64) -> u64 {
        let data = arena_read(spmc_arr, 8);
        arena_read(
            data.wrapping_add(
                mod64(ind, spmc_arr_size(spmc_arr)).wrapping_mul(8),
            ),
            8,
        )
    }

    #[inline(always)]
    fn spmc_arr_put(spmc_arr: u64, ind: u64, value: u64) {
        let data = arena_read(spmc_arr, 8);
        arena_write(
            data.wrapping_add(
                mod64(ind, spmc_arr_size(spmc_arr)).wrapping_mul(8),
            ),
            8,
            value,
        );
    }

    #[inline(always)]
    fn spmc_arr_copy(dst: u64, src: u64, b: u64, t: u64, count: &mut u64) {
        let mut i = t;
        while i < b && !may_goto(count) {
            spmc_arr_put(dst, i, spmc_arr_get(src, i));
            i = i.wrapping_add(1);
        }
    }

    #[inline(always)]
    fn spmc_order_init(spmc: u64, order: i32, count: u64) -> i32 {
        let arr = spmc
            .wrapping_add(24)
            .wrapping_add(i64::from(order).cast_unsigned().wrapping_mul(16));
        if spmc == 0 {
            return -22;
        }
        if order >= 10 {
            return -7;
        }
        if arena_read(arr, 8) != 0 {
            return 0;
        }
        arena_write(
            arr,
            8,
            arena_malloc(
                i64::from(128_i32.wrapping_shl(order.cast_unsigned()))
                    .cast_unsigned()
                    .wrapping_mul(8),
                count,
            ),
        );
        if arena_read(arr, 8) == 0 {
            return -12;
        }
        0
    }

    #[inline(never)]
    fn spmc_owned_add(spmc: u64, val: u64, mut count: u64) -> i32 {
        global();
        if spmc == 0 {
            return -22;
        }
        let b = arena_read(spmc.wrapping_add(16), 8);
        let t = arena_read(spmc.wrapping_add(8), 8);
        let mut arr = arena_read(spmc, 8);
        let sz = b.wrapping_sub(t);
        if sz >= spmc_arr_size(arr).wrapping_sub(1) {
            let ret = spmc_order_init(
                spmc,
                low32(arena_read(arr.wrapping_add(8), 8).wrapping_add(1))
                    .cast_signed(),
                count,
            );
            if ret != 0 {
                return ret;
            }
            let newarr = spmc.wrapping_add(24).wrapping_add(
                arena_read(arr.wrapping_add(8), 8)
                    .wrapping_add(1)
                    .wrapping_mul(16),
            );
            spmc_arr_copy(newarr, arr, b, t, &mut count);
            arena_write(spmc, 8, newarr);
            arr = newarr;
        }
        spmc_arr_put(arr, b, val);
        arena_write(spmc.wrapping_add(16), 8, b.wrapping_add(1));
        0
    }

    #[inline(never)]
    fn spmc_owned_remove(spmc: u64, val: *mut u64) -> i32 {
        global();
        if spmc == 0 || val.is_null() {
            return -22;
        }
        let b = arena_read(spmc.wrapping_add(16), 8).wrapping_sub(1);
        arena_write(spmc.wrapping_add(16), 8, b);
        smp_mb();
        let t = arena_read(spmc.wrapping_add(8), 8);
        let arr = arena_read(spmc, 8);
        let sz = b.wrapping_sub(t).cast_signed();
        if sz < 0 {
            arena_write(spmc.wrapping_add(16), 8, t);
            return -2;
        }
        let value = spmc_arr_get(arr, b);
        if sz > 0 {
            store64(val.cast(), 0, value);
            return 0;
        }
        let mut ret = 0;
        if arena_cmpxchg(spmc.wrapping_add(8), 8, t, t.wrapping_add(1)) != t {
            ret = -11;
        }
        arena_write(spmc.wrapping_add(16), 8, t.wrapping_add(1));
        if ret != 0 {
            return ret;
        }
        store64(val.cast(), 0, value);
        0
    }

    #[inline(never)]
    fn spmc_steal(spmc: u64, val: *mut u64) -> i32 {
        global();
        if spmc == 0 || val.is_null() {
            return -22;
        }
        let t = arena_read(spmc.wrapping_add(8), 8);
        let b = arena_read(spmc.wrapping_add(16), 8);
        let sz = b.wrapping_sub(t).cast_signed();
        if sz <= 0 {
            return -2;
        }
        let arr = arena_read(spmc, 8);
        let value = spmc_arr_get(arr, t);
        if arena_cmpxchg(spmc.wrapping_add(8), 8, t, t.wrapping_add(1)) != t {
            return -11;
        }
        store64(val.cast(), 0, value);
        0
    }

    #[inline(never)]
    fn spmc_create(mut count: u64) -> u64 {
        global();
        let spmc = arena_malloc(184, count);
        if spmc == 0 {
            return 0;
        }
        arena_write(spmc.wrapping_add(16), 8, 0);
        arena_write(spmc.wrapping_add(8), 8, 0);
        let mut i: i32 = 0;
        while i < 10 && !may_goto(&mut count) {
            let arr = spmc
                .wrapping_add(24)
                .wrapping_add(i64::from(i).cast_unsigned() * 16);
            arena_write(arr, 8, 0);
            arena_write(arr.wrapping_add(8), 8, i64::from(i).cast_unsigned());
            i += 1;
        }
        let ret = spmc_order_init(spmc, 0, count);
        if ret != 0 {
            arena_free(spmc, count);
            return 0;
        }
        arena_write(spmc, 8, spmc.wrapping_add(24));
        spmc
    }

    #[inline(never)]
    fn spmc_destroy(spmc: u64, mut count: u64) -> i32 {
        global();
        if spmc == 0 {
            return -22;
        }
        let mut i: i32 = 0;
        while i < 10 && !may_goto(&mut count) {
            arena_free(
                arena_read(
                    spmc.wrapping_add(24)
                        .wrapping_add(i64::from(i).cast_unsigned() * 16),
                    8,
                ),
                count,
            );
            i += 1;
        }
        arena_free(spmc, count);
        0
    }
}

/// `libarena/src/rbtree.bpf.c` with `libarena/include/libarena/rbtree.h`:
/// the red-black tree `struct rbtree` (`root` 0, `alloc` 8, `insert` 12; 16
/// bytes) over `struct rbnode` (`parent` 0, `left` 8 and `right` 16, the
/// `child[2]` the `dir` 0 and 1 index, `key` 24, `value` 32, `is_red` 40; 48
/// bytes), `RB_ALLOC` 0 and `RB_NOALLOC` 1, `RB_DEFAULT` 0, `RB_UPDATE` 1 and
/// `RB_DUPLICATE` 2, `RB_MAXLVL_PRINT` 16. The global functions (`rb_create`,
/// `rb_insert_node` and the `__noinline` `rbnode_rotate`, and the `__weak`
/// `rb_destroy`, `rb_find`, `rb_node_alloc`, `rb_node_free`, `rb_insert`,
/// `rb_least`, `rb_remove_node`, `rb_remove`, `rb_pop`,
/// `rb_print_next_state`, `rb_print_pop_up`, `rb_print` and
/// `rb_integrity_check`) read as global functions of the block; the
/// `static` functions share the counter of their caller, and `rbnode_print`,
/// whose definition carries `inline`, reads as the function the compiler
/// inlines into `rb_print`. `arena_subprog_init()` loads the map `arena`
/// into a register it leaves unread (`asm volatile("" :: "r"(&arena))`). The
/// errors read as their values: `-EINVAL` -22, `-EBUSY` -16, `-ENOENT` -2,
/// `-EALREADY` -114, `-ENOMEM` -12.
#[rustc_macro_transparency = "semiopaque"]
macro libarena_rbtree() {
    /// `&node->child[dir]`.
    #[inline(always)]
    fn child(node: u64, dir: i32) -> u64 {
        node.wrapping_add(8)
            .wrapping_add(i64::from(dir).cast_unsigned().wrapping_mul(8))
    }

    #[inline(never)]
    fn rb_create(alloc: u32, insert: u32, count: u64) -> u64 {
        global();
        let rbtree = arena_malloc(16, count);
        if rbtree == 0 {
            return 0;
        }
        if alloc == 1 && insert == 1 {
            arena_stderr!("WARNING: Cannot combine RB_NOALLOC and RB_UPDATE");
            arena_free(rbtree, count);
            return 0;
        }
        arena_write(rbtree.wrapping_add(8), 4, u64::from(alloc));
        arena_write(rbtree.wrapping_add(12), 4, u64::from(insert));
        arena_write(rbtree, 8, 0);
        rbtree
    }

    #[inline(never)]
    fn rb_destroy(rbtree: u64, mut count: u64) -> i32 {
        global();
        let mut ret = 0;
        let _arena = &raw const ARENA;
        if rbtree == 0 {
            return -22;
        }
        if low32(arena_read(rbtree.wrapping_add(8), 4)) == 1 {
            if arena_read(rbtree, 8) != 0 {
                arena_stderr!(
                    "WARNING: Destroying RB_NOALLOC tree with > 0 nodes"
                );
                return -16;
            }
        } else {
            while arena_read(rbtree, 8) != 0 && !may_goto(&mut count) {
                ret = rb_remove(
                    rbtree,
                    arena_read(arena_read(rbtree, 8).wrapping_add(24), 8),
                    count,
                );
                if ret != 0 {
                    break;
                }
            }
        }
        arena_free(rbtree, count);
        ret
    }

    #[inline(always)]
    fn rbnode_dir(node: u64) -> i32 {
        let parent = arena_read(node, 8);
        if parent == 0 {
            return 0;
        }
        if arena_read(parent.wrapping_add(8), 8) == node { 0 } else { 1 }
    }

    #[inline(never)]
    fn rbnode_rotate(rbtree: u64, node: u64, dir: i32) -> i32 {
        global();
        let parent = arena_read(node, 8);
        let mut parentdir = 0;
        if parent != 0 {
            parentdir = rbnode_dir(node);
        }
        if parent == 0 && arena_read(rbtree, 8) != node {
            return -22;
        }
        let tmp = arena_read(child(node, 1_i32.wrapping_sub(dir)), 8);
        if tmp == 0 {
            return -22;
        }
        arena_write(
            child(node, 1_i32.wrapping_sub(dir)),
            8,
            arena_read(child(tmp, dir), 8),
        );
        let stolen = arena_read(child(node, 1_i32.wrapping_sub(dir)), 8);
        if stolen != 0 {
            arena_write(stolen, 8, node);
        }
        arena_write(child(tmp, dir), 8, node);
        arena_write(node, 8, tmp);
        arena_write(tmp, 8, parent);
        if parent != 0 {
            arena_write(child(parent, parentdir), 8, tmp);
        } else {
            arena_write(rbtree, 8, tmp);
        }
        0
    }

    fn rbnode_find(subtree: u64, key: u64, count: &mut u64) -> u64 {
        let mut node = subtree;
        if subtree == 0 {
            return 0;
        }
        while !may_goto(count) {
            if arena_read(node.wrapping_add(24), 8) == key {
                break;
            }
            let dir = if key < arena_read(node.wrapping_add(24), 8) { 0 } else { 1 };
            if arena_read(child(node, dir), 8) == 0 {
                break;
            }
            node = arena_read(child(node, dir), 8);
        }
        node
    }

    fn rbnode_least_upper_bound(subtree: u64, key: u64, count: &mut u64) -> u64 {
        let mut node = subtree;
        if subtree == 0 {
            return 0;
        }
        while !may_goto(count) {
            let dir = if key <= arena_read(node.wrapping_add(24), 8) { 0 } else { 1 };
            if arena_read(child(node, dir), 8) == 0 {
                break;
            }
            node = arena_read(child(node, dir), 8);
        }
        node
    }

    #[inline(never)]
    fn rb_find(rbtree: u64, key: u64, value: *mut u64, mut count: u64) -> i32 {
        global();
        if rbtree == 0 {
            return -22;
        }
        if value.is_null() {
            return -22;
        }
        let node = rbnode_find(arena_read(rbtree, 8), key, &mut count);
        if node == 0 || arena_read(node.wrapping_add(24), 8) != key {
            return -2;
        }
        store64(value.cast(), 0, arena_read(node.wrapping_add(32), 8));
        0
    }

    #[inline(never)]
    fn rb_node_alloc(key: u64, value: u64, count: u64) -> u64 {
        global();
        let rbnode = arena_malloc(48, count);
        if rbnode == 0 {
            return 0;
        }
        arena_write(rbnode.wrapping_add(24), 8, key);
        arena_write(rbnode, 8, 0);
        arena_write(rbnode.wrapping_add(32), 8, value);
        arena_write(rbnode.wrapping_add(8), 8, 0);
        arena_write(rbnode.wrapping_add(40), 1, 1);
        arena_write(rbnode.wrapping_add(16), 8, 0);
        rbnode
    }

    #[inline(never)]
    fn rb_node_free(rbnode: u64, count: u64) {
        global();
        arena_free(rbnode, count);
    }

    fn rb_node_insert(rbtree: u64, node: u64, count: &mut u64) -> i32 {
        let mut parent = arena_read(rbtree, 8);
        let key = arena_read(node.wrapping_add(24), 8);
        if rbtree == 0 {
            return -22;
        }
        if parent == 0 {
            arena_write(rbtree, 8, node);
            return 0;
        }
        parent = if low32(arena_read(rbtree.wrapping_add(12), 4)) != 2 {
            rbnode_find(parent, key, count)
        } else {
            rbnode_least_upper_bound(parent, key, count)
        };
        if key == arena_read(parent.wrapping_add(24), 8)
            && low32(arena_read(rbtree.wrapping_add(12), 4)) != 2
        {
            if low32(arena_read(rbtree.wrapping_add(12), 4)) == 1 {
                let ret = rbnode_replace(rbtree, parent, node);
                if ret != 0 {
                    return ret;
                }
                if low32(arena_read(rbtree.wrapping_add(8), 4)) == 0 {
                    rb_node_free(parent, *count);
                }
                return 0;
            }
            return -114;
        }
        arena_write(node, 8, parent);
        if key <= arena_read(parent.wrapping_add(24), 8) {
            arena_write(parent.wrapping_add(8), 8, node);
        } else {
            arena_write(parent.wrapping_add(16), 8, node);
        }
        let mut node = node;
        while !may_goto(count) {
            let mut parent = arena_read(node, 8);
            if parent == 0 {
                return 0;
            }
            if arena_read(parent.wrapping_add(40), 1) == 0 {
                return 0;
            }
            let grandparent = arena_read(parent, 8);
            if grandparent == 0 {
                arena_write(parent.wrapping_add(40), 1, 0);
                return 0;
            }
            let dir = rbnode_dir(parent);
            let uncle = arena_read(child(grandparent, 1_i32.wrapping_sub(dir)), 8);
            if uncle == 0 || arena_read(uncle.wrapping_add(40), 1) == 0 {
                if node == arena_read(child(parent, 1_i32.wrapping_sub(dir)), 8) {
                    rbnode_rotate(rbtree, parent, dir);
                    let _node = parent;
                    parent = arena_read(child(grandparent, dir), 8);
                }
                rbnode_rotate(rbtree, grandparent, 1_i32.wrapping_sub(dir));
                arena_write(parent.wrapping_add(40), 1, 0);
                arena_write(grandparent.wrapping_add(40), 1, 1);
                return 0;
            }
            arena_write(parent.wrapping_add(40), 1, 0);
            arena_write(uncle.wrapping_add(40), 1, 0);
            arena_write(grandparent.wrapping_add(40), 1, 1);
            node = grandparent;
        }
        0
    }

    #[inline(never)]
    fn rb_insert_node(rbtree: u64, node: u64, mut count: u64) -> i32 {
        global();
        if rbtree == 0 {
            return -22;
        }
        if low32(arena_read(rbtree.wrapping_add(8), 4)) == 0 {
            return -22;
        }
        arena_write(node.wrapping_add(8), 8, 0);
        arena_write(node, 8, 0);
        arena_write(node.wrapping_add(16), 8, 0);
        arena_write(node.wrapping_add(40), 1, 1);
        rb_node_insert(rbtree, node, &mut count)
    }

    #[inline(never)]
    fn rb_insert(rbtree: u64, key: u64, value: u64, mut count: u64) -> i32 {
        global();
        if rbtree == 0 {
            return -22;
        }
        if low32(arena_read(rbtree.wrapping_add(8), 4)) != 0 {
            return -22;
        }
        let node = rb_node_alloc(key, value, count);
        if node == 0 {
            return -12;
        }
        let ret = rb_node_insert(rbtree, node, &mut count);
        if ret != 0 {
            rb_node_free(node, count);
            return ret;
        }
        0
    }

    #[inline(always)]
    fn rbnode_least(subtree: u64, count: &mut u64) -> u64 {
        let mut subtree = subtree;
        while arena_read(subtree.wrapping_add(8), 8) != 0 && !may_goto(count) {
            subtree = arena_read(subtree.wrapping_add(8), 8);
        }
        subtree
    }

    #[inline(never)]
    fn rb_least(rbtree: u64, key: *mut u64, value: *mut u64, mut count: u64) -> i32 {
        global();
        if rbtree == 0 {
            return -22;
        }
        if arena_read(rbtree, 8) == 0 {
            return -2;
        }
        let least = rbnode_least(arena_read(rbtree, 8), &mut count);
        if !key.is_null() {
            store64(key.cast(), 0, arena_read(least.wrapping_add(24), 8));
        }
        if !value.is_null() {
            store64(value.cast(), 0, arena_read(least.wrapping_add(32), 8));
        }
        0
    }

    #[inline(always)]
    fn rbnode_fixup_pointers(a: u64, b: u64) {
        for member in [8, 16, 0] {
            if arena_read(a.wrapping_add(member), 8) == a {
                arena_write(a.wrapping_add(member), 8, b);
            }
        }
    }

    #[inline(always)]
    fn rbnode_swap_values(a: u64, b: u64) {
        let tmp = arena_read(a.wrapping_add(40), 1);
        arena_write(a.wrapping_add(40), 1, arena_read(b.wrapping_add(40), 1));
        arena_write(b.wrapping_add(40), 1, u64::from(tmp != 0));
        for member in [8, 16, 0] {
            let tmpnode = arena_read(a.wrapping_add(member), 8);
            arena_write(
                a.wrapping_add(member),
                8,
                arena_read(b.wrapping_add(member), 8),
            );
            arena_write(b.wrapping_add(member), 8, tmpnode);
        }
        rbnode_fixup_pointers(b, a);
        rbnode_fixup_pointers(a, b);
    }

    #[inline(always)]
    fn rbnode_adjust_neighbors(rbtree: u64, node: u64, dir: i32) {
        let left = arena_read(node.wrapping_add(8), 8);
        if left != 0 {
            arena_write(left, 8, node);
        }
        let right = arena_read(node.wrapping_add(16), 8);
        if right != 0 {
            arena_write(right, 8, node);
        }
        let parent = arena_read(node, 8);
        if parent != 0 {
            arena_write(child(parent, dir), 8, node);
            return;
        }
        arena_write(rbtree, 8, node);
    }

    fn rbnode_replace(rbtree: u64, existing: u64, replacement: u64) -> i32 {
        let mut dir = 0;
        if arena_read(replacement, 8) != 0
            || arena_read(replacement.wrapping_add(8), 8) != 0
            || arena_read(replacement.wrapping_add(16), 8) != 0
        {
            return -22;
        }
        if arena_read(existing, 8) != 0 {
            dir = rbnode_dir(existing);
        }
        arena_write(
            replacement.wrapping_add(40),
            1,
            arena_read(existing.wrapping_add(40), 1),
        );
        arena_write(
            replacement.wrapping_add(8),
            8,
            arena_read(existing.wrapping_add(8), 8),
        );
        arena_write(
            replacement.wrapping_add(16),
            8,
            arena_read(existing.wrapping_add(16), 8),
        );
        arena_write(replacement, 8, arena_read(existing, 8));
        rbnode_adjust_neighbors(rbtree, replacement, dir);
        0
    }

    fn rbnode_switch(rbtree: u64, a: u64, b: u64) {
        let mut adir = 0;
        let mut bdir = 0;
        if arena_read(a, 8) != 0 {
            adir = rbnode_dir(a);
        }
        if arena_read(b, 8) != 0 {
            bdir = rbnode_dir(b);
        }
        rbnode_swap_values(a, b);
        rbnode_adjust_neighbors(rbtree, a, bdir);
        rbnode_adjust_neighbors(rbtree, b, adir);
    }

    #[inline(always)]
    fn rbnode_remove_node_single_child(
        rbtree: u64,
        node: u64,
        free: bool,
        count: u64,
    ) -> i32 {
        if arena_read(node.wrapping_add(40), 1) != 0 {
            arena_stderr!("Node unexpectedly red\n");
            return -22;
        }
        let left = arena_read(node.wrapping_add(8), 8);
        let child_node = if left != 0 {
            left
        } else {
            arena_read(node.wrapping_add(16), 8)
        };
        if arena_read(child_node.wrapping_add(40), 1) == 0 {
            arena_stderr!("Only child is black\n");
            return -22;
        }
        arena_write(child_node, 8, arena_read(node, 8));
        let parent = arena_read(node, 8);
        if parent != 0 {
            let dir = rbnode_dir(node);
            arena_write(child(parent, dir), 8, child_node);
        } else {
            arena_write(rbtree, 8, child_node);
        }
        arena_write(child_node.wrapping_add(40), 1, 0);
        if free {
            rb_node_free(node, count);
        }
        0
    }

    #[inline(always)]
    fn rbnode_has_red_children(node: u64) -> bool {
        let left = arena_read(node.wrapping_add(8), 8);
        if left != 0 && arena_read(left.wrapping_add(40), 1) != 0 {
            return true;
        }
        let right = arena_read(node.wrapping_add(16), 8);
        right != 0 && arena_read(right.wrapping_add(40), 1) != 0
    }

    fn rb_node_remove(rbtree: u64, node: u64, count: &mut u64) -> i32 {
        let free = low32(arena_read(rbtree.wrapping_add(8), 4)) == 0;
        let mut node = node;
        if arena_read(node.wrapping_add(8), 8) != 0
            && arena_read(node.wrapping_add(16), 8) != 0
        {
            let replace = rbnode_least(arena_read(node.wrapping_add(16), 8), count);
            rbnode_switch(rbtree, replace, node);
        }
        let initial = node;
        if (arena_read(node.wrapping_add(8), 8) == 0)
            != (arena_read(node.wrapping_add(16), 8) == 0)
        {
            return rbnode_remove_node_single_child(rbtree, node, free, *count);
        }
        let mut parent = arena_read(node, 8);
        if parent == 0 {
            if arena_read(rbtree, 8) == node {
                arena_write(rbtree, 8, 0);
            } else {
                arena_stderr!(
                    "WARNING: Attempting to remove detached node from rbtree\n"
                );
            }
            if free {
                rb_node_free(node, *count);
            }
            return 0;
        }
        let mut dir = rbnode_dir(node);
        arena_write(child(parent, dir), 8, 0);
        let is_red = arena_read(node.wrapping_add(40), 1) != 0;
        if free {
            rb_node_free(node, *count);
        }
        if is_red {
            return 0;
        }
        let mut sibling = arena_read(child(parent, 1_i32.wrapping_sub(dir)), 8);
        if sibling == 0 {
            arena_stderr!("rbtree: removed black node has no sibling\n");
            return -22;
        }
        while !may_goto(count) {
            if parent == 0 {
                return 0;
            }
            sibling = arena_read(child(parent, 1_i32.wrapping_sub(dir)), 8);
            if sibling == 0 {
                arena_stderr!("rbtree: removed black node has no sibling\n");
                return -22;
            }
            if arena_read(sibling.wrapping_add(40), 1) != 0 {
                rbnode_rotate(rbtree, parent, dir);
                arena_write(parent.wrapping_add(40), 1, 1);
                arena_write(sibling.wrapping_add(40), 1, 0);
                sibling = arena_read(child(parent, 1_i32.wrapping_sub(dir)), 8);
                if rbnode_has_red_children(sibling) {
                    break;
                }
                arena_write(sibling.wrapping_add(40), 1, 1);
                arena_write(parent.wrapping_add(40), 1, 0);
                return 0;
            }
            if rbnode_has_red_children(sibling) {
                break;
            }
            if arena_read(parent.wrapping_add(40), 1) != 0 {
                arena_write(parent.wrapping_add(40), 1, 0);
                arena_write(sibling.wrapping_add(40), 1, 1);
                return 0;
            }
            arena_write(sibling.wrapping_add(40), 1, 1);
            node = parent;
            parent = arena_read(node, 8);
            dir = rbnode_dir(node);
        }
        if node != initial {
            dir = rbnode_dir(node);
            parent = arena_read(node, 8);
            sibling = arena_read(child(parent, 1_i32.wrapping_sub(dir)), 8);
        }
        let close_nephew = arena_read(child(sibling, dir), 8);
        let mut distant_nephew =
            arena_read(child(sibling, 1_i32.wrapping_sub(dir)), 8);
        if distant_nephew == 0
            || arena_read(distant_nephew.wrapping_add(40), 1) == 0
        {
            rbnode_rotate(rbtree, sibling, 1_i32.wrapping_sub(dir));
            arena_write(sibling.wrapping_add(40), 1, 1);
            arena_write(close_nephew.wrapping_add(40), 1, 0);
            distant_nephew = sibling;
            sibling = close_nephew;
        }
        rbnode_rotate(rbtree, parent, dir);
        arena_write(
            sibling.wrapping_add(40),
            1,
            arena_read(parent.wrapping_add(40), 1),
        );
        arena_write(parent.wrapping_add(40), 1, 0);
        arena_write(distant_nephew.wrapping_add(40), 1, 0);
        0
    }

    #[inline(never)]
    fn rb_remove_node(rbtree: u64, node: u64, mut count: u64) -> i32 {
        global();
        if rbtree == 0 {
            return -22;
        }
        if low32(arena_read(rbtree.wrapping_add(8), 4)) == 0 {
            return -22;
        }
        rb_node_remove(rbtree, node, &mut count)
    }

    #[inline(never)]
    fn rb_remove(rbtree: u64, key: u64, mut count: u64) -> i32 {
        global();
        if rbtree == 0 {
            return -22;
        }
        if low32(arena_read(rbtree.wrapping_add(8), 4)) != 0 {
            return -22;
        }
        if arena_read(rbtree, 8) == 0 {
            return -2;
        }
        let node = rbnode_find(arena_read(rbtree, 8), key, &mut count);
        if node == 0 || arena_read(node.wrapping_add(24), 8) != key {
            return -2;
        }
        rb_node_remove(rbtree, node, &mut count)
    }

    #[inline(never)]
    fn rb_pop(rbtree: u64, key: *mut u64, value: *mut u64, mut count: u64) -> i32 {
        global();
        if rbtree == 0 {
            return -22;
        }
        if arena_read(rbtree, 8) == 0 {
            return -2;
        }
        if low32(arena_read(rbtree.wrapping_add(8), 4)) != 0 {
            return -22;
        }
        let node = rbnode_least(arena_read(rbtree, 8), &mut count);
        if node == 0 {
            return -2;
        }
        if !key.is_null() {
            store64(key.cast(), 0, arena_read(node.wrapping_add(24), 8));
        }
        if !value.is_null() {
            store64(value.cast(), 0, arena_read(node.wrapping_add(32), 8));
        }
        rb_node_remove(rbtree, node, &mut count)
    }

    #[inline(always)]
    fn rbnode_print(depth: u64, rbn: u64) {
        arena_stderr!(
            "[DEPTH %d] %p (%s)\n PARENT %p",
            depth,
            rbn,
            rodata(if arena_read(rbn.wrapping_add(40), 1) != 0 {
                "red\0"
            } else {
                "black\0"
            }),
            arena_read(rbn, 8),
        );
        arena_stderr!(
            "\tKV (%ld, %ld)\n LEFT %p RIGHT %p]\n",
            arena_read(rbn.wrapping_add(24), 8),
            arena_read(rbn.wrapping_add(32), 8),
            arena_read(rbn.wrapping_add(8), 8),
            arena_read(rbn.wrapping_add(16), 8),
        );
    }

    #[inline(never)]
    fn rb_print_next_state(rbnode: u64, state: u32, next: *mut u64) -> u32 {
        global();
        if next.is_null() {
            return 0;
        }
        let mut state = state;
        'switch: {
            if state == 0 {
                let left = arena_read(rbnode.wrapping_add(8), 8);
                if left != 0 {
                    store64(next.cast(), 0, left);
                    state = 1;
                    break 'switch;
                }
            }
            if state == 0 || state == 1 {
                let right = arena_read(rbnode.wrapping_add(16), 8);
                if right != 0 {
                    store64(next.cast(), 0, right);
                    state = 2;
                    break 'switch;
                }
            }
            store64(next.cast(), 0, 0);
            state = 2;
        }
        state
    }

    #[inline(never)]
    fn rb_print_pop_up(
        rbnodep: *mut u64,
        depthp: *mut U8,
        stack: *mut [u32; 16],
        state: *mut u32,
        mut count: u64,
    ) -> i32 {
        global();
        if rbnodep.is_null() || depthp.is_null() || stack.is_null() || state.is_null()
        {
            return -22;
        }
        let mut rbnode = load64(rbnodep.cast_const().cast(), 0);
        let mut depth = low8(load8(depthp.cast_const().cast(), 0));
        let mut j: i32 = 0;
        while j < 16 && !may_goto(&mut count) {
            if low32(load32(state.cast_const().cast(), 0)) != 2 {
                break;
            }
            depth = depth.wrapping_sub(1);
            if i32::from(depth) < 0 || depth >= 16 {
                break;
            }
            store32(
                state.cast(),
                0,
                load32(stack.cast_const().cast(), isize::from(depth % 16) * 4),
            );
            rbnode = arena_read(rbnode, 8);
            j += 1;
        }
        store64(rbnodep.cast(), 0, rbnode);
        store8(depthp.cast(), 0, u64::from(depth));
        0
    }

    #[inline(never)]
    fn rb_print(rbtree: u64, mut count: u64) -> i32 {
        global();
        let mut stack = MaybeUninit::<[u32; 16]>::uninit();
        let mut rbnode = arena_read(rbtree, 8);
        let mut next_addr: u64 = 0;
        if rbtree == 0 {
            return -22;
        }
        let mut depth: u8 = 0;
        let mut state: u32 = 0;
        arena_stderr!("=== RB TREE START ===\n");
        if arena_read(rbtree, 8) != 0 {
            while !may_goto(&mut count) {
                if state == 0 {
                    rbnode_print(u64::from(depth), rbnode);
                }
                state = rb_print_next_state(rbnode, state, &raw mut next_addr);
                let next = next_addr;
                if next != 0 {
                    if i32::from(depth) < 0 || depth >= 16 {
                        return 0;
                    }
                    store32(
                        stack.as_mut_ptr().cast(),
                        isize::from(depth) * 4,
                        u64::from(state),
                    );
                    depth = depth.wrapping_add(1);
                    rbnode = next;
                    state = 0;
                    continue;
                }
                let ret = rb_print_pop_up(
                    &raw mut rbnode,
                    (&raw mut depth).cast(),
                    stack.as_mut_ptr(),
                    &raw mut state,
                    count,
                );
                if ret != 0 {
                    return -22;
                }
                if i32::from(depth) < 0 || depth >= 16 {
                    arena_stderr!(
                        "=== RB TREE END (depth %d\n)===",
                        u64::from(depth),
                    );
                    return 0;
                }
            }
        }
        arena_stderr!("=== RB TREE END ===\n");
        0
    }

    #[inline(never)]
    fn rb_integrity_check(rbtree: u64, mut count: u64) -> i32 {
        global();
        let mut stack = MaybeUninit::<[u32; 16]>::uninit();
        let mut rbnode = arena_read(rbtree, 8);
        let mut next_addr: u64 = 0;
        if rbtree == 0 {
            return -22;
        }
        if arena_read(rbtree, 8) == 0 {
            return 0;
        }
        let mut depth: u8 = 0;
        let mut state: u32 = 0;
        while !may_goto(&mut count) {
            let parent = arena_read(rbnode, 8);
            if parent != 0
                && arena_read(parent.wrapping_add(8), 8) != rbnode
                && arena_read(parent.wrapping_add(16), 8) != rbnode
            {
                arena_stderr!(
                    "WARNING: Inconsistent tree. Parent %p has no child %p\n",
                    parent,
                    rbnode,
                );
                return -22;
            }
            if arena_read(rbnode, 8) == rbnode {
                arena_stderr!(
                    "WARNING: Inconsistent tree, node %p is its own parent\n",
                    rbnode,
                );
                return -22;
            }
            let left = arena_read(rbnode.wrapping_add(8), 8);
            if left == rbnode {
                arena_stderr!(
                    "WARNING: Inconsistent tree, node %p is its own left child\n",
                    rbnode,
                );
                return -22;
            }
            let right = arena_read(rbnode.wrapping_add(16), 8);
            if right == rbnode {
                arena_stderr!(
                    "WARNING: Inconsistent tree, node %p is its own right child\n",
                    rbnode,
                );
                return -22;
            }
            if arena_read(rbnode.wrapping_add(40), 1) != 0 {
                if left != 0 && arena_read(left.wrapping_add(40), 1) != 0 {
                    arena_stderr!(
                        "WARNING: Inconsistent tree. Parent has %p has red child %p\n",
                        rbnode,
                        left,
                    );
                    return -22;
                }
                if right != 0 && arena_read(right.wrapping_add(40), 1) != 0 {
                    arena_stderr!(
                        "WARNING: Inconsistent tree. Parent has %p has red child %p\n",
                        rbnode,
                        right,
                    );
                    return -22;
                }
            } else if parent != 0
                && arena_read(
                    child(parent, 1_i32.wrapping_sub(rbnode_dir(rbnode))),
                    8,
                ) == 0
            {
                arena_stderr!(
                    "WARNING: Inconsistent tree. Black node %p has no sibling\n",
                    rbnode,
                );
                return -22;
            }
            state = rb_print_next_state(rbnode, state, &raw mut next_addr);
            let next = next_addr;
            if next != 0 {
                if i32::from(depth) < 0 || depth >= 16 {
                    return 0;
                }
                store32(
                    stack.as_mut_ptr().cast(),
                    isize::from(depth) * 4,
                    u64::from(state),
                );
                depth = depth.wrapping_add(1);
                rbnode = next;
                state = 0;
                continue;
            }
            let ret = rb_print_pop_up(
                &raw mut rbnode,
                (&raw mut depth).cast(),
                stack.as_mut_ptr(),
                &raw mut state,
                count,
            );
            if ret != 0 {
                return -22;
            }
            if i32::from(depth) < 0 || depth >= 16 {
                return 0;
            }
        }
        0
    }
}

/// `libarena/selftests/test_buddy.bpf.c`: five `syscall` programs over the
/// arena global `buddy` of `libarena/src/common.bpf.c`. The arena globals
/// `segarr` (`SEGARRLEN` 512 entries `struct segarr_entry`, `block` 0, `sz`
/// 8, `poison` 16, 24 bytes each), `alloc_sizes` (`{ 3, 17, 1025, 129, 16350,
/// 333, 9, 517 }`), `alloc_multiple_sizes` (`{ 3, 17, 1025, 129, 16350, 333,
/// 9, 517, 2099 }`), `alloc_free_sizes` (`{ 3, 17, 64, 129, 256, 333, 512,
/// 517 }`) and `alignment_sizes` (17 sizes from 1 to 1000), `size_t` arrays,
/// read as their arena addresses, arguments of the bodies, and the `.bss`
/// array `ptrs` (17 arena pointers) as a `&mut` argument. `barrier_var(i)`
/// hides `i` from the compiler alone, so the index reads as it stands.
/// `test_buddy_create` initializes and destroys the allocator 10 times;
/// `test_buddy_alloc` allocates each of the 8 sizes from a fresh allocator;
/// `test_buddy_alloc_free` allocates and frees `alloc_free_sizes[(i * 5) %
/// 8]` 800 times; `test_buddy_alloc_multiple` allocates 512 blocks of
/// `alloc_multiple_sizes[i % 9]` bytes, fills each with its poison byte `(u8)
/// i` and reads it back, then frees the blocks `(i * 17) % SEGARRLEN` from
/// `i = 10` on after reading them back (`-EINVAL` at a byte off its poison,
/// printing `"%s:%d %lx %u vs %u"` with `__func__`, line 157, the address and
/// the bytes); `test_buddy_alignment` allocates the 17 `alignment_sizes`,
/// answers `-EINVAL` at an address off a multiple of 8 and frees them.
#[rustc_macro_transparency = "semiopaque"]
macro buddy_programs() {
    #[inline(never)]
    fn test_buddy_create(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        let iters: i32 = 10;
        let mut i = zero().cast_signed();
        while i < iters && !may_goto(&mut count) {
            let ret = buddy_init(buddy(), count);
            if ret != 0 {
                return i64::from(ret).cast_unsigned();
            }
            let ret = buddy_destroy(buddy(), count);
            if ret != 0 {
                return i64::from(ret).cast_unsigned();
            }
            i += 1;
        }
        0
    }

    #[inline(never)]
    fn test_buddy_alloc(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, alloc_sizes: u64, mut count: u64) -> u64 {
        sleepable();
        let mut i = zero().cast_signed();
        while i < 8 && !may_goto(&mut count) {
            let ret = buddy_init(buddy(), count);
            if ret != 0 {
                return i64::from(ret).cast_unsigned();
            }
            let mem = buddy_alloc(
                buddy(),
                arena_read(
                    alloc_sizes
                        .wrapping_add(i64::from(i).cast_unsigned().wrapping_mul(8)),
                    8,
                ),
                count,
            );
            if mem == 0 {
                buddy_destroy(buddy(), count);
                return (-12_i64).cast_unsigned();
            }
            buddy_destroy(buddy(), count);
            i += 1;
        }
        0
    }

    #[inline(never)]
    fn test_buddy_alloc_free(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        alloc_free_sizes: u64,
        mut count: u64,
    ) -> u64 {
        sleepable();
        let iters: i32 = 800;
        let ret = buddy_init(buddy(), count);
        if ret != 0 {
            return i64::from(ret).cast_unsigned();
        }
        let mut i = zero().cast_signed();
        while i < iters && !may_goto(&mut count) {
            let size = arena_read(
                alloc_free_sizes.wrapping_add(
                    i64::from(i.wrapping_mul(5) % 8)
                        .cast_unsigned()
                        .wrapping_mul(8),
                ),
                8,
            );
            let mem = buddy_alloc(buddy(), size, count);
            if mem == 0 {
                buddy_destroy(buddy(), count);
                return (-12_i64).cast_unsigned();
            }
            buddy_free(buddy(), mem, count);
            i += 1;
        }
        buddy_destroy(buddy(), count);
        0
    }

    #[inline(never)]
    fn test_buddy_alloc_multiple(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        segarr: u64,
        alloc_multiple_sizes: u64,
        mut count: u64,
    ) -> u64 {
        sleepable();
        let ret = buddy_init(buddy(), count);
        if ret != 0 {
            return i64::from(ret).cast_unsigned();
        }
        let mut i = zero();
        while i < 512 && !may_goto(&mut count) {
            let sz = arena_read(
                alloc_multiple_sizes
                    .wrapping_add(u64::from(i % 9).wrapping_mul(8)),
                8,
            );
            let poison = low8(u64::from(i));
            let mem = buddy_alloc(buddy(), sz, count);
            if mem == 0 {
                buddy_destroy(buddy(), count);
                arena_stdout!(
                    "%s:%d",
                    rodata("test_buddy_alloc_multiple\0"),
                    122,
                );
                return (-12_i64).cast_unsigned();
            }
            let entry = segarr.wrapping_add(u64::from(i).wrapping_mul(24));
            arena_write(entry, 8, mem);
            arena_write(entry.wrapping_add(8), 8, sz);
            arena_write(entry.wrapping_add(16), 1, u64::from(poison));
            let mut j = zero().cast_signed();
            while i64::from(j).cast_unsigned() < sz && !may_goto(&mut count) {
                let byte = mem.wrapping_add(i64::from(j).cast_unsigned());
                arena_write(byte, 1, u64::from(poison));
                if low8(arena_read(byte, 1)) != poison {
                    buddy_destroy(buddy(), count);
                    return (-22_i64).cast_unsigned();
                }
                j = j.wrapping_add(1);
            }
            i = i.wrapping_add(1);
        }
        let mut i: u32 = 10;
        while i < 512 && !may_goto(&mut count) {
            let idx = i.wrapping_mul(17) % 512;
            let entry = segarr.wrapping_add(u64::from(idx).wrapping_mul(24));
            let mem = arena_read(entry, 8);
            let sz = arena_read(entry.wrapping_add(8), 8);
            let poison = low8(arena_read(entry.wrapping_add(16), 1));
            let mut j = zero().cast_signed();
            while i64::from(j).cast_unsigned() < sz && !may_goto(&mut count) {
                let byte = mem.wrapping_add(i64::from(j).cast_unsigned());
                if low8(arena_read(byte, 1)) != poison {
                    buddy_destroy(buddy(), count);
                    arena_stdout!(
                        "%s:%d %lx %u vs %u",
                        rodata("test_buddy_alloc_multiple\0"),
                        157,
                        byte,
                        arena_read(byte, 1),
                        u64::from(poison),
                    );
                    return (-22_i64).cast_unsigned();
                }
                j = j.wrapping_add(1);
            }
            buddy_free(buddy(), mem, count);
            i = i.wrapping_add(1);
        }
        buddy_destroy(buddy(), count);
        0
    }

    #[inline(never)]
    fn test_buddy_alignment(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        alignment_sizes: u64,
        ptrs: &mut [u64; 17],
        mut count: u64,
    ) -> u64 {
        sleepable();
        let ret = buddy_init(buddy(), count);
        if ret != 0 {
            return i64::from(ret).cast_unsigned();
        }
        let mut i = zero();
        while i < 17 && !may_goto(&mut count) {
            let size = arena_read(alignment_sizes.wrapping_add(u64::from(i).wrapping_mul(8)), 8);
            ptrs[offset(u64::from(i))] = buddy_alloc(buddy(), size, count);
            if ptrs[offset(u64::from(i))] == 0 {
                arena_stdout!(
                    "alignment test: alloc failed for size %lu",
                    arena_read(alignment_sizes.wrapping_add(u64::from(i).wrapping_mul(8)), 8),
                );
                buddy_destroy(buddy(), count);
                return (-12_i64).cast_unsigned();
            }
            if ptrs[offset(u64::from(i))] & 0x7 != 0 {
                arena_stdout!(
                    "alignment test: ptr %llx not 8-byte aligned (size %lu)",
                    ptrs[offset(u64::from(i))],
                    arena_read(alignment_sizes.wrapping_add(u64::from(i).wrapping_mul(8)), 8),
                );
                buddy_destroy(buddy(), count);
                return (-22_i64).cast_unsigned();
            }
            i = i.wrapping_add(1);
        }
        let mut i = zero();
        while i < 17 && !may_goto(&mut count) {
            buddy_free(buddy(), ptrs[offset(u64::from(i))], count);
            i = i.wrapping_add(1);
        }
        buddy_destroy(buddy(), count);
        0
    }

    holds!(test_buddy_create, test_buddy_alloc, test_buddy_alloc_free, test_buddy_alloc_multiple, test_buddy_alignment => [LinuxSafe, XDP]);
}

/// `libarena/selftests/test_bitmap.bpf.c`: nine `syscall` programs over
/// bitmaps of `TEST_BITS` (128) bits, two words, with `MID_BIT` 65 and
/// `LAST_BIT` 127, each allocating through `bmp_alloc` (`-ENOMEM` (-12) at a
/// null answer for one bitmap, `goto err` for more), checking the bits the
/// bitmap functions set, clear, combine and compare, and freeing every
/// bitmap through `bmp_free` (`err` frees them all and answers `-EINVAL`
/// (-22)); the `static` functions `test_bmp_setall` (both words to `~0ULL`
/// under `can_loop` from `i = zero`), `test_bitmap_test_and_clear_single` and
/// `test_bitmap_test_and_set_single` read as Rust functions of the block.
#[rustc_macro_transparency = "semiopaque"]
macro bitmap_programs() {
    const TEST_BITS: u64 = 2 * 64;
    const MID_BIT: u32 = 64 + 1;
    const LAST_BIT: u32 = 2 * 64 - 1;

    fn test_bmp_setall(bmp: u64, count: &mut u64) {
        let mut i = zero();
        while i < 2 && !may_goto(count) {
            arena_write(bmp.wrapping_add(u64::from(i).wrapping_mul(8)), 8, !0);
            i = i.wrapping_add(1);
        }
    }

    #[inline(never)]
    fn test_bitmap_alloc_free(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        let bmp = bmp_alloc(TEST_BITS, count);
        if bmp == 0 {
            return (-12_i64).cast_unsigned();
        }
        'err: {
            if !bmp_empty(TEST_BITS, bmp, count) {
                break 'err;
            }
            __bmp_set_bit(LAST_BIT, bmp);
            if !bmp_test_bit(LAST_BIT, bmp) {
                break 'err;
            }
            __bmp_clear_bit(LAST_BIT, bmp);
            if bmp_test_bit(LAST_BIT, bmp) {
                break 'err;
            }
            bmp_free(bmp, count);
            return 0;
        }
        bmp_free(bmp, count);
        (-22_i64).cast_unsigned()
    }

    #[inline(never)]
    fn test_bitmap_bit_ops(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        let bmp = bmp_alloc(TEST_BITS, count);
        if bmp == 0 {
            return (-12_i64).cast_unsigned();
        }
        'err: {
            __bmp_set_bit(0, bmp);
            if !bmp_test_bit(0, bmp) {
                break 'err;
            }
            __bmp_set_bit(MID_BIT, bmp);
            if !bmp_test_bit(MID_BIT, bmp) {
                break 'err;
            }
            __bmp_set_bit(LAST_BIT, bmp);
            if !bmp_test_bit(LAST_BIT, bmp) {
                break 'err;
            }
            if bmp_test_bit(MID_BIT - 1, bmp) {
                break 'err;
            }
            __bmp_clear_bit(MID_BIT, bmp);
            if bmp_test_bit(MID_BIT, bmp) {
                break 'err;
            }
            if !bmp_test_bit(0, bmp) {
                break 'err;
            }
            if !bmp_test_bit(LAST_BIT, bmp) {
                break 'err;
            }
            __bmp_clear_bit(0, bmp);
            __bmp_clear_bit(LAST_BIT, bmp);
            if !bmp_empty(TEST_BITS, bmp, count) {
                break 'err;
            }
            if arena_read(bmp, 8) != 0 {
                break 'err;
            }
            if arena_read(bmp.wrapping_add(8), 8) != 0 {
                break 'err;
            }
            bmp_free(bmp, count);
            return 0;
        }
        bmp_free(bmp, count);
        (-22_i64).cast_unsigned()
    }

    fn test_bitmap_test_and_clear_single(bmp: u64, ind: u64, count: u64) -> bool {
        if bmp_test_and_clear_bit(low32(ind), bmp, count) {
            return false;
        }
        __bmp_set_bit(low32(ind), bmp);
        if !bmp_test_and_clear_bit(low32(ind), bmp, count) {
            return false;
        }
        if bmp_test_bit(low32(ind), bmp) {
            return false;
        }
        if bmp_test_and_clear_bit(low32(ind), bmp, count) {
            return false;
        }
        true
    }

    fn test_bitmap_test_and_set_single(bmp: u64, ind: u64, count: u64) -> bool {
        if bmp_test_and_set_bit(low32(ind), bmp, count) {
            return false;
        }
        if !bmp_test_and_set_bit(low32(ind), bmp, count) {
            return false;
        }
        if !bmp_test_bit(low32(ind), bmp) {
            return false;
        }
        __bmp_clear_bit(low32(ind), bmp);
        if bmp_test_and_set_bit(low32(ind), bmp, count) {
            return false;
        }
        true
    }

    #[inline(never)]
    fn test_bitmap_test_and_clear_bit(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        let bmp = bmp_alloc(TEST_BITS, count);
        if bmp == 0 {
            return (-12_i64).cast_unsigned();
        }
        'err: {
            if !test_bitmap_test_and_clear_single(bmp, 0, count) {
                break 'err;
            }
            if !test_bitmap_test_and_clear_single(bmp, u64::from(MID_BIT), count) {
                break 'err;
            }
            if !test_bitmap_test_and_clear_single(bmp, u64::from(LAST_BIT), count)
            {
                break 'err;
            }
            if !bmp_empty(TEST_BITS, bmp, count) {
                break 'err;
            }
            bmp_free(bmp, count);
            return 0;
        }
        bmp_free(bmp, count);
        (-22_i64).cast_unsigned()
    }

    #[inline(never)]
    fn test_bitmap_test_and_set_bit(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        let bmp = bmp_alloc(TEST_BITS, count);
        if bmp == 0 {
            return (-12_i64).cast_unsigned();
        }
        'err: {
            if !test_bitmap_test_and_set_single(bmp, 0, count) {
                break 'err;
            }
            if !test_bitmap_test_and_set_single(bmp, u64::from(MID_BIT), count) {
                break 'err;
            }
            if !test_bitmap_test_and_set_single(bmp, u64::from(LAST_BIT), count) {
                break 'err;
            }
            bmp_free(bmp, count);
            return 0;
        }
        bmp_free(bmp, count);
        (-22_i64).cast_unsigned()
    }

    #[inline(never)]
    fn test_bitmap_and(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        let src1 = bmp_alloc(TEST_BITS, count);
        let src2 = bmp_alloc(TEST_BITS, count);
        let dst = bmp_alloc(TEST_BITS, count);
        'err: {
            if src1 == 0 || src2 == 0 || dst == 0 {
                break 'err;
            }
            test_bmp_setall(dst, &mut count);
            __bmp_set_bit(0, src1);
            __bmp_set_bit(MID_BIT, src1);
            __bmp_set_bit(LAST_BIT, src1);
            __bmp_set_bit(MID_BIT, src2);
            __bmp_set_bit(LAST_BIT, src2);
            bmp_and(TEST_BITS, dst, src1, src2, count);
            if bmp_test_bit(0, dst) {
                break 'err;
            }
            if !bmp_test_bit(MID_BIT, dst) {
                break 'err;
            }
            if !bmp_test_bit(LAST_BIT, dst) {
                break 'err;
            }
            if arena_read(dst, 8) != 0 {
                break 'err;
            }
            if arena_read(dst.wrapping_add(8), 8)
                != (1_u64 << (MID_BIT % 64)) | (1_u64 << (LAST_BIT % 64))
            {
                break 'err;
            }
            bmp_free(src1, count);
            bmp_free(src2, count);
            bmp_free(dst, count);
            return 0;
        }
        bmp_free(src1, count);
        bmp_free(src2, count);
        bmp_free(dst, count);
        (-22_i64).cast_unsigned()
    }

    #[inline(never)]
    fn test_bitmap_or(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        let src1 = bmp_alloc(TEST_BITS, count);
        let src2 = bmp_alloc(TEST_BITS, count);
        let dst = bmp_alloc(TEST_BITS, count);
        'err: {
            if src1 == 0 || src2 == 0 || dst == 0 {
                break 'err;
            }
            test_bmp_setall(dst, &mut count);
            __bmp_set_bit(0, src1);
            __bmp_set_bit(LAST_BIT, src1);
            __bmp_set_bit(MID_BIT, src2);
            __bmp_set_bit(LAST_BIT, src2);
            bmp_or(TEST_BITS, dst, src1, src2, count);
            if !bmp_test_bit(0, dst) {
                break 'err;
            }
            if !bmp_test_bit(MID_BIT, dst) {
                break 'err;
            }
            if !bmp_test_bit(LAST_BIT, dst) {
                break 'err;
            }
            if arena_read(dst, 8) != 1 {
                break 'err;
            }
            if arena_read(dst.wrapping_add(8), 8)
                != (1_u64 << (MID_BIT % 64)) | (1_u64 << (LAST_BIT % 64))
            {
                break 'err;
            }
            bmp_free(src1, count);
            bmp_free(src2, count);
            bmp_free(dst, count);
            return 0;
        }
        bmp_free(src1, count);
        bmp_free(src2, count);
        bmp_free(dst, count);
        (-22_i64).cast_unsigned()
    }

    #[inline(never)]
    fn test_bitmap_subset(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        let big = bmp_alloc(TEST_BITS, count);
        let small = bmp_alloc(TEST_BITS, count);
        'err: {
            if big == 0 || small == 0 {
                break 'err;
            }
            if !bmp_subset(TEST_BITS, big, small, count) {
                break 'err;
            }
            __bmp_set_bit(0, small);
            if bmp_subset(TEST_BITS, big, small, count) {
                break 'err;
            }
            __bmp_set_bit(0, big);
            if !bmp_subset(TEST_BITS, big, small, count) {
                break 'err;
            }
            __bmp_set_bit(LAST_BIT, small);
            if bmp_subset(TEST_BITS, big, small, count) {
                break 'err;
            }
            __bmp_set_bit(LAST_BIT, big);
            __bmp_set_bit(MID_BIT, big);
            if !bmp_subset(TEST_BITS, big, small, count) {
                break 'err;
            }
            if bmp_subset(TEST_BITS, small, big, count) {
                break 'err;
            }
            bmp_free(big, count);
            bmp_free(small, count);
            return 0;
        }
        bmp_free(big, count);
        bmp_free(small, count);
        (-22_i64).cast_unsigned()
    }

    #[inline(never)]
    fn test_bitmap_intersects(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        let arg1 = bmp_alloc(TEST_BITS, count);
        let arg2 = bmp_alloc(TEST_BITS, count);
        'err: {
            if arg1 == 0 || arg2 == 0 {
                break 'err;
            }
            if bmp_intersects(TEST_BITS, arg1, arg2, count) {
                break 'err;
            }
            __bmp_set_bit(0, arg1);
            __bmp_set_bit(MID_BIT, arg2);
            if bmp_intersects(TEST_BITS, arg1, arg2, count) {
                break 'err;
            }
            __bmp_set_bit(LAST_BIT, arg1);
            __bmp_set_bit(LAST_BIT, arg2);
            if !bmp_intersects(TEST_BITS, arg1, arg2, count) {
                break 'err;
            }
            bmp_free(arg1, count);
            bmp_free(arg2, count);
            return 0;
        }
        bmp_free(arg1, count);
        bmp_free(arg2, count);
        (-22_i64).cast_unsigned()
    }

    #[inline(never)]
    fn test_bitmap_copy(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        let arg1 = bmp_alloc(TEST_BITS, count);
        let arg2 = bmp_alloc(TEST_BITS, count);
        'err: {
            if arg1 == 0 || arg2 == 0 {
                break 'err;
            }
            __bmp_set_bit(0, arg1);
            __bmp_set_bit(MID_BIT, arg1);
            __bmp_set_bit(1, arg2);
            __bmp_set_bit(MID_BIT + 2, arg2);
            bmp_copy(TEST_BITS, arg2, arg1, count);
            if !bmp_subset(TEST_BITS, arg1, arg2, count)
                || !bmp_subset(TEST_BITS, arg2, arg1, count)
            {
                break 'err;
            }
            bmp_free(arg1, count);
            bmp_free(arg2, count);
            return 0;
        }
        bmp_free(arg1, count);
        bmp_free(arg2, count);
        (-22_i64).cast_unsigned()
    }

    holds!(test_bitmap_alloc_free, test_bitmap_bit_ops, test_bitmap_test_and_clear_bit, test_bitmap_test_and_set_bit, test_bitmap_and, test_bitmap_or, test_bitmap_subset, test_bitmap_intersects, test_bitmap_copy => [LinuxSafe, XDP]);
}

/// `libarena/selftests/test_parallel_bitmap.bpf.c`: the parallel program
/// `parallel_test_bitmap` that `prog_tests/libarena.c` runs as `__enabled`,
/// `__init`, the workers `__0` and `__1` side by side, and `__fini`, over
/// the `.bss` globals `bitmap` (an arena pointer), `started` and
/// `test_abort` (`volatile`), which the global functions reach with no
/// parameter, `static` items of the scope of the object file.
/// `bitmap_tests_enabled()` answers `true` under `ENABLE_ATOMICS_TESTS` on
/// x86. The `__weak` global function `bitmap_wait_for_start` adds 1 to
/// `started` (`__sync_fetch_and_add`, a plain atomic) and waits under
/// `can_loop` up to `TEST_BITMAP_SYNC_SPINS` (`BPF_MAX_LOOPS`, `8 * 1024 *
/// 1024`) steps for `TEST_BITMAP_THREADS` (2) workers (`-EINTR` (-4) at
/// `test_abort`, `-ETIMEDOUT` (-110) past the steps); the `__weak` global
/// function `bitmap_test_bit_sequence` runs the bit functions on one bit of
/// `bitmap` (`-EINVAL` (-22) at an answer off the expected one); the worker
/// of parity `p` runs it on every second bit of the `TEST_BITMAP_BITS` (128)
/// from `p` and clears them again, `TEST_BITMAP_ITERS` (`10 * 1000 * 1000`)
/// times under `can_loop` or up to `test_abort`.
#[rustc_macro_transparency = "semiopaque"]
macro parallel_bitmap_programs() {
    static mut BITMAP: u64 = 0;
    static mut STARTED: u64 = 0;
    static mut TEST_ABORT: bool = false;

    #[inline(always)]
    fn bitmap() -> u64 {
        load64((&raw const BITMAP).cast(), 0)
    }

    #[inline(always)]
    fn test_abort() -> bool {
        load8((&raw const TEST_ABORT).cast(), 0) != 0
    }

    #[inline(always)]
    fn bitmap_tests_enabled() -> bool {
        true
    }

    #[inline(never)]
    fn bitmap_wait_for_start(mut count: u64) -> i32 {
        global();
        // SAFETY: the atomic adds to the 8 bytes of the `.bss` global.
        unsafe { AtomicU64::from_ptr(&raw mut STARTED) }.fetch_add(1, Relaxed);
        let mut i = u64::from(zero());
        while i < 8 * 1024 * 1024 && !may_goto(&mut count) {
            if test_abort() {
                return -4;
            }
            if load64((&raw const STARTED).cast(), 0) >= 2 {
                return 0;
            }
            i = i.wrapping_add(1);
        }
        store8((&raw mut TEST_ABORT).cast(), 0, 1);
        -110
    }

    #[inline(never)]
    fn bitmap_test_bit_sequence(bit: u32, count: u64) -> i32 {
        global();
        if bmp_test_and_clear_bit(bit, bitmap(), count) {
            return -22;
        }
        if bmp_test_and_set_bit(bit, bitmap(), count) {
            return -22;
        }
        if !bmp_test_bit(bit, bitmap()) {
            return -22;
        }
        if !bmp_test_and_set_bit(bit, bitmap(), count) {
            return -22;
        }
        if !bmp_test_bit(bit, bitmap()) {
            return -22;
        }
        if !bmp_test_and_clear_bit(bit, bitmap(), count) {
            return -22;
        }
        if bmp_test_bit(bit, bitmap()) {
            return -22;
        }
        if bmp_test_and_clear_bit(bit, bitmap(), count) {
            return -22;
        }
        bmp_set_bit(bit, bitmap(), count);
        if !bmp_test_bit(bit, bitmap()) {
            return -22;
        }
        bmp_clear_bit(bit, bitmap(), count);
        if bmp_test_bit(bit, bitmap()) {
            return -22;
        }
        bmp_set_bit(bit, bitmap(), count);
        if !bmp_test_bit(bit, bitmap()) {
            return -22;
        }
        0
    }

    fn bitmap_test_reset_single(parity: i32, count: &mut u64) {
        let mut bit = parity.cast_unsigned();
        while bit < 2 * 64 && !may_goto(count) {
            bmp_clear_bit(bit, bitmap(), *count);
            bit = bit.wrapping_add(2);
        }
    }

    fn bitmap_test_common_single(parity: i32, count: &mut u64) -> i32 {
        let mut bit = parity.cast_unsigned();
        while bit < 2 * 64 && !may_goto(count) {
            if test_abort() {
                return -4;
            }
            let ret = bitmap_test_bit_sequence(bit, *count);
            if ret != 0 {
                store8((&raw mut TEST_ABORT).cast(), 0, 1);
                return ret;
            }
            bit = bit.wrapping_add(2);
        }
        0
    }

    fn bitmap_test_common(parity: i32, count: &mut u64) -> i32 {
        let _arena = &raw const ARENA;
        let ret = bitmap_wait_for_start(*count);
        if ret != 0 {
            return ret;
        }
        let mut i = zero();
        while i < 10 * 1000 * 1000 && !may_goto(count) {
            let ret = bitmap_test_common_single(parity, count);
            if ret != 0 {
                return ret;
            }
            if test_abort() {
                break;
            }
            bitmap_test_reset_single(parity, count);
            i = i.wrapping_add(1);
        }
        0
    }

    #[inline(never)]
    fn parallel_test_bitmap__enabled(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        if bitmap_tests_enabled() { 0 } else { (-95_i64).cast_unsigned() }
    }

    #[inline(never)]
    fn parallel_test_bitmap__init(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        store64((&raw mut BITMAP).cast(), 0, bmp_alloc(2 * 64, count));
        if bitmap() == 0 {
            return (-12_i64).cast_unsigned();
        }
        0
    }

    #[inline(never)]
    fn parallel_test_bitmap__fini(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        let ret = 0;
        if bitmap() == 0 {
            return (-22_i64).cast_unsigned();
        }
        bmp_free(bitmap(), count);
        store64((&raw mut BITMAP).cast(), 0, 0);
        ret
    }

    #[inline(never)]
    fn parallel_test_bitmap__0(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        i64::from(bitmap_test_common(0, &mut count)).cast_unsigned()
    }

    #[inline(never)]
    fn parallel_test_bitmap__1(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        i64::from(bitmap_test_common(1, &mut count)).cast_unsigned()
    }

    holds!(parallel_test_bitmap__enabled => [LinuxSafe, XDP]);
    holds!(parallel_test_bitmap__init, parallel_test_bitmap__fini, parallel_test_bitmap__0, parallel_test_bitmap__1 => [LinuxSafe, XDP]);
}

/// `libarena/selftests/test_spmc.bpf.c`: six `syscall` programs over one
/// queue from `spmc_create` (1 at a null answer): `test_spmc_remove_empty`
/// and `test_spmc_steal_empty` expect `-ENOENT` (-2) from an empty queue;
/// `test_spmc_steal_one` and `test_spmc_remove_one` push 10 values one at a
/// time under `can_loop` and steal or pop each back (1, 2 or 3 at an error
/// or a value off the pushed one); `test_spmc_remove_many` and
/// `test_spmc_steal_many` push 500 values and pop them back in reverse
/// order or steal them in order, printing `"%s:%d error %d\n"` and
/// `"%s:%d expected %llu found %llu\n"` (`"%s:%d expected %d found %llu\n"`
/// for the steals) with `__func__` and the line of the message, and destroy
/// the queue.
#[rustc_macro_transparency = "semiopaque"]
macro spmc_programs() {
    #[inline(never)]
    fn test_spmc_remove_empty(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        let mut val: u64 = 0;
        let spmc = spmc_create(count);
        if spmc == 0 {
            return 1;
        }
        let ret = spmc_owned_remove(spmc, &raw mut val);
        if ret != -2 {
            return 1;
        }
        spmc_destroy(spmc, count);
        0
    }

    #[inline(never)]
    fn test_spmc_steal_empty(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        let mut val: u64 = 0;
        let spmc = spmc_create(count);
        if spmc == 0 {
            return 1;
        }
        let ret = spmc_steal(spmc, &raw mut val);
        if ret != -2 {
            return 1;
        }
        spmc_destroy(spmc, count);
        0
    }

    #[inline(never)]
    fn test_spmc_steal_one(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        let mut newval: u64 = 0;
        let spmc = spmc_create(count);
        if spmc == 0 {
            return 1;
        }
        let mut i: i32 = 0;
        while i < 10 && !may_goto(&mut count) {
            let val = i64::from(i).cast_unsigned();
            let ret = spmc_owned_add(spmc, val, count);
            if ret != 0 {
                return 1;
            }
            let ret = spmc_steal(spmc, &raw mut newval);
            if ret != 0 {
                return 2;
            }
            if val != newval {
                return 3;
            }
            i += 1;
        }
        spmc_destroy(spmc, count);
        0
    }

    #[inline(never)]
    fn test_spmc_remove_one(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        let mut newval: u64 = 0;
        let spmc = spmc_create(count);
        if spmc == 0 {
            return 1;
        }
        let mut i: i32 = 0;
        while i < 10 && !may_goto(&mut count) {
            let val = i64::from(i).cast_unsigned();
            let ret = spmc_owned_add(spmc, val, count);
            if ret != 0 {
                return 1;
            }
            let ret = spmc_owned_remove(spmc, &raw mut newval);
            if ret != 0 {
                return 2;
            }
            if val != newval {
                return 3;
            }
            i += 1;
        }
        spmc_destroy(spmc, count);
        0
    }

    #[inline(never)]
    fn test_spmc_remove_many(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        let mut newval: u64 = 0;
        let spmc = spmc_create(count);
        if spmc == 0 {
            return 1;
        }
        let mut i: i32 = 0;
        while i < 500 && !may_goto(&mut count) {
            let val = i64::from(i).cast_unsigned();
            let ret = spmc_owned_add(spmc, val, count);
            if ret != 0 {
                arena_stderr!(
                    "%s:%d error %d\n",
                    rodata("test_spmc_remove_many\0"),
                    133,
                    i64::from(ret).cast_unsigned(),
                );
                return 1;
            }
            i += 1;
        }
        let mut i: i32 = 0;
        while i < 500 && !may_goto(&mut count) {
            let ret = spmc_owned_remove(spmc, &raw mut newval);
            if ret != 0 {
                arena_stderr!(
                    "%s:%d error %d\n",
                    rodata("test_spmc_remove_many\0"),
                    141,
                    i64::from(ret).cast_unsigned(),
                );
                return 1;
            }
            let expected = i64::from(500 - 1 - i).cast_unsigned();
            if newval != expected {
                arena_stderr!(
                    "%s:%d expected %llu found %llu\n",
                    rodata("test_spmc_remove_many\0"),
                    147,
                    expected,
                    newval,
                );
                return 1;
            }
            i += 1;
        }
        spmc_destroy(spmc, count);
        0
    }

    #[inline(never)]
    fn test_spmc_steal_many(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        let mut newval: u64 = 0;
        let spmc = spmc_create(count);
        if spmc == 0 {
            return 1;
        }
        let mut i: i32 = 0;
        while i < 500 && !may_goto(&mut count) {
            let val = i64::from(i).cast_unsigned();
            let ret = spmc_owned_add(spmc, val, count);
            if ret != 0 {
                arena_stderr!(
                    "%s:%d error %d\n",
                    rodata("test_spmc_steal_many\0"),
                    173,
                    i64::from(ret).cast_unsigned(),
                );
                return 1;
            }
            i += 1;
        }
        let mut i: i32 = 0;
        while i < 500 && !may_goto(&mut count) {
            let ret = spmc_steal(spmc, &raw mut newval);
            if ret != 0 {
                arena_stderr!(
                    "%s:%d error %d\n",
                    rodata("test_spmc_steal_many\0"),
                    181,
                    i64::from(ret).cast_unsigned(),
                );
                return 1;
            }
            if newval != i64::from(i).cast_unsigned() {
                arena_stderr!(
                    "%s:%d expected %d found %llu\n",
                    rodata("test_spmc_steal_many\0"),
                    186,
                    i64::from(i).cast_unsigned(),
                    newval,
                );
                return 1;
            }
            i += 1;
        }
        spmc_destroy(spmc, count);
        0
    }

    holds!(test_spmc_remove_empty, test_spmc_steal_empty, test_spmc_steal_one, test_spmc_remove_one, test_spmc_remove_many, test_spmc_steal_many => [LinuxSafe, XDP]);
}

/// `libarena/selftests/test_parallel_spmc.bpf.c`: the three parallel
/// programs `DEFINE_PARALLEL_SPMC_TEST(prefix, expected_total)` spells
/// (`parallel_test_spmc_<prefix>__enabled`, `__init` through
/// `spmc_common_init(expected_total)`, `__fini` through `spmc_common_fini`,
/// the owner `__0` and the two stealers `__1` and `__2`) for `singleval`
/// (`TEST_SPMC_SINGLEVAL_ITERS` 64), `resize` (`TEST_SPMC_RESIZE_TOTAL`,
/// `TEST_SPMC_RESIZE_PREFILL` 511 plus `TEST_SPMC_RESIZE_TAIL` 512) and
/// `burst` (`TEST_SPMC_BURST_TOTAL`, `TEST_SPMC_BURST_ROUNDS` 4 by
/// `TEST_SPMC_BURST_BURST` 64), over one queue `spmc`, the arena global
/// `seen` (`TEST_SPMC_MAX_VALUES` 1024 counters) and the `.bss` globals
/// `owner_epoch`, `stealer_epoch`, `test_abort`, `expected_total`,
/// `total_seen`, `pops`, `steals`, `stealers_started` and `round_steals`,
/// `static` items of the scope of the object file, which the global
/// functions reach with no parameter; `__sync_fetch_and_add` on a `.bss`
/// global whose answer the program leaves unread reads as the plain atomic
/// `sync_fetch_and_add` of the scope, and on `seen` as the fetching arena
/// atomic. Every wait runs under `can_loop` up to `TEST_SPMC_SYNC_SPINS`
/// (`BPF_MAX_LOOPS`, `8 * 1024 * 1024`) steps, `-EINTR` (-4) at
/// `test_abort` and `-ETIMEDOUT` (-110) past the steps; the stealer epoch of
/// an owner epoch is its double (`STEALER_EPOCH`, `TEST_SPMC_STEALERS` 2);
/// `spmc_waste_time` spins `TEST_SPMC_WASTE_ROUNDS` (`1UL << 12`) writes of
/// a frame local. `spmc_tests_enabled()` answers `true` under
/// `ENABLE_ATOMICS_TESTS` on x86.
#[rustc_macro_transparency = "semiopaque"]
macro parallel_spmc_programs() {
    static mut SEEN: u64 = 0;
    static mut SPMC: u64 = 0;
    static mut OWNER_EPOCH: u64 = 0;
    static mut STEALER_EPOCH: u64 = 0;
    static mut TEST_ABORT: bool = false;
    static mut EXPECTED_TOTAL: u64 = 0;
    static mut TOTAL_SEEN: u64 = 0;
    static mut POPS: u64 = 0;
    static mut STEALS: u64 = 0;
    static mut STEALERS_STARTED: u64 = 0;
    static mut ROUND_STEALS: u64 = 0;

    #[inline(always)]
    fn seen() -> u64 {
        load64((&raw const SEEN).cast(), 0)
    }

    #[inline(always)]
    fn spmc() -> u64 {
        load64((&raw const SPMC).cast(), 0)
    }

    #[inline(always)]
    fn test_abort() -> bool {
        load8((&raw const TEST_ABORT).cast(), 0) != 0
    }

    /// `__sync_fetch_and_add(p, value)` on a `.bss` global whose answer the
    /// program leaves unread: a plain atomic add.
    #[inline(always)]
    fn sync_fetch_and_add(p: *mut u64, value: u64) {
        // SAFETY: `p` points to the 8 bytes of a `.bss` global of the scope.
        unsafe { AtomicU64::from_ptr(p) }.fetch_add(value, Relaxed);
    }

    #[inline(always)]
    fn spmc_tests_enabled() -> bool {
        true
    }

    fn spmc_common_init(total: u64, count: &mut u64) -> i32 {
        if total > 1024 {
            return -7;
        }
        store64((&raw mut OWNER_EPOCH).cast(), 0, 0);
        store64((&raw mut STEALER_EPOCH).cast(), 0, 0);
        store8((&raw mut TEST_ABORT).cast(), 0, 0);
        store64((&raw mut EXPECTED_TOTAL).cast(), 0, total);
        store64((&raw mut TOTAL_SEEN).cast(), 0, 0);
        store64((&raw mut POPS).cast(), 0, 0);
        store64((&raw mut STEALS).cast(), 0, 0);
        store64((&raw mut STEALERS_STARTED).cast(), 0, 0);
        store64((&raw mut ROUND_STEALS).cast(), 0, 0);
        let mut i = u64::from(zero());
        while i < 1024 && !may_goto(count) {
            arena_write(seen().wrapping_add(i.wrapping_mul(8)), 8, 0);
            i = i.wrapping_add(1);
        }
        store64((&raw mut SPMC).cast(), 0, spmc_create(*count));
        if spmc() == 0 {
            return -12;
        }
        0
    }

    fn spmc_common_fini(count: u64) -> i32 {
        let ret = spmc_destroy(spmc(), count);
        store64((&raw mut SPMC).cast(), 0, 0);
        ret
    }

    #[inline(never)]
    fn spmc_quiesce_on_owner(epoch: u64, mut count: u64) -> i32 {
        global();
        let mut i = u64::from(zero());
        while i < 8 * 1024 * 1024 && !may_goto(&mut count) {
            if test_abort() {
                return -4;
            }
            if load64((&raw const OWNER_EPOCH).cast(), 0) >= epoch {
                return 0;
            }
            i = i.wrapping_add(1);
        }
        store8((&raw mut TEST_ABORT).cast(), 0, 1);
        -110
    }

    #[inline(never)]
    fn spmc_quiesce_on_stealer(epoch: u64, mut count: u64) -> i32 {
        global();
        let mut err = -110;
        let target = epoch.wrapping_mul(2);
        let mut i = zero();
        while i < 8 * 1024 * 1024 && !may_goto(&mut count) {
            if test_abort() {
                err = -4;
                break;
            }
            let cur = load64((&raw const STEALER_EPOCH).cast(), 0);
            if cur > target {
                err = -22;
                store8((&raw mut TEST_ABORT).cast(), 0, 1);
                break;
            }
            if cur == target {
                return 0;
            }
            i = i.wrapping_add(1);
        }
        store8((&raw mut TEST_ABORT).cast(), 0, 1);
        err
    }

    fn spmc_update_stats(val: u64, owner: bool) -> i32 {
        let total = load64((&raw const EXPECTED_TOTAL).cast(), 0);
        if val >= total || val >= 1024 {
            store8((&raw mut TEST_ABORT).cast(), 0, 1);
            return -22;
        }
        if arena_fetch_add(seen().wrapping_add(val.wrapping_mul(8)), 8, 1) != 0 {
            store8((&raw mut TEST_ABORT).cast(), 0, 1);
            return -22;
        }
        sync_fetch_and_add(&raw mut TOTAL_SEEN, 1);
        if owner {
            sync_fetch_and_add(&raw mut POPS, 1);
        } else {
            sync_fetch_and_add(&raw mut STEALS, 1);
        }
        0
    }

    fn spmc_validate_owner_empty() -> i32 {
        let mut val: u64 = 0;
        let ret = spmc_owned_remove(spmc(), &raw mut val);
        if ret != -2 {
            store8((&raw mut TEST_ABORT).cast(), 0, 1);
            return if ret != 0 { ret } else { -22 };
        }
        0
    }

    #[inline(never)]
    fn spmc_validate_all_seen(mut count: u64) -> i32 {
        global();
        let total = load64((&raw const EXPECTED_TOTAL).cast(), 0);
        'err: {
            if load64((&raw const TOTAL_SEEN).cast(), 0) != total {
                break 'err;
            }
            if load64((&raw const POPS).cast(), 0)
                .wrapping_add(load64((&raw const STEALS).cast(), 0))
                != total
            {
                break 'err;
            }
            let mut i = u64::from(zero());
            while i < total && !may_goto(&mut count) {
                if arena_read(seen().wrapping_add((i % 1024).wrapping_mul(8)), 8)
                    != 1
                {
                    break 'err;
                }
                i = i.wrapping_add(1);
            }
            return 0;
        }
        store8((&raw mut TEST_ABORT).cast(), 0, 1);
        -22
    }

    #[inline(never)]
    fn spmc_singleval_tryconsume(expected: u64, steal: bool, mut count: u64) -> i32 {
        global();
        let mut val: u64 = 0;
        while !may_goto(&mut count) {
            let ret = if steal {
                spmc_steal(spmc(), &raw mut val)
            } else {
                spmc_owned_remove(spmc(), &raw mut val)
            };
            if ret == 0 {
                if val != expected {
                    return -22;
                }
                let ret = spmc_update_stats(val, !steal);
                if ret != 0 {
                    return ret;
                }
                return 0;
            }
            if ret != -11 {
                return if ret == -2 { 0 } else { ret };
            }
        }
        -22
    }

    fn spmc_singleval_owner(count: &mut u64) -> i32 {
        'err: {
            let mut i = u64::from(zero());
            while i < 64 && !may_goto(count) {
                if spmc_quiesce_on_stealer(i, *count) != 0 {
                    break 'err;
                }
                if spmc_owned_add(spmc(), i, *count) != 0 {
                    break 'err;
                }
                sync_fetch_and_add(&raw mut OWNER_EPOCH, 1);
                if spmc_singleval_tryconsume(i, false, *count) != 0 {
                    break 'err;
                }
                if spmc_quiesce_on_stealer(i.wrapping_add(1), *count) != 0 {
                    break 'err;
                }
                i = i.wrapping_add(1);
            }
            let ret = spmc_validate_owner_empty();
            if ret != 0 {
                return ret;
            }
            return spmc_validate_all_seen(*count);
        }
        store8((&raw mut TEST_ABORT).cast(), 0, 1);
        -22
    }

    fn spmc_singleval_stealer(count: &mut u64) -> i32 {
        'err: {
            let mut i = u64::from(zero());
            while i < 64 && !may_goto(count) {
                if spmc_quiesce_on_owner(i.wrapping_add(1), *count) != 0 {
                    break 'err;
                }
                if spmc_singleval_tryconsume(i, true, *count) != 0 {
                    break 'err;
                }
                sync_fetch_and_add(&raw mut STEALER_EPOCH, 1);
                i = i.wrapping_add(1);
            }
            return 0;
        }
        store8((&raw mut TEST_ABORT).cast(), 0, 1);
        -22
    }

    #[inline(never)]
    fn spmc_wait_for_stealers_to_start(target: u64, mut count: u64) -> i32 {
        global();
        let mut i = u64::from(zero());
        while i < 8 * 1024 * 1024 && !may_goto(&mut count) {
            if test_abort() {
                return -4;
            }
            if load64((&raw const STEALERS_STARTED).cast(), 0) >= target {
                return 0;
            }
            i = i.wrapping_add(1);
        }
        store8((&raw mut TEST_ABORT).cast(), 0, 1);
        -110
    }

    #[inline(never)]
    fn spmc_waste_time(mut count: u64) {
        global();
        let mut i = zero().cast_signed();
        while i64::from(i).cast_unsigned() < 1 << 12 && !may_goto(&mut count) {
            let _j = i.wrapping_mul(17).wrapping_add(23);
            i = i.wrapping_add(1);
        }
    }

    fn spmc_resize_owner(count: &mut u64) -> i32 {
        let mut resized = false;
        let mut i = u64::from(zero());
        while i < (128 << 2) - 1 && !may_goto(count) {
            let ret = spmc_owned_add(spmc(), i, *count);
            if ret != 0 {
                store8((&raw mut TEST_ABORT).cast(), 0, 1);
                return ret;
            }
            i = i.wrapping_add(1);
        }
        sync_fetch_and_add(&raw mut OWNER_EPOCH, 1);
        let ret = spmc_wait_for_stealers_to_start(3 - 1, *count);
        if ret != 0 {
            return ret;
        }
        let mut i: u64 = (128 << 2) - 1;
        while i < (128 << 2) - 1 + (128 << 2) && !may_goto(count) {
            let ret = spmc_owned_add(spmc(), i, *count);
            if ret != 0 {
                store8((&raw mut TEST_ABORT).cast(), 0, 1);
                return ret;
            }
            if arena_read(arena_read(spmc(), 8).wrapping_add(8), 8) > 2 {
                resized = true;
            }
            i = i.wrapping_add(1);
        }
        if !resized {
            store8((&raw mut TEST_ABORT).cast(), 0, 1);
            return -22;
        }
        sync_fetch_and_add(&raw mut OWNER_EPOCH, 1);
        let ret = spmc_quiesce_on_stealer(1, *count);
        if ret != 0 {
            return ret;
        }
        let ret = spmc_validate_owner_empty();
        if ret != 0 {
            return ret;
        }
        spmc_validate_all_seen(*count)
    }

    fn spmc_resize_stealer(count: &mut u64) -> i32 {
        let mut owner_done = false;
        let mut val: u64 = 0;
        let _arena = &raw const ARENA;
        let ret = spmc_quiesce_on_owner(1, *count);
        if ret != 0 {
            return ret;
        }
        sync_fetch_and_add(&raw mut STEALERS_STARTED, 1);
        while !may_goto(count) {
            spmc_waste_time(*count);
            if test_abort() {
                return -4;
            }
            let ret = spmc_steal(spmc(), &raw mut val);
            if ret == 0 {
                let ret = spmc_update_stats(val, false);
                if ret != 0 {
                    return ret;
                }
                continue;
            }
            if ret == -11 {
                continue;
            }
            if ret == -2 {
                if owner_done {
                    break;
                }
                owner_done = load64((&raw const OWNER_EPOCH).cast(), 0) >= 2;
                continue;
            }
            store8((&raw mut TEST_ABORT).cast(), 0, 1);
            return ret;
        }
        sync_fetch_and_add(&raw mut STEALER_EPOCH, 1);
        0
    }

    fn spmc_wait_for_round_steals(target: u64, count: &mut u64) -> i32 {
        let _arena = &raw const ARENA;
        let mut i = u64::from(zero());
        while i < 8 * 1024 * 1024 && !may_goto(count) {
            if test_abort() {
                return -4;
            }
            if load64((&raw const ROUND_STEALS).cast(), 0) >= target {
                return 0;
            }
            i = i.wrapping_add(1);
        }
        store8((&raw mut TEST_ABORT).cast(), 0, 1);
        -110
    }

    #[inline(never)]
    fn spmc_burst_owner_round(round: u64, mut count: u64) -> i32 {
        global();
        let mut val: u64 = 0;
        let base = round.wrapping_mul(64);
        store64((&raw mut ROUND_STEALS).cast(), 0, 0);
        let mut i = u64::from(zero());
        while i < 64 && !may_goto(&mut count) {
            let ret = spmc_owned_add(spmc(), base.wrapping_add(i), count);
            if ret != 0 {
                return ret;
            }
            i = i.wrapping_add(1);
        }
        sync_fetch_and_add(&raw mut OWNER_EPOCH, 1);
        let ret = spmc_wait_for_round_steals(64 / 2, &mut count);
        if ret == -4 || ret == -110 {
            return ret;
        }
        sync_fetch_and_add(&raw mut OWNER_EPOCH, 1);
        let ret = spmc_quiesce_on_stealer(round.wrapping_add(1), count);
        if ret != 0 {
            return ret;
        }
        let stolen = load64((&raw const ROUND_STEALS).cast(), 0);
        if stolen > 64 {
            return -22;
        }
        let mut i = u64::from(zero());
        while i < 64_u64.wrapping_sub(stolen) && !may_goto(&mut count) {
            let ret = spmc_owned_remove(spmc(), &raw mut val);
            if ret != 0 {
                return ret;
            }
            let expected = base.wrapping_add(64).wrapping_sub(1).wrapping_sub(i);
            if val != expected {
                return -22;
            }
            let ret = spmc_update_stats(val, true);
            if ret != 0 {
                store8((&raw mut TEST_ABORT).cast(), 0, 1);
                return -22;
            }
            i = i.wrapping_add(1);
        }
        let ret = spmc_validate_owner_empty();
        if ret != 0 {
            return ret;
        }
        0
    }

    fn spmc_burst_owner(count: &mut u64) -> i32 {
        let _arena = &raw const ARENA;
        'err: {
            let mut round = u64::from(zero());
            while round < 4 && !may_goto(count) {
                if spmc_burst_owner_round(round, *count) != 0 {
                    break 'err;
                }
                round = round.wrapping_add(1);
            }
            return spmc_validate_all_seen(*count);
        }
        store8((&raw mut TEST_ABORT).cast(), 0, 1);
        -22
    }

    fn spmc_burst_stealer(count: &mut u64) -> i32 {
        let mut val: u64 = 0;
        let _arena = &raw const ARENA;
        let mut round = u64::from(zero());
        while round < 4 && !may_goto(count) {
            let active_epoch = round.wrapping_mul(2).wrapping_add(1);
            let ret = spmc_quiesce_on_owner(active_epoch, *count);
            if ret != 0 {
                return ret;
            }
            while load64((&raw const OWNER_EPOCH).cast(), 0) == active_epoch
                && !may_goto(count)
            {
                if test_abort() {
                    return -4;
                }
                let ret = spmc_steal(spmc(), &raw mut val);
                if ret == 0 {
                    let ret = spmc_update_stats(val, false);
                    if ret != 0 {
                        return ret;
                    }
                    sync_fetch_and_add(&raw mut ROUND_STEALS, 1);
                    continue;
                }
                if ret == -11 || ret == -2 {
                    continue;
                }
                store8((&raw mut TEST_ABORT).cast(), 0, 1);
                return ret;
            }
            sync_fetch_and_add(&raw mut STEALER_EPOCH, 1);
            round = round.wrapping_add(1);
        }
        0
    }

    #[inline(never)]
    fn parallel_test_spmc_singleval__enabled(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        if spmc_tests_enabled() { 0 } else { (-95_i64).cast_unsigned() }
    }

    #[inline(never)]
    fn parallel_test_spmc_singleval__init(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        i64::from(spmc_common_init(64, &mut count)).cast_unsigned()
    }

    #[inline(never)]
    fn parallel_test_spmc_singleval__fini(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        i64::from(spmc_common_fini(count)).cast_unsigned()
    }

    #[inline(never)]
    fn parallel_test_spmc_singleval__0(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        i64::from(spmc_singleval_owner(&mut count)).cast_unsigned()
    }

    #[inline(never)]
    fn parallel_test_spmc_singleval__1(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        i64::from(spmc_singleval_stealer(&mut count)).cast_unsigned()
    }

    #[inline(never)]
    fn parallel_test_spmc_singleval__2(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        i64::from(spmc_singleval_stealer(&mut count)).cast_unsigned()
    }

    #[inline(never)]
    fn parallel_test_spmc_resize__enabled(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        if spmc_tests_enabled() { 0 } else { (-95_i64).cast_unsigned() }
    }

    #[inline(never)]
    fn parallel_test_spmc_resize__init(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        i64::from(spmc_common_init((128 << 2) - 1 + (128 << 2), &mut count))
            .cast_unsigned()
    }

    #[inline(never)]
    fn parallel_test_spmc_resize__fini(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        i64::from(spmc_common_fini(count)).cast_unsigned()
    }

    #[inline(never)]
    fn parallel_test_spmc_resize__0(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        i64::from(spmc_resize_owner(&mut count)).cast_unsigned()
    }

    #[inline(never)]
    fn parallel_test_spmc_resize__1(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        i64::from(spmc_resize_stealer(&mut count)).cast_unsigned()
    }

    #[inline(never)]
    fn parallel_test_spmc_resize__2(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        i64::from(spmc_resize_stealer(&mut count)).cast_unsigned()
    }

    #[inline(never)]
    fn parallel_test_spmc_burst__enabled(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        if spmc_tests_enabled() { 0 } else { (-95_i64).cast_unsigned() }
    }

    #[inline(never)]
    fn parallel_test_spmc_burst__init(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        i64::from(spmc_common_init(4 * 64, &mut count)).cast_unsigned()
    }

    #[inline(never)]
    fn parallel_test_spmc_burst__fini(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        i64::from(spmc_common_fini(count)).cast_unsigned()
    }

    #[inline(never)]
    fn parallel_test_spmc_burst__0(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        i64::from(spmc_burst_owner(&mut count)).cast_unsigned()
    }

    #[inline(never)]
    fn parallel_test_spmc_burst__1(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        i64::from(spmc_burst_stealer(&mut count)).cast_unsigned()
    }

    #[inline(never)]
    fn parallel_test_spmc_burst__2(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        i64::from(spmc_burst_stealer(&mut count)).cast_unsigned()
    }

    holds!(
        parallel_test_spmc_singleval__enabled,
        parallel_test_spmc_resize__enabled,
        parallel_test_spmc_burst__enabled,
        => [LinuxSafe, XDP]
    );
    holds!(parallel_test_spmc_singleval__init, parallel_test_spmc_singleval__fini, parallel_test_spmc_singleval__0, parallel_test_spmc_singleval__1, parallel_test_spmc_singleval__2, parallel_test_spmc_resize__init, parallel_test_spmc_resize__fini, parallel_test_spmc_resize__0, parallel_test_spmc_resize__1, parallel_test_spmc_resize__2, parallel_test_spmc_burst__init, parallel_test_spmc_burst__fini, parallel_test_spmc_burst__0, parallel_test_spmc_burst__1, parallel_test_spmc_burst__2 => [LinuxSafe, XDP]);
}

/// `libarena/selftests/test_rbtree.bpf.c`: sixteen `syscall` programs over
/// trees from `rb_create`, with the `.rodata` arrays `keys` (61 keys) and
/// `morekeys` (379 keys), `const` items of the scope, and `struct node_ctx`
/// (`rbnode` 0, `next` 48; 56 bytes), the node an `RB_NOALLOC` tree holds,
/// allocated through `arena_malloc` (`arena_container_of(rbtree->root,
/// struct node_ctx, rbnode)` moves the root by the offset 0 of `rbnode`).
/// Each program answers a number of its own at the first call whose answer
/// leaves the expected one (`2 + 3 * i` and the like, `errval` counting the
/// steps), and the answer of `rb_destroy` at the end. `insert_many` reads as
/// a global function; `remove_many_alloc` and `remove_many_noalloc`, `static
/// __noinline`, as functions of their own frame; the other `static`
/// functions share the counter of their caller.
#[rustc_macro_transparency = "semiopaque"]
macro rbtree_programs() {
    const KEYS: [u64; 61] = [
        51, 43, 37, 3, 301, 46, 383, 990, 776, 729, 871, 96, 189, 213, 376, 167,
        131, 939, 626, 119, 374, 700, 772, 154, 883, 620, 641, 5, 428, 516, 105,
        622, 988, 811, 931, 973, 246, 690, 934, 744, 210, 311, 32, 255, 960,
        830, 523, 429, 541, 738, 705, 774, 715, 446, 98, 578, 777, 191, 279, 91,
        767,
    ];

    const MOREKEYS: [u64; 379] = [
        173, 636, 1201, 8642, 5957, 3617, 4586, 8053, 6551, 7592, 1748, 1589,
        8644, 9918, 6977, 4448, 5852, 4640, 9717, 2303, 7424, 7695, 2334, 8876,
        8618, 5745, 7134, 2178, 5280, 2140, 1138, 5083, 8922, 1516, 2437, 2488,
        4307, 4329, 5088, 8456, 5938, 1441, 1684, 5750, 721, 1107, 2089, 9737,
        4687, 5016, 4849, 8193, 9603, 9147, 5992, 166, 6721, 812, 4144, 6237,
        6509, 3466, 9255, 7767, 3960, 6759, 2968, 6046, 9784, 8395, 2619, 1711,
        528, 6424, 9084, 3179, 1342, 5676, 9445, 5691, 6678, 8487, 1627, 998,
        6178, 2229, 1987, 3319, 572, 169, 2161, 3018, 5439, 7287, 7265, 5995,
        5003, 5857, 2836, 5634, 4735, 9261, 8287, 5359, 533, 1406, 9573, 4026,
        714, 3956, 1722, 6395, 9648, 3887, 7185, 470, 4482, 4997, 841, 8913,
        9946, 3999, 9357, 9847, 277, 8184, 8704, 6766, 3323, 5468, 8638, 7905,
        8858, 6142, 3685, 3452, 4689, 8878, 8836, 158, 831, 7914, 3031, 8374,
        4921, 4207, 3460, 5547, 3358, 1083, 4619, 7818, 2962, 4879, 4583, 2172,
        8819, 9830, 1194, 2666, 9812, 5704, 8432, 5916, 6007, 6609, 4791, 1985,
        3226, 2478, 9605, 5236, 8079, 3042, 1965, 3539, 9704, 4267, 6416, 760,
        9968, 2983, 1190, 1964, 3211, 2870, 3106, 2794, 1542, 6916, 5986, 9096,
        441, 5894, 8353, 7765, 3757, 5732, 88, 3091, 5637, 6042, 8447, 4073,
        6923, 5491, 7010, 3663, 5029, 6162, 822, 4874, 7491, 5100, 3461, 6983,
        2170, 1458, 1856, 648, 6272, 4887, 976, 2369, 5909, 4274, 3324, 6968,
        2312, 2271, 8891, 6268, 6581, 1610, 8880, 6194, 6144, 9764, 6915, 829,
        3774, 2265, 1752, 1314, 6377, 8760, 8004, 501, 4912, 9278, 1425, 9578,
        7337, 307, 1885, 3151, 9617, 1647, 2458, 3702, 6091, 8902, 5663, 9378,
        7640, 3336, 557, 1644, 6848, 1559, 8821, 266, 4330, 9790, 5920, 4222,
        1143, 6248, 5792, 4847, 9726, 6303, 821, 6839, 6062, 7133, 3649, 9888,
        2528, 1966, 5456, 4914, 3615, 1543, 3206, 3353, 6097, 2800, 1424, 9094,
        7920, 7243, 1394, 5464, 1707, 576, 6524, 4261, 4187, 7889, 5336, 3377,
        2921, 7244, 2766, 6584, 5514, 1387, 2957, 2258, 1077, 9979, 1128, 876,
        4056, 4668, 4532, 1982, 7093, 4184, 5460, 7588, 4704, 6717, 61, 3959,
        1826, 2294, 18, 8170, 9394, 8796, 7288, 7285, 7143, 148, 6676, 6603,
        1051, 8225, 4169, 3230, 7697, 6971, 3454, 7501, 9514, 394, 2339, 4993,
        5606, 6060, 1297, 8273, 3012, 157, 8181, 6765, 7207, 1005, 8833, 1914,
        7456, 1846, 8375, 2741, 2074, 1712, 5286,
    ];

    #[inline(never)]
    fn test_rbtree_find_nonexistent(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        let key: u64 = 0xdeadbeef;
        let mut value: u64 = 0;
        let rbtree = rb_create(0, 0, count);
        if rbtree == 0 {
            return 1;
        }
        let ret = rb_find(rbtree, key, &raw mut value, count);
        if ret == 0 {
            return 2;
        }
        i64::from(rb_destroy(rbtree, count)).cast_unsigned()
    }

    #[inline(never)]
    fn test_rbtree_insert_existing(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        let key: u64 = 525252;
        let value: u64 = 24;
        let rbtree = rb_create(0, 0, count);
        if rbtree == 0 {
            return 1;
        }
        let ret = rb_insert(rbtree, key, value, count);
        if ret != 0 {
            return 2;
        }
        let ret = rb_insert(rbtree, key, value, count);
        if ret != -114 {
            return 3;
        }
        i64::from(rb_destroy(rbtree, count)).cast_unsigned()
    }

    #[inline(never)]
    fn test_rbtree_update_existing(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        let key: u64 = 33333;
        let rbtree = rb_create(0, 1, count);
        if rbtree == 0 {
            return 1;
        }
        let mut value: u64 = 52;
        let ret = rb_insert(rbtree, key, value, count);
        if ret != 0 {
            return 2;
        }
        let ret = rb_find(rbtree, key, &raw mut value, count);
        if ret != 0 {
            return 3;
        }
        if value != 52 {
            return 4;
        }
        value = 65;
        let ret = rb_insert(rbtree, key, value, count);
        if ret != 0 {
            return 5;
        }
        let ret = rb_find(rbtree, key, &raw mut value, count);
        if ret != 0 {
            return 6;
        }
        if value != 65 {
            return 7;
        }
        i64::from(rb_destroy(rbtree, count)).cast_unsigned()
    }

    #[inline(never)]
    fn test_rbtree_insert_one(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        let key: u64 = 202020;
        let mut value: u64 = 0xbadcafe;
        let rbtree = rb_create(0, 1, count);
        if rbtree == 0 {
            return 1;
        }
        let ret = rb_insert(rbtree, key, value, count);
        if ret != 0 {
            return 2;
        }
        let ret = rb_find(rbtree, key, &raw mut value, count);
        if ret != 0 {
            return 3;
        }
        if value != 0xbadcafe {
            return 4;
        }
        i64::from(rb_destroy(rbtree, count)).cast_unsigned()
    }

    #[inline(never)]
    fn test_rbtree_insert_ten(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        let mut value: u64 = 0;
        let rbtree = rb_create(0, 1, count);
        if rbtree == 0 {
            return 1;
        }
        let mut i: i32 = 0;
        while i < 10 && !may_goto(&mut count) {
            let key = KEYS[offset(i64::from(i).cast_unsigned())];
            let ret = rb_insert(rbtree, key, key.wrapping_mul(2), count);
            if ret != 0 {
                return i64::from(2 + 3 * i).cast_unsigned();
            }
            let ret = rb_find(rbtree, key, &raw mut value, count);
            if ret != 0 {
                return i64::from(2 + 3 * i + 1).cast_unsigned();
            }
            if value != key.wrapping_mul(2) {
                return i64::from(2 + 3 * i + 2).cast_unsigned();
            }
            i += 1;
        }
        let mut i: i32 = 0;
        while i < 10 && !may_goto(&mut count) {
            let key = KEYS[offset(i64::from(i).cast_unsigned())];
            let ret = rb_find(rbtree, key, &raw mut value, count);
            if ret != 0 {
                return i64::from(35 + 2 * i).cast_unsigned();
            }
            if value != key.wrapping_mul(2) {
                return i64::from(35 + 2 * i + 1).cast_unsigned();
            }
            i += 1;
        }
        i64::from(rb_destroy(rbtree, count)).cast_unsigned()
    }

    #[inline(never)]
    fn test_rbtree_duplicate(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        let key: u64 = 0x121212;
        let mut value: u64 = 0;
        let rbtree = rb_create(0, 2, count);
        if rbtree == 0 {
            return 1;
        }
        let mut i: i32 = 0;
        while i < 10 && !may_goto(&mut count) {
            let ret = rb_insert(rbtree, key, key.wrapping_mul(2), count);
            if ret != 0 {
                return i64::from(2 + 3 * i).cast_unsigned();
            }
            let ret = rb_find(rbtree, key, &raw mut value, count);
            if ret != 0 {
                return i64::from(2 + 3 * i + 1).cast_unsigned();
            }
            if value != key.wrapping_mul(2) {
                return i64::from(2 + 3 * i + 2).cast_unsigned();
            }
            i += 1;
        }
        let mut i: i32 = 0;
        while i < 10 && !may_goto(&mut count) {
            let ret = rb_find(rbtree, key, &raw mut value, count);
            if ret != 0 {
                rb_print(rbtree, count);
                return i64::from(35 + 3 * i).cast_unsigned();
            }
            if value != key.wrapping_mul(2) {
                return i64::from(35 + 3 * i + 1).cast_unsigned();
            }
            let ret = rb_remove(rbtree, key, count);
            if ret != 0 {
                return i64::from(35 + 3 * i + 2).cast_unsigned();
            }
            i += 1;
        }
        i64::from(rb_destroy(rbtree, count)).cast_unsigned()
    }

    #[inline(always)]
    fn clean_up_noalloc_tree(rbtree: u64, count: &mut u64) -> i32 {
        if low32(arena_read(rbtree.wrapping_add(8), 4)) != 1 {
            return -22;
        }
        if rb_destroy(rbtree, *count) != -16 {
            return -22;
        }
        while arena_read(rbtree, 8) != 0 && !may_goto(count) {
            let nodec = arena_read(rbtree, 8).wrapping_sub(0);
            let ret = rb_remove_node(rbtree, nodec, *count);
            if ret != 0 {
                return ret;
            }
            arena_free(nodec, *count);
        }
        0
    }

    #[inline(never)]
    fn insert_many(alloc: u32, insert: u32, mut count: u64) -> i32 {
        global();
        let numkeys: u64 = 61;
        let mut value: u64 = 0;
        let rbtree = rb_create(alloc, insert, count);
        if rbtree == 0 {
            return 1;
        }
        let mut i: i32 = 0;
        while i64::from(i).cast_unsigned() < numkeys && !may_goto(&mut count) {
            let key = KEYS[offset(i64::from(i).cast_unsigned())];
            let ret = if low32(arena_read(rbtree.wrapping_add(8), 4)) != 0 {
                let nodec = arena_malloc(56, count);
                if nodec == 0 {
                    arena_stderr!("out of memory\n");
                    return -12;
                }
                arena_write(nodec.wrapping_add(24), 8, key);
                arena_write(nodec.wrapping_add(32), 8, key.wrapping_mul(2));
                rb_insert_node(rbtree, nodec, count)
            } else {
                rb_insert(rbtree, key, key.wrapping_mul(2), count)
            };
            if ret != 0 {
                return 2 + 3 * i;
            }
            let ret = rb_find(rbtree, key, &raw mut value, count);
            if ret != 0 {
                return 2 + 3 * i + 1;
            }
            if value != key.wrapping_mul(2) {
                return 2 + 3 * i + 2;
            }
            i += 1;
        }
        let mut i: i32 = 0;
        while i64::from(i).cast_unsigned() < numkeys && !may_goto(&mut count) {
            let key = KEYS[offset(i64::from(i).cast_unsigned())];
            let ret = rb_find(rbtree, key, &raw mut value, count);
            if ret != 0 {
                return 302 + 2 * i;
            }
            if value != key.wrapping_mul(2) {
                return 302 + 2 * i + 1;
            }
            i += 1;
        }
        if low32(arena_read(rbtree.wrapping_add(8), 4)) == 0 {
            return rb_destroy(rbtree, count);
        }
        if clean_up_noalloc_tree(rbtree, &mut count) != 0 {
            return 5;
        }
        rb_destroy(rbtree, count)
    }

    #[inline(never)]
    fn test_rbtree_remove_one(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        let key: u64 = 20;
        let value: u64 = 5;
        let mut newvalue: u64 = 0;
        let rbtree = rb_create(0, 0, count);
        if rbtree == 0 {
            return 1;
        }
        let ret = rb_find(rbtree, key, &raw mut newvalue, count);
        if ret == 0 {
            return 2;
        }
        let ret = rb_insert(rbtree, key, value, count);
        if ret != 0 {
            return 3;
        }
        let ret = rb_find(rbtree, key, &raw mut newvalue, count);
        if ret != 0 || value != newvalue {
            return 4;
        }
        let ret = rb_remove(rbtree, key, count);
        if ret != 0 {
            return 5;
        }
        let ret = rb_find(rbtree, key, &raw mut newvalue, count);
        if ret == 0 {
            return 6;
        }
        i64::from(rb_destroy(rbtree, count)).cast_unsigned()
    }

    #[inline(always)]
    fn remove_many_verify_all_present(rbtree: u64, count: &mut u64) -> i32 {
        let numkeys: u64 = 379;
        let mut value: u64 = 0;
        let mut i: i32 = 0;
        while i64::from(i).cast_unsigned() < numkeys && !may_goto(count) {
            let key = MOREKEYS[offset(i64::from(i).cast_unsigned())];
            let ret = rb_find(rbtree, key, &raw mut value, *count);
            if ret != 0 {
                return -1;
            }
            if value != key.wrapping_mul(2) {
                return -1;
            }
            i += 1;
        }
        0
    }

    #[inline(always)]
    fn remove_many_verify_remaining(rbtree: u64, count: &mut u64) -> i32 {
        let numkeys: u64 = 379;
        let mut value: u64 = 0;
        let mut i: i32 = 0;
        while i64::from(i).cast_unsigned() < numkeys && !may_goto(count) {
            let key = MOREKEYS[offset(i64::from(i).cast_unsigned())];
            let ret = rb_find(rbtree, key, &raw mut value, *count);
            if ret == 0 {
                return -1;
            }
            if i64::from(i + 1).cast_unsigned() >= numkeys {
                break;
            }
            let key = MOREKEYS[offset(i64::from(i + 1).cast_unsigned())];
            let ret = rb_find(rbtree, key, &raw mut value, *count);
            if ret != 0 {
                return -1;
            }
            if value != key.wrapping_mul(2) {
                return -1;
            }
            i += 2;
        }
        let mut i: i32 = 1;
        while i64::from(i).cast_unsigned() < numkeys && !may_goto(count) {
            let key = MOREKEYS[offset(i64::from(i).cast_unsigned())];
            let ret = rb_find(rbtree, key, &raw mut value, *count);
            if ret != 0 {
                return -1;
            }
            if value != key.wrapping_mul(2) {
                return -1;
            }
            i += 2;
        }
        0
    }

    #[inline(never)]
    fn remove_many_alloc(rbtree: u64, mut count: u64) -> i32 {
        let numkeys: u64 = 379;
        let mut value: u64 = 0;
        let mut i: i32 = 0;
        while i64::from(i).cast_unsigned() < numkeys && !may_goto(&mut count) {
            let key = MOREKEYS[offset(i64::from(i).cast_unsigned())];
            let ret = rb_insert(rbtree, key, key.wrapping_mul(2), count);
            if ret != 0 {
                return -1;
            }
            if rb_integrity_check(rbtree, count) != 0 {
                arena_stderr!("iteration %d\n", i64::from(i).cast_unsigned());
                return -22;
            }
            let ret = rb_find(rbtree, key, &raw mut value, count);
            if ret != 0 {
                return -1;
            }
            if value != key.wrapping_mul(2) {
                return -1;
            }
            i += 1;
        }
        let ret = remove_many_verify_all_present(rbtree, &mut count);
        if ret != 0 {
            return ret;
        }
        let mut i: i32 = 0;
        while i64::from(i).cast_unsigned() < numkeys && !may_goto(&mut count) {
            let key = MOREKEYS[offset(i64::from(i).cast_unsigned())];
            let ret = rb_remove(rbtree, key, count);
            if ret != 0 {
                arena_stderr!("Failed to remove %ld\n", key);
                return -1;
            }
            let ret = rb_find(rbtree, key, &raw mut value, count);
            if ret == 0 {
                return -1;
            }
            i += 2;
        }
        remove_many_verify_remaining(rbtree, &mut count)
    }

    #[inline(never)]
    fn remove_many_noalloc(rbtree: u64, mut count: u64) -> i32 {
        let numkeys: u64 = 379;
        let mut first: u64 = 0;
        let mut last: u64 = 0;
        let mut value: u64 = 0;
        let mut i: i32 = 0;
        while i64::from(i).cast_unsigned() < numkeys && !may_goto(&mut count) {
            let key = MOREKEYS[offset(i64::from(i).cast_unsigned())];
            let nodec = arena_malloc(56, count);
            if nodec == 0 {
                arena_stderr!("out of memory\n");
                return -12;
            }
            arena_write(nodec.wrapping_add(24), 8, key);
            arena_write(nodec.wrapping_add(32), 8, key.wrapping_mul(2));
            arena_write(nodec.wrapping_add(48), 8, 0);
            if first == 0 {
                first = nodec;
            }
            if last != 0 {
                arena_write(last.wrapping_add(48), 8, nodec);
            }
            last = nodec;
            let ret = rb_insert_node(rbtree, nodec, count);
            if ret != 0 {
                return -1;
            }
            if rb_integrity_check(rbtree, count) != 0 {
                arena_stderr!("iteration %d\n", i64::from(i).cast_unsigned());
                return -22;
            }
            let ret = rb_find(rbtree, key, &raw mut value, count);
            if ret != 0 {
                return -1;
            }
            if value != key.wrapping_mul(2) {
                return -1;
            }
            i += 1;
        }
        let ret = remove_many_verify_all_present(rbtree, &mut count);
        if ret != 0 {
            return ret;
        }
        let mut i: i32 = 0;
        while i64::from(i).cast_unsigned() < numkeys && !may_goto(&mut count) {
            let key = MOREKEYS[offset(i64::from(i).cast_unsigned())];
            let nodec = first;
            if nodec == 0 || key != arena_read(nodec.wrapping_add(24), 8) {
                return -1;
            }
            let next = arena_read(nodec.wrapping_add(48), 8);
            first = if next != 0 { arena_read(next.wrapping_add(48), 8) } else { 0 };
            let ret = rb_remove_node(rbtree, nodec, count);
            if ret != 0 {
                arena_stderr!("Failed to remove %ld\n", key);
                return -1;
            }
            let ret = rb_find(rbtree, key, &raw mut value, count);
            if ret == 0 {
                return -1;
            }
            i += 2;
        }
        remove_many_verify_remaining(rbtree, &mut count)
    }

    #[inline(always)]
    fn remove_many(alloc: u32, insert: u32, count: &mut u64) -> i32 {
        let rbtree = rb_create(alloc, insert, *count);
        if rbtree == 0 {
            return -12;
        }
        let ret = if alloc == 0 {
            remove_many_alloc(rbtree, *count)
        } else {
            remove_many_noalloc(rbtree, *count)
        };
        if ret != 0 {
            return ret;
        }
        if alloc == 0 {
            return rb_destroy(rbtree, *count);
        }
        let ret = clean_up_noalloc_tree(rbtree, count);
        if ret != 0 {
            return ret;
        }
        rb_destroy(rbtree, *count)
    }

    #[inline(never)]
    fn test_rbtree_insert_many_update(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        i64::from(insert_many(0, 1, count)).cast_unsigned()
    }

    #[inline(never)]
    fn test_rbtree_insert_many_noalloc(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        i64::from(insert_many(1, 2, count)).cast_unsigned()
    }

    #[inline(never)]
    fn test_rbtree_remove_many_update(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        i64::from(remove_many(0, 1, &mut count)).cast_unsigned()
    }

    #[inline(never)]
    fn test_rbtree_remove_many_noalloc(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        i64::from(remove_many(1, 2, &mut count)).cast_unsigned()
    }

    #[inline(never)]
    fn test_rbtree_add_remove_circular(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        let iters: u64 = 60;
        let prefill: u64 = 10;
        let numkeys: u64 = 50;
        let prefix: u64 = 400000;
        let mut value: u64 = 0;
        let mut errval: i32 = 1;
        let rbtree = rb_create(0, 1, count);
        if rbtree == 0 {
            return 1;
        }
        let mut i: i32 = 0;
        while i64::from(i).cast_unsigned() < prefill && !may_goto(&mut count) {
            let ret = rb_insert(
                rbtree,
                prefix.wrapping_add(i64::from(i).cast_unsigned() % numkeys),
                i64::from(i).cast_unsigned(),
                count,
            );
            if ret != 0 {
                return i64::from(errval).cast_unsigned();
            }
            errval += 1;
            i += 1;
        }
        errval = 2 * 1000 * 1000;
        let mut i: i32 = 0;
        while i64::from(i).cast_unsigned() < prefill && !may_goto(&mut count) {
            let ret = rb_find(
                rbtree,
                prefix.wrapping_add(i64::from(i).cast_unsigned() % numkeys),
                &raw mut value,
                count,
            );
            if ret != 0 {
                return i64::from(errval).cast_unsigned();
            }
            if value != i64::from(i).cast_unsigned() {
                return i64::from(errval).cast_unsigned();
            }
            i += 1;
        }
        errval = 3 * 1000 * 1000;
        let mut i = low32(prefill).cast_signed();
        while i64::from(i).cast_unsigned() < iters && !may_goto(&mut count) {
            let key = prefix.wrapping_add(i64::from(i).cast_unsigned() % numkeys);
            let ret = rb_find(rbtree, key, &raw mut value, count);
            if ret == 0 {
                arena_stderr!("Key %d already present\n", key);
                return i64::from(errval).cast_unsigned();
            }
            errval += 1;
            let ret = rb_insert(rbtree, key, i64::from(i).cast_unsigned(), count);
            if ret != 0 {
                arena_stderr!("ITERATION %d\n", i64::from(i).cast_unsigned());
                rb_print(rbtree, count);
                return i64::from(errval).cast_unsigned();
            }
            let rmval = i64::from(i).cast_unsigned().wrapping_sub(prefill);
            errval += 1;
            let ret = rb_find(
                rbtree,
                prefix.wrapping_add(rmval % numkeys),
                &raw mut value,
                count,
            );
            if ret != 0 {
                return i64::from(errval).cast_unsigned();
            }
            errval += 1;
            if value != rmval {
                return i64::from(errval).cast_unsigned();
            }
            errval += 1;
            let ret = rb_remove(rbtree, prefix.wrapping_add(rmval % numkeys), count);
            if ret != 0 {
                arena_stderr!("ITERATION %d\n", i64::from(i).cast_unsigned());
                return i64::from(errval).cast_unsigned();
            }
            errval += 1;
            i += 1;
        }
        let mut i: i32 = 0;
        while i64::from(i).cast_unsigned() < numkeys && !may_goto(&mut count) {
            rb_remove(rbtree, prefix.wrapping_add(i64::from(i).cast_unsigned()), count);
            i += 1;
        }
        i64::from(rb_destroy(rbtree, count)).cast_unsigned()
    }

    #[inline(never)]
    fn test_rbtree_add_remove_circular_reverse(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        mut count: u64,
    ) -> u64 {
        sleepable();
        let iters: u64 = 110;
        let prefill: u64 = 10;
        let numkeys: u64 = 50;
        let prefix: u64 = 500000;
        let mut value: u64 = 0;
        let mut errval: i32 = 1;
        let rbtree = rb_create(0, 1, count);
        if rbtree == 0 {
            return 1;
        }
        let mut i: i32 = 0;
        while i64::from(i).cast_unsigned() < prefill && !may_goto(&mut count) {
            let ret = rb_insert(
                rbtree,
                prefix.wrapping_sub(i64::from(i).cast_unsigned() % numkeys),
                i64::from(i).cast_unsigned(),
                count,
            );
            if ret != 0 {
                return i64::from(errval).cast_unsigned();
            }
            errval += 1;
            i += 1;
        }
        errval = 2 * 1000 * 1000;
        let mut i: i32 = 0;
        while i64::from(i).cast_unsigned() < prefill && !may_goto(&mut count) {
            let ret = rb_find(
                rbtree,
                prefix.wrapping_sub(i64::from(i).cast_unsigned() % numkeys),
                &raw mut value,
                count,
            );
            if ret != 0 {
                return i64::from(errval).cast_unsigned();
            }
            if value != i64::from(i).cast_unsigned() {
                return i64::from(errval).cast_unsigned();
            }
            i += 1;
        }
        errval = 3 * 1000 * 1000;
        let mut i = low32(prefill).cast_signed();
        while i64::from(i).cast_unsigned() < iters && !may_goto(&mut count) {
            let key = prefix.wrapping_sub(i64::from(i).cast_unsigned() % numkeys);
            let ret = rb_find(rbtree, key, &raw mut value, count);
            if ret == 0 {
                arena_stderr!("Key %d already present\n", key);
                return i64::from(errval).cast_unsigned();
            }
            errval += 1;
            let ret = rb_insert(rbtree, key, i64::from(i).cast_unsigned(), count);
            if ret != 0 {
                arena_stderr!(
                    "error %d on insert\n",
                    i64::from(ret).cast_unsigned(),
                );
                rb_print(rbtree, count);
                return i64::from(errval).cast_unsigned();
            }
            let rmval = i64::from(i).cast_unsigned().wrapping_sub(prefill);
            errval += 1;
            let ret = rb_find(
                rbtree,
                prefix.wrapping_sub(rmval % numkeys),
                &raw mut value,
                count,
            );
            if ret != 0 {
                return i64::from(errval).cast_unsigned();
            }
            errval += 1;
            if value != rmval {
                return i64::from(errval).cast_unsigned();
            }
            errval += 1;
            let ret = rb_remove(rbtree, prefix.wrapping_sub(rmval % numkeys), count);
            if ret != 0 {
                return i64::from(errval).cast_unsigned();
            }
            errval += 1;
            i += 1;
        }
        errval = 4 * 1000 * 1000;
        let mut i: i32 = 0;
        while i64::from(i).cast_unsigned() < prefill && !may_goto(&mut count) {
            let ret = rb_remove(rbtree, prefix.wrapping_sub(i64::from(i).cast_unsigned()), count);
            if ret != 0 {
                arena_stderr!(
                    "Did not remove %d, error %d\n",
                    prefix.wrapping_sub(i64::from(i).cast_unsigned()),
                    i64::from(ret).cast_unsigned(),
                );
                return i64::from(errval + i).cast_unsigned();
            }
            i += 1;
        }
        i64::from(rb_destroy(rbtree, count)).cast_unsigned()
    }

    #[inline(never)]
    fn test_rbtree_least_pop(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, mut count: u64) -> u64 {
        sleepable();
        let keys: u64 = 10;
        let mut key: u64 = 0;
        let mut value: u64 = 0;
        let mut errval: i32 = 1;
        let rbtree = rb_create(0, 0, count);
        if rbtree == 0 {
            return i64::from(errval).cast_unsigned();
        }
        errval += 1;
        let mut i: i32 = 0;
        while i64::from(i).cast_unsigned() < keys / 2 && !may_goto(&mut count) {
            let ret = rb_insert(
                rbtree,
                i64::from(i).cast_unsigned(),
                i64::from(i).cast_unsigned(),
                count,
            );
            if ret != 0 {
                return i64::from(errval).cast_unsigned();
            }
            errval += 1;
            let ret = rb_insert(
                rbtree,
                keys.wrapping_sub(1).wrapping_sub(i64::from(i).cast_unsigned()),
                keys.wrapping_sub(1).wrapping_sub(i64::from(i).cast_unsigned()),
                count,
            );
            if ret != 0 {
                return i64::from(errval).cast_unsigned();
            }
            errval += 1;
            let ret = rb_least(rbtree, &raw mut key, &raw mut value, count);
            if ret != 0 {
                return i64::from(errval).cast_unsigned();
            }
            errval += 1;
            if key != 0 || value != 0 {
                return i64::from(errval).cast_unsigned();
            }
            errval += 1;
            i += 1;
        }
        errval = 1000;
        let mut i: i32 = 0;
        while i64::from(i).cast_unsigned() < keys && !may_goto(&mut count) {
            let ret = rb_least(rbtree, &raw mut key, &raw mut value, count);
            if ret != 0 {
                arena_stderr!(
                    "rb_least failed with %d\n",
                    i64::from(ret).cast_unsigned(),
                );
                return i64::from(errval).cast_unsigned();
            }
            errval += 1;
            if key != i64::from(i).cast_unsigned()
                || value != i64::from(i).cast_unsigned()
            {
                arena_stderr!(
                    "Got KV %ld/%ld expected %d\n",
                    key,
                    value,
                    i64::from(i).cast_unsigned(),
                );
                return i64::from(errval).cast_unsigned();
            }
            errval += 1;
            let ret = rb_pop(rbtree, &raw mut key, &raw mut value, count);
            if ret != 0 {
                arena_stderr!(
                    "Error %d during pop on iter %d\n",
                    i64::from(ret).cast_unsigned(),
                    i64::from(i).cast_unsigned(),
                );
                return i64::from(errval).cast_unsigned();
            }
            errval += 1;
            if key != i64::from(i).cast_unsigned()
                || value != i64::from(i).cast_unsigned()
            {
                return i64::from(errval).cast_unsigned();
            }
            i += 1;
        }
        i64::from(rb_destroy(rbtree, count)).cast_unsigned()
    }

    #[inline(never)]
    fn test_rbtree_noalloc_pop(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        let expect_value: u64 = 1;
        let expect_key: u64 = 0;
        let mut value: u64 = 0;
        let rbtree = rb_create(1, 0, count);
        if rbtree == 0 {
            return 1;
        }
        let node = rb_node_alloc(expect_key, expect_value, count);
        if node == 0 {
            rb_destroy(rbtree, count);
            return 2;
        }
        let ret = rb_insert_node(rbtree, node, count);
        if ret != 0 {
            rb_node_free(node, count);
            rb_destroy(rbtree, count);
            return 3;
        }
        let ret = rb_pop(rbtree, ptr::null_mut(), &raw mut value, count);
        if ret != -22 {
            return 4;
        }
        let ret = rb_find(rbtree, expect_key, &raw mut value, count);
        if ret != 0 {
            return 5;
        }
        if value != expect_value {
            return 6;
        }
        let ret = rb_remove_node(rbtree, node, count);
        if ret != 0 {
            return 7;
        }
        rb_node_free(node, count);
        i64::from(rb_destroy(rbtree, count)).cast_unsigned()
    }

    #[inline(never)]
    fn test_rbtree_alloc_check(_ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>, count: u64) -> u64 {
        sleepable();
        let alloc = rb_create(0, 0, count);
        if alloc == 0 {
            return 1;
        }
        let noalloc = rb_create(1, 0, count);
        if noalloc == 0 {
            return 2;
        }
        let node = rb_node_alloc(0, 0, count);
        if node == 0 {
            return 3;
        }
        if rb_insert(alloc, 0, 0, count) != 0 {
            return 4;
        }
        if rb_insert_node(alloc, node, count) == 0 {
            return 5;
        }
        if rb_remove_node(alloc, node, count) == 0 {
            return 6;
        }
        if rb_remove(alloc, 0, count) != 0 {
            return 7;
        }
        if rb_insert_node(noalloc, node, count) != 0 {
            return 8;
        }
        if rb_insert(noalloc, 0, 0, count) == 0 {
            return 9;
        }
        if rb_remove(noalloc, 0, count) == 0 {
            return 10;
        }
        if rb_remove_node(noalloc, node, count) != 0 {
            return 11;
        }
        rb_node_free(node, count);
        let ret = rb_destroy(alloc, count);
        if ret != 0 {
            return i64::from(ret).cast_unsigned();
        }
        i64::from(rb_destroy(noalloc, count)).cast_unsigned()
    }

    holds!(test_rbtree_find_nonexistent, test_rbtree_insert_existing, test_rbtree_update_existing, test_rbtree_insert_one, test_rbtree_insert_ten, test_rbtree_duplicate, test_rbtree_remove_one, test_rbtree_insert_many_update, test_rbtree_insert_many_noalloc, test_rbtree_remove_many_update, test_rbtree_remove_many_noalloc, test_rbtree_add_remove_circular, test_rbtree_add_remove_circular_reverse, test_rbtree_least_pop, test_rbtree_noalloc_pop, test_rbtree_alloc_check => [LinuxSafe, XDP]);
}

/// `libarena.bpf.o`, the object `libarena/Makefile` links (`bpftool gen
/// object`) from `libarena/src/*.bpf.c` and `libarena/selftests/*.bpf.c`
/// compiled without `BPF_ARENA_ASAN`, where `libarena/src/asan.bpf.c` holds
/// the license alone and `libarena/include/libarena/asan.h` gives the
/// `static inline` `asan_poison` and `asan_unpoison`, which answer 0, and
/// the `__weak` global function `asan_ready`, which answers `true`; every
/// access through an arena pointer reads the probe access of the JIT
/// ([`arena_load`], [`arena_store`],
/// [`polyasm_assert_ebpf_arena_cmpxchg`] and
/// [`polyasm_assert_ebpf_arena_fetch_add`]). The scope of each
/// `libarena/selftests/*.bpf.c` file stands in a nested block of its own,
/// its `static` globals in that scope. `prog_tests/libarena.c`
/// (`serial_test_libarena`) states `ASSERT_OK_PTR(skel, "open_and_load")` on
/// `libarena__open_and_load()`: the kernel loads every program of the
/// object, the 4 programs of `common.bpf.c` and the 59 of `libarena/selftests`.
const _: () = {
    #[inline(always)]
    fn arena_read(address: u64, size: u32) -> u64 {
        arena_load(address, size)
    }

    #[inline(always)]
    fn arena_write(address: u64, size: u32, value: u64) {
        arena_store(address, size, value);
    }

    #[inline(always)]
    fn arena_cmpxchg(address: u64, size: u32, expected: u64, new: u64) -> u64 {
        polyasm_assert_ebpf_arena_cmpxchg(address, size, expected, new)
    }

    #[inline(always)]
    fn arena_fetch_add(address: u64, size: u32, value: u64) -> u64 {
        polyasm_assert_ebpf_arena_fetch_add(address, size, value)
    }

    #[inline(always)]
    fn asan_poison(_addr: u64, _val: i8, _size: u64, _count: u64) -> i32 {
        0
    }

    #[inline(always)]
    fn asan_unpoison(_addr: u64, _size: u64, _count: u64) -> i32 {
        0
    }

    #[inline(never)]
    fn asan_ready() -> bool {
        global();
        true
    }

    libarena_spin_lock!();
    libarena_common!();
    libarena_buddy!();
    libarena_bitmap!();
    libarena_spmc!();
    libarena_rbtree!();

    const _: () = {
        buddy_programs!();
    };
    const _: () = {
        bitmap_programs!();
    };
    #[allow(
        non_snake_case,
        reason = "the programs keep the names the kernel source gives them"
    )]
    const _: () = {
        parallel_bitmap_programs!();
    };
    const _: () = {
        spmc_programs!();
    };
    #[allow(
        non_snake_case,
        reason = "the programs keep the names the kernel source gives them"
    )]
    const _: () = {
        parallel_spmc_programs!();
    };
    const _: () = {
        rbtree_programs!();
    };
};

/// `libarena_asan.bpf.o`, the same object compiled with `BPF_ARENA_ASAN`
/// under `-fsanitize=kernel-address -mllvm -asan-instrument-address-spaces=1
/// -mllvm -asan-shadow-addr-space=1 -mllvm -asan-stack=0 -mllvm
/// -asan-kernel=1` (`HAS_BPF_ARENA_ASAN`, `clang` with the BPF address
/// sanitizer): the compiler places its inline check (`asan_check`) before
/// every access through an arena pointer of every function outside
/// `libarena/src/asan.bpf.c`, whose functions the `no_sanitize("address")`
/// pragma covers, and outside the `__noasan` ones: the shadow byte
/// `(address >> 3) + __asan_shadow_memory_dynamic_address`, an arena byte,
/// read where the address space 1 maps it, and where it holds a nonzero
/// value that the last byte of the access reaches (the whole granule for 8
/// bytes, `(address & 7) + size - 1 >= shadow` below it), a call of
/// `__asan_report_load{N}_noabort` or `__asan_report_store{N}_noabort` (the
/// recovering reports of `kernel-address`), which `asan_report` serves; an
/// atomic reads as a store of its size. `libarena/src/asan.bpf.c` adds the
/// `.bss` globals `asan_violated`, `__asan_shadow_memory_dynamic_address`,
/// `asan_reported`, `asan_inited` and `asan_report_once`, the `__weak`
/// global functions `asan_memset` (a byte loop under `can_loop` from `i =
/// zero`), `asan_shadow_set` and `asan_report` (one report where
/// `asan_report_once` holds, through a `cmpxchg` of `asan_reported`,
/// `asan_violated` set to the address, the message `"Memory violation for
/// address %p (0x%lx) for %s of size %ld\n"` and `bpf_stream_print_stack`
/// on `BPF_STDERR`), the `__hidden` functions `asan_poison` and
/// `asan_unpoison` (`-EINVAL` (-22) for an address or, for `asan_poison`, a
/// size off the granule of 8 bytes, the shadow run set through
/// `asan_memset` and a partial last granule), the `__weak __noasan` global
/// function `asan_ready` (`__asan_shadow_memory_dynamic_address` nonzero)
/// and the `syscall` program `asan_init`, which places the shadow map of
/// `arena_all_pages` (0) pages below the `arena_globals_pages` (8) of its
/// `struct asan_init_args` context and allocates it (`-EINVAL` for a map
/// that leaves no room, `-ENOMEM` (-12) at a failed allocation, 0 where
/// `asan_inited` already holds). `libarena/selftests/test_asan_buddy.bpf.c`
/// with `test_asan_common.h` adds the three programs `asan_test_buddy_oob`,
/// `asan_test_buddy_uaf` and `asan_test_buddy_blob`, each stating
/// `__stderr("Memory violation for address {{.*}} for write of size 1")`,
/// the line `CPU: ... UID: 0 PID: ... Comm: ...` and the call trace: they
/// write each byte of blocks of the sizes `{ 7, 8, 17, 18, 64, 256, 317,
/// 512, 1024 }` and one byte past them, each byte of freed blocks of `{ 16,
/// 32, 64, 128, 256, 512, 1024, 16384 }` (through the `__weak` global
/// functions `asan_test_buddy_uaf_single` and `asan_test_buddy_byte`, which
/// skip the header of a freed block), and the bytes 0, 47 and the `oob` byte
/// 48 of a `struct buddy_blob` of 48 bytes, checking `asan_violated` after
/// each write (`asan_validate_addr`, `asan_validate`, which print through
/// `arena_stdout` with `print_asan_map_state`). `prog_tests/libarena_asan.c`
/// states `ASSERT_OK_PTR(skel, "open_and_load")` on
/// `libarena_asan__open_and_load()`: the kernel loads every program of the
/// object, the 63 of `libarena.bpf.o`, `asan_init` and the three
/// `asan_test_buddy_*` programs.
const _: () = {
    const ASAN_READ: u32 = 0x0;
    const ASAN_WRITE: u32 = 0x1;

    static mut ASAN_VIOLATED: u64 = 0;
    static mut __ASAN_SHADOW_MEMORY_DYNAMIC_ADDRESS: u64 = 0;
    static mut ASAN_REPORTED: u32 = 0;
    static mut ASAN_INITED: bool = false;
    static mut ASAN_REPORT_ONCE: bool = false;

    #[inline(always)]
    fn shadow_memory_dynamic_address() -> u64 {
        load64((&raw const __ASAN_SHADOW_MEMORY_DYNAMIC_ADDRESS).cast(), 0)
    }

    #[inline(always)]
    fn asan_check(address: u64, size: u32, flags: u32) {
        let shadow = low8(arena_load(
            (address >> 3).wrapping_add(shadow_memory_dynamic_address()),
            1,
        ))
        .cast_signed();
        if shadow == 0 {
            return;
        }
        if size < 8 {
            let last = low8(
                (address & 7).wrapping_add(u64::from(size).wrapping_sub(1)),
            )
            .cast_signed();
            if last < shadow {
                return;
            }
        }
        match (flags, size) {
            (ASAN_READ, 1) => __asan_report_load1_noabort(address),
            (ASAN_READ, 2) => __asan_report_load2_noabort(address),
            (ASAN_READ, 4) => __asan_report_load4_noabort(address),
            (ASAN_READ, _) => __asan_report_load8_noabort(address),
            (_, 1) => __asan_report_store1_noabort(address),
            (_, 2) => __asan_report_store2_noabort(address),
            (_, 4) => __asan_report_store4_noabort(address),
            (_, _) => __asan_report_store8_noabort(address),
        }
    }

    #[inline(always)]
    fn arena_read(address: u64, size: u32) -> u64 {
        asan_check(address, size, ASAN_READ);
        arena_load(address, size)
    }

    #[inline(always)]
    fn arena_write(address: u64, size: u32, value: u64) {
        asan_check(address, size, ASAN_WRITE);
        arena_store(address, size, value);
    }

    #[inline(always)]
    fn arena_cmpxchg(address: u64, size: u32, expected: u64, new: u64) -> u64 {
        asan_check(address, size, ASAN_WRITE);
        polyasm_assert_ebpf_arena_cmpxchg(address, size, expected, new)
    }

    #[inline(always)]
    fn arena_fetch_add(address: u64, size: u32, value: u64) -> u64 {
        asan_check(address, size, ASAN_WRITE);
        polyasm_assert_ebpf_arena_fetch_add(address, size, value)
    }

    #[inline(never)]
    fn asan_memset(dst: u64, val: i8, size: u64, mut count: u64) -> i32 {
        global();
        let mut i = u64::from(zero());
        while i < size && !may_goto(&mut count) {
            arena_store(dst.wrapping_add(i), 1, u64::from(val.cast_unsigned()));
            i = i.wrapping_add(1);
        }
        0
    }

    #[inline(always)]
    fn mem_to_shadow(addr: u64) -> u64 {
        u64::from(low32(addr) >> 3)
            .wrapping_add(shadow_memory_dynamic_address())
    }

    #[inline(always)]
    fn memory_is_poisoned_1(addr: u64) -> bool {
        let shadow_value =
            low8(arena_load(mem_to_shadow(addr), 1)).cast_signed();
        if shadow_value == 0 {
            return false;
        }
        low8(u64::from(low32(addr) & 7)).cast_signed() >= shadow_value
    }

    #[inline(never)]
    fn asan_shadow_set(addr: u64) -> bool {
        global();
        memory_is_poisoned_1(addr)
    }

    #[inline(never)]
    fn asan_report(addr: u64, sz: u64, flags: u32) -> i32 {
        global();
        // SAFETY: the atomic exchanges the 4 bytes of the `.bss` global.
        let reported = unsafe { AtomicU32::from_ptr(&raw mut ASAN_REPORTED) }
            .compare_exchange(0, 1, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        if reported != 0 && load8((&raw const ASAN_REPORT_ONCE).cast(), 0) != 0
        {
            return 0;
        }
        store64((&raw mut ASAN_VIOLATED).cast(), 0, addr);
        arena_stderr!(
            "Memory violation for address %p (0x%lx) for %s of size %ld\n",
            addr,
            addr,
            rodata(if flags & ASAN_WRITE != 0 {
                "write\0"
            } else {
                "read\0"
            }),
            sz,
        );
        bpf_stream_print_stack(2);
        0
    }

    fn __asan_report_store1_noabort(addr: u64) {
        asan_report(addr, 1, ASAN_WRITE);
    }

    fn __asan_report_load1_noabort(addr: u64) {
        asan_report(addr, 1, ASAN_READ);
    }

    fn __asan_report_store2_noabort(addr: u64) {
        asan_report(addr, 2, ASAN_WRITE);
    }

    fn __asan_report_load2_noabort(addr: u64) {
        asan_report(addr, 2, ASAN_READ);
    }

    fn __asan_report_store4_noabort(addr: u64) {
        asan_report(addr, 4, ASAN_WRITE);
    }

    fn __asan_report_load4_noabort(addr: u64) {
        asan_report(addr, 4, ASAN_READ);
    }

    fn __asan_report_store8_noabort(addr: u64) {
        asan_report(addr, 8, ASAN_WRITE);
    }

    fn __asan_report_load8_noabort(addr: u64) {
        asan_report(addr, 8, ASAN_READ);
    }

    fn asan_poison(addr: u64, val: i8, size: u64, count: u64) -> i32 {
        if addr & ((1 << 3) - 1) != 0 {
            return -22;
        }
        if size & ((1 << 3) - 1) != 0 {
            return -22;
        }
        let shadow = mem_to_shadow(addr);
        let len = size >> 3;
        asan_memset(shadow, val, len, count);
        0
    }

    fn asan_unpoison(addr: u64, size: u64, count: u64) -> i32 {
        let partial = size & ((1 << 3) - 1);
        if addr & ((1 << 3) - 1) != 0 {
            return -22;
        }
        let shadow = mem_to_shadow(addr);
        let len = size >> 3;
        asan_memset(shadow, 0, len, count);
        if partial != 0 {
            arena_store(shadow.wrapping_add(len), 1, partial);
        }
        0
    }

    #[inline(never)]
    fn asan_ready() -> bool {
        global();
        shadow_memory_dynamic_address() != 0
    }

    #[inline(never)]
    fn asan_init(args: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let globals_pages = load64(ptr::from_ref(args).cast::<u8>(), 8);
        let all_pages = load64(ptr::from_ref(args).cast::<u8>(), 0);
        if load8((&raw const ASAN_INITED).cast(), 0) != 0 {
            return 0;
        }
        let mut shadow_pages = all_pages >> 3;
        if all_pages & ((1 << 3) - 1) != 0 {
            shadow_pages = shadow_pages.wrapping_add(1);
        }
        if all_pages > (1 << 32) / 4096 {
            arena_stderr!("error: arena size %lx too large", all_pages);
            return (-22_i64).cast_unsigned();
        }
        if globals_pages > all_pages {
            arena_stderr!(
                "error: globals %lx do not fit in arena %lx",
                globals_pages,
                all_pages,
            );
            return (-22_i64).cast_unsigned();
        }
        if globals_pages.wrapping_add(shadow_pages) >= all_pages {
            arena_stderr!(
                "error: globals %lx do not leave room for shadow map %lx (arena pages %lx)",
                globals_pages,
                shadow_pages,
                all_pages,
            );
            return (-22_i64).cast_unsigned();
        }
        let shadow_pgoff = all_pages
            .wrapping_sub(shadow_pages)
            .wrapping_sub(globals_pages);
        store64(
            (&raw mut __ASAN_SHADOW_MEMORY_DYNAMIC_ADDRESS).cast(),
            0,
            shadow_pgoff.wrapping_mul(4096),
        );
        let shadow_map = bpf_arena_alloc_pages(
            &raw const ARENA,
            shadow_memory_dynamic_address(),
            u64::from(low32(shadow_pages)),
            (-1_i64).cast_unsigned(),
            0,
        );
        if shadow_map == 0 {
            arena_stderr!("Could not allocate shadow map\n");
            store64(
                (&raw mut __ASAN_SHADOW_MEMORY_DYNAMIC_ADDRESS).cast(),
                0,
                0,
            );
            return (-12_i64).cast_unsigned();
        }
        store8((&raw mut ASAN_INITED).cast(), 0, 1);
        0
    }

    pending!(asan_init => [LinuxSafe, XDP]);

    libarena_spin_lock!();
    libarena_common!();
    libarena_buddy!();
    libarena_bitmap!();
    libarena_spmc!();
    libarena_rbtree!();

    const _: () = {
        buddy_programs!();
    };
    const _: () = {
        bitmap_programs!();
    };
    #[allow(
        non_snake_case,
        reason = "the programs keep the names the kernel source gives them"
    )]
    const _: () = {
        parallel_bitmap_programs!();
    };
    const _: () = {
        spmc_programs!();
    };
    #[allow(
        non_snake_case,
        reason = "the programs keep the names the kernel source gives them"
    )]
    const _: () = {
        parallel_spmc_programs!();
    };
    const _: () = {
        rbtree_programs!();
    };
    const _: () = {
        #[inline(always)]
        fn print_asan_map_state(addr: u64) {
            arena_stdout!(
                "%s:%d ASAN %p -> (val: %x gran: %x set: [%s])",
                rodata("print_asan_map_state\0"),
                11,
                addr,
                i64::from(low8(arena_read(addr, 1)).cast_signed())
                    .cast_unsigned(),
                u64::from(low32(addr) & 7),
                rodata(if asan_shadow_set(addr) {
                    "yes\0"
                } else {
                    "no\0"
                }),
            );
        }

        #[inline(always)]
        fn asan_validate_addr(cond: bool, addr: u64) -> i32 {
            if (load64((&raw const ASAN_VIOLATED).cast(), 0) != 0) == cond {
                store64((&raw mut ASAN_VIOLATED).cast(), 0, 0);
                return 0;
            }
            arena_stdout!(
                "%s:%d ASAN asan_violated %lx",
                rodata("asan_validate_addr\0"),
                27,
                load64((&raw const ASAN_VIOLATED).cast(), 0),
            );
            print_asan_map_state(addr);
            store64((&raw mut ASAN_VIOLATED).cast(), 0, 0);
            -22
        }

        #[inline(always)]
        fn asan_validate() -> i32 {
            if load64((&raw const ASAN_VIOLATED).cast(), 0) == 0 {
                return 0;
            }
            arena_stdout!(
                "%s:%d Found ASAN violation at %lx",
                rodata("asan_validate\0"),
                41,
                load64((&raw const ASAN_VIOLATED).cast(), 0),
            );
            store64((&raw mut ASAN_VIOLATED).cast(), 0, 0);
            -22
        }

        #[inline(always)]
        fn asan_test_buddy_oob_single(alloc_size: u64, count: &mut u64) -> i32 {
            let ret = asan_validate();
            if ret < 0 {
                return ret;
            }
            let mem = buddy_alloc(buddy(), alloc_size, *count);
            if mem == 0 {
                arena_stdout!("buddy_alloc failed for size %lu", alloc_size);
                return -12;
            }
            let ret = asan_validate();
            if ret < 0 {
                return ret;
            }
            let mut i = zero().cast_signed();
            while i64::from(i).cast_unsigned() < alloc_size && !may_goto(count)
            {
                let byte = mem.wrapping_add(i64::from(i).cast_unsigned());
                arena_write(byte, 1, 0xba);
                let ret = asan_validate_addr(false, byte);
                if ret < 0 {
                    return ret;
                }
                i = i.wrapping_add(1);
            }
            arena_write(mem.wrapping_add(alloc_size), 1, 0xba);
            let ret = asan_validate_addr(true, mem.wrapping_add(alloc_size));
            if ret < 0 {
                return ret;
            }
            buddy_free(buddy(), mem, *count);
            0
        }

        #[inline(never)]
        fn asan_test_buddy_byte(mem: u64, i: i32, freed: bool) -> i32 {
            global();
            if freed && 8 <= i && i64::from(i).cast_unsigned() < 8 + 8 {
                return 0;
            }
            let byte = mem.wrapping_add(i64::from(i).cast_unsigned());
            arena_write(byte, 1, 0xba);
            let ret = asan_validate_addr(freed, byte);
            if ret < 0 {
                return ret;
            }
            0
        }

        #[inline(never)]
        fn asan_test_buddy_uaf_single(alloc_size: u64, mut count: u64) -> i32 {
            global();
            let mem = buddy_alloc(buddy(), alloc_size, count);
            if mem == 0 {
                arena_stdout!("buddy_alloc failed for size %lu", alloc_size);
                return -12;
            }
            let ret = asan_validate();
            if ret < 0 {
                return ret;
            }
            let mut i = zero().cast_signed();
            while i64::from(i).cast_unsigned() < alloc_size
                && !may_goto(&mut count)
            {
                let ret = asan_test_buddy_byte(mem, i, false);
                if ret != 0 {
                    return ret;
                }
                i = i.wrapping_add(1);
            }
            let ret = asan_validate();
            if ret < 0 {
                return ret;
            }
            buddy_free(buddy(), mem, count);
            let mut i = zero().cast_signed();
            while i64::from(i).cast_unsigned() < alloc_size
                && !may_goto(&mut count)
            {
                let ret = asan_test_buddy_byte(mem, i, true);
                if ret != 0 {
                    return ret;
                }
                i = i.wrapping_add(1);
            }
            0
        }

        #[inline(always)]
        fn asan_test_buddy_blob_single(count: &mut u64) -> i32 {
            let alloc_size: u64 = 49 - 1;
            let blob = buddy_alloc(buddy(), alloc_size, *count);
            if blob == 0 {
                return -12;
            }
            arena_write(blob, 1, 0xba);
            let ret = asan_validate_addr(false, blob);
            if ret < 0 {
                return ret;
            }
            arena_write(blob.wrapping_add(47), 1, 0xba);
            let ret = asan_validate_addr(false, blob.wrapping_add(47));
            if ret < 0 {
                return ret;
            }
            arena_write(blob.wrapping_add(48), 1, 0);
            let ret = asan_validate_addr(true, blob.wrapping_add(48));
            if ret < 0 {
                return ret;
            }
            buddy_free(buddy(), blob, *count);
            0
        }

        #[inline(never)]
        fn asan_test_buddy_oob(
            _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
            mut count: u64,
        ) -> u64 {
            sleepable();
            let sizes: [u64; 9] = [7, 8, 17, 18, 64, 256, 317, 512, 1024];
            let ret = buddy_init(buddy(), count);
            if ret != 0 {
                arena_stdout!(
                    "buddy_init failed with %d",
                    i64::from(ret).cast_unsigned(),
                );
                return i64::from(ret).cast_unsigned();
            }
            let mut i = zero();
            while u64::from(i) < 9 && !may_goto(&mut count) {
                let ret = asan_test_buddy_oob_single(
                    sizes[offset(u64::from(i))],
                    &mut count,
                );
                if ret != 0 {
                    arena_stdout!(
                        "%s:%d Failed for size %lu",
                        rodata("asan_test_buddy_oob\0"),
                        171,
                        sizes[offset(u64::from(i))],
                    );
                    buddy_destroy(buddy(), count);
                    return i64::from(ret).cast_unsigned();
                }
                i = i.wrapping_add(1);
            }
            buddy_destroy(buddy(), count);
            let ret = asan_validate();
            if ret < 0 {
                return i64::from(ret).cast_unsigned();
            }
            0
        }

        #[inline(never)]
        fn asan_test_buddy_uaf(
            _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
            mut count: u64,
        ) -> u64 {
            sleepable();
            let sizes: [u64; 8] = [16, 32, 64, 128, 256, 512, 1024, 16384];
            let ret = buddy_init(buddy(), count);
            if ret != 0 {
                arena_stdout!(
                    "buddy_init failed with %d",
                    i64::from(ret).cast_unsigned(),
                );
                return i64::from(ret).cast_unsigned();
            }
            let mut i = zero();
            while u64::from(i) < 8 && !may_goto(&mut count) {
                let ret = asan_test_buddy_uaf_single(
                    sizes[offset(u64::from(i))],
                    count,
                );
                if ret != 0 {
                    arena_stdout!(
                        "%s:%d Failed for size %lu",
                        rodata("asan_test_buddy_uaf\0"),
                        209,
                        sizes[offset(u64::from(i))],
                    );
                    buddy_destroy(buddy(), count);
                    return i64::from(ret).cast_unsigned();
                }
                i = i.wrapping_add(1);
            }
            buddy_destroy(buddy(), count);
            let ret = asan_validate();
            if ret < 0 {
                return i64::from(ret).cast_unsigned();
            }
            0
        }

        #[inline(never)]
        fn asan_test_buddy_blob(
            _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
            mut count: u64,
        ) -> u64 {
            sleepable();
            let iters: i32 = 10;
            let ret = buddy_init(buddy(), count);
            if ret != 0 {
                arena_stdout!(
                    "buddy_init failed with %d",
                    i64::from(ret).cast_unsigned(),
                );
                return i64::from(ret).cast_unsigned();
            }
            let mut i = zero().cast_signed();
            while i < iters && !may_goto(&mut count) {
                let ret = asan_test_buddy_blob_single(&mut count);
                if ret != 0 {
                    arena_stdout!(
                        "%s:%d Failed on iteration %d",
                        rodata("asan_test_buddy_blob\0"),
                        245,
                        i64::from(i).cast_unsigned(),
                    );
                    buddy_destroy(buddy(), count);
                    return i64::from(ret).cast_unsigned();
                }
                i += 1;
            }
            buddy_destroy(buddy(), count);
            let ret = asan_validate();
            if ret < 0 {
                return i64::from(ret).cast_unsigned();
            }
            0
        }

        pending!(
            asan_test_buddy_oob,
            asan_test_buddy_uaf,
            asan_test_buddy_blob,
            => [LinuxSafe, XDP]
        );
    };
};
