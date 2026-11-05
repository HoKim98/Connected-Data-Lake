use core::polyasm::ebpf::{execute, instruction};

use super::*;

/// `3rd/ubpf/tests/errors/err-too-many-instructions.data`,
/// `err_too_many_instructions`: 65536 copies of `0x00000000000001b7` (`mov
/// %r1, 0`), then `exit` with `r0` unwritten, 65537 instructions. uBPF
/// `validate` ends the load at its limit of `UBPF_MAX_INSTS` (`-- error
/// Failed to load code: too many instructions (max 65536)`), and the kernel
/// ends the same program at its `exit` (`R0 !read_ok`): both checkers end
/// the load.
const _: () = {
    const PROGRAM: [u64; 65_537] = {
        let mut program = [instruction(0xb7, 1, 0, 0, 0); 65_537];
        program[65_536] = instruction(0x95, 0, 0, 0, 0);
        program
    };

    #[inline(never)]
    fn err_too_many_instructions() -> u64 {
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_too_many_instructions_kernel() -> u64 {
        execute(&PROGRAM)
    }

    breaks!(err_too_many_instructions      => [EBPF]);
    breaks!(err_too_many_instructions_kernel      => [LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/elf/ok.data` and the 20 other files of `tests/elf`: the
/// ELF object `template` of `test_framework/test_elf.py` builds (`mov %r1,
/// 1764; call 0xffffffff; exit`, the call relocated against the symbol
/// `sqrti`), patched by the `-- pyelf` section of each file. `ok.data` keeps
/// it and runs to the square root of 1764 (`-- result 0x2a`); the others
/// patch a field `ubpf_load_elf` ends the load at, before `validate`: `--
/// error Failed to load code: bad relocation offset`, `bad string table
/// section index`, `bad symbol index`, `bad symbol name`, `bad symbol table
/// section index`, `bad relocation type 3`, `bad section header offset or
/// size` (twice), `bad section offset or size` (twice), `not enough data for
/// ELF header`, `text section not found`, `function 'qrti' not found`, `too
/// many sections`, `wrong byte order`, `wrong class`, `wrong machine,
/// expected none or BPF, got 1`, `wrong OS ABI`, `wrong type, expected
/// relocatable` and `wrong version`. uBPF loads `ok.data` and ends the 20
/// loads. Each row names one file.
const _: () = {
    #[inline(never)]
    fn elf_ok() -> u64 {
        let r1: u64 = 1764;
        sqrti(r1)
    }

    holds!(elf_ok      => [EBPF]);

    #[rustc_macro_transparency = "semiopaque"]
    macro elf($($name:ident;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                ended()
            }

            breaks!($name => [EBPF]);
        )+
    }

    elf! {
        elf_bad_rel_offset;
        elf_bad_rel_strtab_index;
        elf_bad_rel_symbol_index;
        elf_bad_rel_symbol_name;
        elf_bad_rel_symbol_table_section_index;
        elf_bad_rel_type;
        elf_bad_section_header_offset;
        elf_bad_section_header_size;
        elf_bad_section_offset;
        elf_bad_section_size;
        elf_ehdr_short;
        elf_no_text_section;
        elf_rel_sym_not_found;
        elf_too_many_sections;
        elf_wrong_byte_order;
        elf_wrong_class;
        elf_wrong_machine;
        elf_wrong_osabi;
        elf_wrong_type;
        elf_wrong_version;
    }
};

/// `ubpf_test_custom_local_function_stack_size_unaligned.cc` of
/// `3rd/ubpf/custom_tests/srcs`, `custom_local_function_stack_size_unaligned`:
/// the empty program under a `stack_usage_calculator` that answers 17 bytes,
/// a size off the 16-byte alignment of a frame. uBPF ends the load (`Failed
/// to load program: local function (at PC 0) has improperly sized stack use
/// (17)`, `ubpf_calculate_stack_usage_for_local_func`).
const _: () = {
    #[inline(never)]
    fn custom_local_function_stack_size_unaligned() -> u64 {
        ended()
    }

    breaks!(custom_local_function_stack_size_unaligned      => [EBPF]);
};

/// Scalar and memory operations from `lib/test_bpf.c:8237`.
const _: () = {
    #[inline(never)]
    fn bpf_ldx_mem_bpf_b_base() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x102030405060708;
        let r2: u64 = 8;
        store64(r10, -8, r1);
        let mut r0 = load8(r10, -8);
        'insn8: {
            if r0 != r2 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_b_msb_set() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x8182838485868788;
        let r2: u64 = 136;
        store64(r10, -8, r1);
        let mut r0 = load8(r10, -8);
        'insn8: {
            if r0 != r2 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_base() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x102030405060708;
        let r2: u64 = 1800;
        store64(r10, -8, r1);
        let mut r0 = load16(r10, -8);
        'insn8: {
            if r0 != r2 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_msb_set() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x8182838485868788;
        let r2: u64 = 34696;
        store64(r10, -8, r1);
        let mut r0 = load16(r10, -8);
        'insn8: {
            if r0 != r2 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_base() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x102030405060708;
        let r2: u64 = 0x5060708;
        store64(r10, -8, r1);
        let mut r0 = load32(r10, -8);
        'insn8: {
            if r0 != r2 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_msb_set() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x8182838485868788;
        let r2: u64 = 0x85868788;
        store64(r10, -8, r1);
        let mut r0 = load32(r10, -8);
        'insn8: {
            if r0 != r2 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_base() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x102030405060708;
        store64(r10, -8, r1);
        let mut r0 = load64(r10, -8);
        'insn6: {
            if r0 != r1 {
                break 'insn6;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_msb_set() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x8182838485868788;
        store64(r10, -8, r1);
        let mut r0 = load64(r10, -8);
        'insn6: {
            if r0 != r1 {
                break 'insn6;
            }
            r0 = 0;
        }
        r0
    }

    holds!(
        bpf_ldx_mem_bpf_b_base,
        bpf_ldx_mem_bpf_b_msb_set,
        bpf_ldx_mem_bpf_h_base,
        bpf_ldx_mem_bpf_h_msb_set,
        bpf_ldx_mem_bpf_w_base,
        bpf_ldx_mem_bpf_w_msb_set,
        bpf_ldx_mem_bpf_dw_base,
        bpf_ldx_mem_bpf_dw_msb_set     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:11961`.
const _: () = {
    #[inline(never)]
    fn ldx_mem_b_operand_register_aliasing() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store8(r10, -8, 123);
        let r0 = r10;
        let r0 = load8(r0, -8);
        r0
    }

    holds!(ldx_mem_b_operand_register_aliasing      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:11974`.
const _: () = {
    #[inline(never)]
    fn ldx_mem_h_operand_register_aliasing() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store16(r10, -8, 12345);
        let r0 = r10;
        let r0 = load16(r0, -8);
        r0
    }

    holds!(ldx_mem_h_operand_register_aliasing      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:11987`.
const _: () = {
    #[inline(never)]
    fn ldx_mem_w_operand_register_aliasing() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store32(r10, -8, 0x75bcd15);
        let r0 = r10;
        let r0 = load32(r0, -8);
        r0
    }

    holds!(ldx_mem_w_operand_register_aliasing      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12000`.
const _: () = {
    #[inline(never)]
    fn ldx_mem_dw_operand_register_aliasing() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0x123456789abcdef;
        store64(r10, -8, r1);
        let r0 = r10;
        let r0 = load64(r0, -8);
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(ldx_mem_dw_operand_register_aliasing      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:8277`.
const _: () = {
    #[inline(never)]
    fn bpf_ldx_mem_bpf_b_negative_offset(mem: &mut [u8; 512]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 136;
        let r1 = r1.wrapping_add(512);
        store8(r1, -256, r2);
        let mut r0 = load8(r1, -256);
        'insn9: {
            if r0 != r3 {
                break 'insn9;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_b_negative_offset_kernel(
        context: &mut [u64; 24],
    ) -> u64 {
        let r1 = core::ptr::from_mut(context).cast::<u8>();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 136;
        let r1 = r1.wrapping_add(512);
        store8(r1, -256, r2);
        let mut r0 = load8(r1, -256);
        'insn9: {
            if r0 != r3 {
                break 'insn9;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_b_small_positive_offset(mem: &mut [u8; 512]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 136;
        store8(r1, 256, r2);
        let mut r0 = load8(r1, 256);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_b_small_positive_offset_kernel(
        context: &mut [u64; 24],
    ) -> u64 {
        let r1 = core::ptr::from_mut(context).cast::<u8>();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 136;
        store8(r1, 256, r2);
        let mut r0 = load8(r1, 256);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_b_large_positive_offset(mem: &mut [u8; 4112]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 136;
        store8(r1, 4096, r2);
        let mut r0 = load8(r1, 4096);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_b_large_positive_offset_kernel(
        context: &mut [u64; 24],
    ) -> u64 {
        let r1 = core::ptr::from_mut(context).cast::<u8>();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 136;
        store8(r1, 4096, r2);
        let mut r0 = load8(r1, 4096);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_negative_offset(mem: &mut [u8; 512]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 34696;
        let r1 = r1.wrapping_add(512);
        store16(r1, -256, r2);
        let mut r0 = load16(r1, -256);
        'insn9: {
            if r0 != r3 {
                break 'insn9;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_negative_offset_kernel(
        context: &mut [u64; 24],
    ) -> u64 {
        let r1 = core::ptr::from_mut(context).cast::<u8>();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 34696;
        let r1 = r1.wrapping_add(512);
        store16(r1, -256, r2);
        let mut r0 = load16(r1, -256);
        'insn9: {
            if r0 != r3 {
                break 'insn9;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_small_positive_offset(mem: &mut [u8; 512]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 34696;
        store16(r1, 256, r2);
        let mut r0 = load16(r1, 256);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_small_positive_offset_kernel(
        context: &mut [u64; 24],
    ) -> u64 {
        let r1 = core::ptr::from_mut(context).cast::<u8>();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 34696;
        store16(r1, 256, r2);
        let mut r0 = load16(r1, 256);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_large_positive_offset(mem: &mut [u8; 8208]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 34696;
        store16(r1, 8192, r2);
        let mut r0 = load16(r1, 8192);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_large_positive_offset_kernel(
        context: &mut [u64; 24],
    ) -> u64 {
        let r1 = core::ptr::from_mut(context).cast::<u8>();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 34696;
        store16(r1, 8192, r2);
        let mut r0 = load16(r1, 8192);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_unaligned_positive_offset(mem: &mut [u8; 32]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 34696;
        store16(r1, 13, r2);
        let mut r0 = load16(r1, 13);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_h_unaligned_positive_offset_kernel(
        context: &mut [u64; 24],
    ) -> u64 {
        let _r1 = core::ptr::from_mut(context).cast::<u8>();
        let _r2: u64 = 0x8182838485868788;
        let _r3: u64 = 34696;
        ended()
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_negative_offset(mem: &mut [u8; 512]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 0x85868788;
        let r1 = r1.wrapping_add(512);
        store32(r1, -256, r2);
        let mut r0 = load32(r1, -256);
        'insn9: {
            if r0 != r3 {
                break 'insn9;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_negative_offset_kernel(
        context: &mut [u64; 24],
    ) -> u64 {
        let r1 = core::ptr::from_mut(context).cast::<u8>();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 0x85868788;
        let r1 = r1.wrapping_add(512);
        store32(r1, -256, r2);
        let mut r0 = load32(r1, -256);
        'insn9: {
            if r0 != r3 {
                break 'insn9;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_small_positive_offset(mem: &mut [u8; 512]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 0x85868788;
        store32(r1, 256, r2);
        let mut r0 = load32(r1, 256);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_small_positive_offset_kernel(
        context: &mut [u64; 24],
    ) -> u64 {
        let r1 = core::ptr::from_mut(context).cast::<u8>();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 0x85868788;
        store32(r1, 256, r2);
        let mut r0 = load32(r1, 256);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_large_positive_offset(mem: &mut [u8; 16400]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 0x85868788;
        store32(r1, 16384, r2);
        let mut r0 = load32(r1, 16384);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_large_positive_offset_kernel(
        context: &mut [u64; 24],
    ) -> u64 {
        let r1 = core::ptr::from_mut(context).cast::<u8>();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 0x85868788;
        store32(r1, 16384, r2);
        let mut r0 = load32(r1, 16384);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_unaligned_positive_offset(mem: &mut [u8; 32]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r3: u64 = 0x85868788;
        store32(r1, 13, r2);
        let mut r0 = load32(r1, 13);
        'insn8: {
            if r0 != r3 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_w_unaligned_positive_offset_kernel(
        context: &mut [u64; 24],
    ) -> u64 {
        let _r1 = core::ptr::from_mut(context).cast::<u8>();
        let _r2: u64 = 0x8182838485868788;
        let _r3: u64 = 0x85868788;
        ended()
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_negative_offset(mem: &mut [u8; 512]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        let r1 = r1.wrapping_add(512);
        store64(r1, -256, r2);
        let mut r0 = load64(r1, -256);
        'insn7: {
            if r0 != r2 {
                break 'insn7;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_negative_offset_kernel(
        context: &mut [u64; 24],
    ) -> u64 {
        let r1 = core::ptr::from_mut(context).cast::<u8>();
        let r2: u64 = 0x8182838485868788;
        let r1 = r1.wrapping_add(512);
        store64(r1, -256, r2);
        let mut r0 = load64(r1, -256);
        'insn7: {
            if r0 != r2 {
                break 'insn7;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_small_positive_offset(mem: &mut [u8; 512]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        store64(r1, 256, r2);
        let mut r0 = load64(r1, 256);
        'insn6: {
            if r0 != r2 {
                break 'insn6;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_small_positive_offset_kernel(
        context: &mut [u64; 24],
    ) -> u64 {
        let r1 = core::ptr::from_mut(context).cast::<u8>();
        let r2: u64 = 0x8182838485868788;
        store64(r1, 256, r2);
        let mut r0 = load64(r1, 256);
        'insn6: {
            if r0 != r2 {
                break 'insn6;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_large_positive_offset(mem: &mut [u8; 32768]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        store64(r1, 32760, r2);
        let mut r0 = load64(r1, 32760);
        'insn6: {
            if r0 != r2 {
                break 'insn6;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_large_positive_offset_kernel(
        context: &mut [u64; 24],
    ) -> u64 {
        let r1 = core::ptr::from_mut(context).cast::<u8>();
        let r2: u64 = 0x8182838485868788;
        store64(r1, 32760, r2);
        let mut r0 = load64(r1, 32760);
        'insn6: {
            if r0 != r2 {
                break 'insn6;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_unaligned_positive_offset(mem: &mut [u8; 32]) -> u64 {
        let r1 = mem.as_mut_ptr();
        let r2: u64 = 0x8182838485868788;
        store64(r1, 13, r2);
        let mut r0 = load64(r1, 13);
        'insn6: {
            if r0 != r2 {
                break 'insn6;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_mem_bpf_dw_unaligned_positive_offset_kernel(
        context: &mut [u64; 24],
    ) -> u64 {
        let _r1 = core::ptr::from_mut(context).cast::<u8>();
        let _r2: u64 = 0x8182838485868788;
        ended()
    }

    holds!(
        bpf_ldx_mem_bpf_b_negative_offset,
        bpf_ldx_mem_bpf_b_small_positive_offset,
        bpf_ldx_mem_bpf_b_large_positive_offset,
        bpf_ldx_mem_bpf_h_negative_offset,
        bpf_ldx_mem_bpf_h_small_positive_offset,
        bpf_ldx_mem_bpf_h_large_positive_offset,
        bpf_ldx_mem_bpf_h_unaligned_positive_offset,
        bpf_ldx_mem_bpf_w_negative_offset,
        bpf_ldx_mem_bpf_w_small_positive_offset,
        bpf_ldx_mem_bpf_w_large_positive_offset,
        bpf_ldx_mem_bpf_w_unaligned_positive_offset,
        bpf_ldx_mem_bpf_dw_negative_offset,
        bpf_ldx_mem_bpf_dw_small_positive_offset,
        bpf_ldx_mem_bpf_dw_large_positive_offset,
        bpf_ldx_mem_bpf_dw_unaligned_positive_offset     => [EBPF]
    );
    breaks!(
        bpf_ldx_mem_bpf_b_negative_offset_kernel,
        bpf_ldx_mem_bpf_b_small_positive_offset_kernel,
        bpf_ldx_mem_bpf_b_large_positive_offset_kernel,
        bpf_ldx_mem_bpf_h_negative_offset_kernel,
        bpf_ldx_mem_bpf_h_small_positive_offset_kernel,
        bpf_ldx_mem_bpf_h_large_positive_offset_kernel,
        bpf_ldx_mem_bpf_h_unaligned_positive_offset_kernel,
        bpf_ldx_mem_bpf_w_negative_offset_kernel,
        bpf_ldx_mem_bpf_w_small_positive_offset_kernel,
        bpf_ldx_mem_bpf_w_large_positive_offset_kernel,
        bpf_ldx_mem_bpf_w_unaligned_positive_offset_kernel,
        bpf_ldx_mem_bpf_dw_negative_offset_kernel,
        bpf_ldx_mem_bpf_dw_small_positive_offset_kernel,
        bpf_ldx_mem_bpf_dw_large_positive_offset_kernel,
        bpf_ldx_mem_bpf_dw_unaligned_positive_offset_kernel     => [LinuxSafe, XDP]
    );
};
