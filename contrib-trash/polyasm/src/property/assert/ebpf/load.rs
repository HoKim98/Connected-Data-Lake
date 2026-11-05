use core::polyasm::ebpf::{execute, execute_context_mut, instruction};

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
/// Integer square root of 1764 from the scalar calculation in uBPF's
/// `elf/ok.data`.
const _: () = {
    #[inline(never)]
    fn elf_ok() -> u64 {
        let r1: u64 = 1764;
        u64::from(low32(r1).isqrt())
    }

    holds!(elf_ok      => [EBPF]);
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
        const PROGRAM: [u64; 9] = [
            instruction(0x18, 2, 0, 0, -2054781048),
            instruction(0x00, 0, 0, 0, -2122153084),
            instruction(0x18, 3, 0, 0, 34696),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0x6b, 1, 2, 13, 0),
            instruction(0x69, 0, 1, 13, 0),
            instruction(0x5d, 0, 3, 1, 0),
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        // SAFETY: the exclusive u64 array contains 192 initialized bytes.
        // This byte reborrow retains its allocation and 8-byte base alignment.
        let memory =
            unsafe { &mut *core::ptr::from_mut(context).cast::<[u8; 192]>() };
        execute_context_mut::<0, 9, 192>(&PROGRAM, memory)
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
        const PROGRAM: [u64; 9] = [
            instruction(0x18, 2, 0, 0, -2054781048),
            instruction(0x00, 0, 0, 0, -2122153084),
            instruction(0x18, 3, 0, 0, -2054781048),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0x63, 1, 2, 13, 0),
            instruction(0x61, 0, 1, 13, 0),
            instruction(0x5d, 0, 3, 1, 0),
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        // SAFETY: the exclusive u64 array contains 192 initialized bytes.
        // This byte reborrow retains its allocation and 8-byte base alignment.
        let memory =
            unsafe { &mut *core::ptr::from_mut(context).cast::<[u8; 192]>() };
        execute_context_mut::<0, 9, 192>(&PROGRAM, memory)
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
        const PROGRAM: [u64; 7] = [
            instruction(0x18, 2, 0, 0, -2054781048),
            instruction(0x00, 0, 0, 0, -2122153084),
            instruction(0x7b, 1, 2, 13, 0),
            instruction(0x79, 0, 1, 13, 0),
            instruction(0x5d, 0, 2, 1, 0),
            instruction(0xb7, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        // SAFETY: the exclusive u64 array contains 192 initialized bytes.
        // This byte reborrow retains its allocation and 8-byte base alignment.
        let memory =
            unsafe { &mut *core::ptr::from_mut(context).cast::<[u8; 192]>() };
        execute_context_mut::<0, 7, 192>(&PROGRAM, memory)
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
