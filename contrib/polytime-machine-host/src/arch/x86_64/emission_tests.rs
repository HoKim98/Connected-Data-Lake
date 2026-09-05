//! The bytes this emitter writes for the rows it has answered.
//!
//! Every assertion here is a byte sequence and every sequence is LLVM's own
//! answer for the instructions the row is meant to be. That is the point of
//! the file: an emitter checked against a structure it also filled in would
//! pass while writing a register into the wrong field of the operand byte,
//! because both halves would be reading the same mistake. A disassembler that
//! never saw this crate reads these bytes as the program named in each
//! canary's message, or it reads something else and the number here is
//! different.
//!
//! # What is *not* held here
//!
//! Rows nobody has written. The trait names five hundred and fifty and this
//! emitter answers a few of them; a canary for a row with no body would be a
//! canary that cannot fail for the reason it was written, and the compiler
//! already names every unanswered row at the `impl` itself. So this file
//! grows with the emitter, one canary per row that exists, and stays a file
//! of things that ran.
//!
//! # The fixture
//!
//! [`spelled`] stands one emitter up over the room a caller lends and hands
//! back what a row wrote. It is chosen by each canary and chooses for none of
//! them: it takes what to write as a closure, so it never knows which row it
//! is serving and has nothing to decide on if it did.

use ::core::mem::{MaybeUninit, transmute};

use ::alloc::{vec, vec::Vec};

use crate::{
    Emitter, NativeEmitter, NativeMachineOptions, Result, Transfer, Waiting,
    native::{Entered, NativeMachineInput, Pending},
    sys::linux::virtual_memory::VirtualMemory,
};
use ::polyasm_format::{
    bank::IntegerFile,
    executable::REGISTER_SET_WIDTH,
    operands::carried,
    register::{Banked, Register as Guest},
};
use ::polytime_core::{capability::Capabilities, machine::Labeled};
use ::wasm_direct_core::buf::{Buf, BufMut};

/// How many bytes one canary lends a record.
///
/// Wider than the longest row spelled below, because what a canary is testing
/// is the spelling and not the refusal a short slice would produce; the row
/// that runs out of room is held by the alphabet's own canary next door.
const LENT: usize = 256;

/// How many landings, jumps and entries one canary lends a record.
const ROOM: usize = 8;

const PAGE: usize = 4_096;

/// Stands one emitter up over the room it is lent and answers what a row
/// wrote.
///
/// The record is opened before the row and closed after it, because the two
/// are what make a jump's displacement a number: a jump is written before the
/// step it reaches, and the close is the first moment every step is a byte.
fn spelled<Row>(row: Row) -> Option<Vec<u8>>
where
    Row: FnOnce(&mut NativeEmitter<'_>) -> Result<()>,
{
    let mut bytes = [u8::default(); LENT];
    let mut linear = [u8::default(); LENT];
    let mut file = [u64::default(); REGISTER_SET_WIDTH];
    let mut landings: [Option<usize>; ROOM] = [None; ROOM];
    let mut transfers: [Option<Waiting>; ROOM] = [None; ROOM];
    let mut pendings: [Option<Pending>; ROOM] = [None; ROOM];
    let written = {
        let mut emission = NativeEmitter::create(NativeMachineInput {
            code: &mut bytes,
            capabilities: Capabilities::default(),
            landings: &mut landings,
            linear_memory: &mut linear,
            options: NativeMachineOptions::default(),
            pending_relocations: &mut pendings,
            register_file: &mut file,
            waiting_transfers: &mut transfers,
        })
        .ok()?;
        emission.open(u32::default()).ok()?;
        row(&mut emission).ok()?;
        emission.close().ok()?
    };
    bytes.get(..written).map(<[u8]>::to_vec)
}

/// The guest register one canary names, in the file every row below reads.
///
/// Written as the struct literal and never as a number: the file is named at
/// the site, so a canary that meant the floating one would stop the build at
/// this field rather than index the integer one and pass.
fn guest(register: Guest) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

fn ran(bytes: &[u8], file: &mut [u64], linear: &mut [u8]) -> u32 {
    let mut memory =
        VirtualMemory::anonymous(PAGE).expect("a page that will not map");
    let room = memory.as_mut_slice();
    for (cell, byte) in room.iter_mut().zip(bytes.iter().copied()) {
        *cell = MaybeUninit::new(byte);
    }
    let executable = memory
        .into_executable()
        .expect("a page that will not turn executable");
    let entered: extern "C" fn(*mut u64, *mut u8) -> u32 =
        // SAFETY: the mapping holds one complete record beginning at its
        // first byte, entered with the register file and linear memory in the
        // two host argument registers and ending in a return.
        unsafe { transmute(executable.as_ptr()) };
    entered(file.as_mut_ptr(), linear.as_mut_ptr())
}

/// Nothing that changes the guest, in one byte.
#[test]
fn a_no_operation_is_one_byte() {
    assert_eq!(
        spelled(|emission| emission.emit_Nop(&carried::Nop {})),
        Some(vec![0x90]),
        "nop",
    );
}

/// A returned body answers the status the options name and leaves.
#[test]
fn a_return_answers_the_status_the_options_name() {
    assert_eq!(
        spelled(|emission| emission.emit_Ret(&carried::Ret {})),
        Some(vec![0xb8, 0x00, 0x00, 0x00, 0x00, 0xc3]),
        "movl $0, %eax; retq",
    );
}

#[test]
fn a_two_argument_call_places_a_crossed_pair_in_parallel() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_Call2(&carried::Call2 {
                argument0: guest(Guest::R1),
                argument1: guest(Guest::R0),
                record: 7,
            })
        }),
        Some(vec![
            0x48, 0x8b, 0x47, 0x08, 0x48, 0x8b, 0x0f, 0x48, 0x89, 0x07, 0x48,
            0x89, 0x4f, 0x08, 0xe8, 0x00, 0x00, 0x00, 0x00,
        ]),
        "movq 8(%rdi), %rax; movq (%rdi), %rcx; movq %rax, (%rdi); movq \
         %rcx, 8(%rdi); call 0",
    );
}

/// A jump reaching a step already landed on is measured from its own end.
#[test]
fn a_jump_reaches_a_landing_from_the_end_of_its_own_bytes() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_label(Labeled {
                step: u32::default(),
            })?;
            emission.emit_Jump(&carried::Jump {
                target: u32::default(),
            })
        }),
        Some(vec![0xe9, 0xfb, 0xff, 0xff, 0xff]),
        "jmp -5",
    );
}

/// A copy of a counted run is the processor's own repeated byte copy.
///
/// The two roles the copy takes are saved around it, the guest's offsets are
/// added to the memory base before they are handed over, and the direction is
/// towards the high end because the row promises the runs do not overlap.
#[test]
fn a_memory_copy_is_the_repeated_byte_copy_with_the_roles_saved() {
    assert_eq!(
        spelled(|emission| emission.emit_MemoryCopy(&carried::MemoryCopy {
            destination: guest(Guest::R1),
            source: guest(Guest::R2),
            count: guest(Guest::R3),
        })),
        Some(vec![
            0x4c, 0x8b, 0xc7, 0x4c, 0x8b, 0xce, 0x48, 0x8b, 0x4f, 0x18, 0x48,
            0x8b, 0x77, 0x10, 0x49, 0x03, 0xf1, 0x48, 0x8b, 0x7f, 0x08, 0x49,
            0x03, 0xf9, 0xf3, 0xa4, 0x49, 0x8b, 0xf1, 0x49, 0x8b, 0xf8,
        ]),
        "movq %rdi, %r8; movq %rsi, %r9; movq 24(%rdi), %rcx; movq \
         16(%rdi), %rsi; addq %r9, %rsi; movq 8(%rdi), %rdi; addq %r9, \
         %rdi; rep movsb; movq %r9, %rsi; movq %r8, %rdi",
    );
}

#[test]
fn an_eight_byte_memory_copy_is_one_scalar_load_and_store() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_MemoryCopy8(&carried::MemoryCopy8 {
                destination: guest(Guest::R1),
                source: guest(Guest::R2),
            })
        }),
        Some(vec![
            0x48, 0x8b, 0x47, 0x10, 0x48, 0x8b, 0x57, 0x08, 0x48, 0x8b, 0x04,
            0x06, 0x48, 0x89, 0x04, 0x16,
        ]),
    );
}

#[test]
fn an_eight_byte_memory_copy_changes_exactly_its_destination() {
    const SOURCE: usize = 19;
    const DESTINATION: usize = 103;
    const LENGTH: usize = 8;

    let bytes = spelled(|emission| {
        emission.emit_MemoryCopy8(&carried::MemoryCopy8 {
            destination: guest(Guest::R17),
            source: guest(Guest::R23),
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("an eight-byte copy and return");
    let mut file = [u64::default(); REGISTER_SET_WIDTH];
    file[usize::from(Guest::R17.number())] =
        u64::try_from(DESTINATION).expect("a destination offset");
    file[usize::from(Guest::R23.number())] =
        u64::try_from(SOURCE).expect("a source offset");
    let mut linear = [0xa5_u8; 192];
    linear[SOURCE..SOURCE + LENGTH]
        .copy_from_slice(&[0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe]);
    let before = linear;
    let mut expected = before;
    expected[DESTINATION..DESTINATION + LENGTH]
        .copy_from_slice(&before[SOURCE..SOURCE + LENGTH]);

    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(linear, expected);
}

#[test]
fn a_sixty_four_byte_memory_copy_loads_every_vector_before_storing() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_MemoryCopy64(&carried::MemoryCopy64 {
                destination: guest(Guest::R1),
                source: guest(Guest::R2),
            })
        }),
        Some(vec![
            0x48, 0x8b, 0x47, 0x10, 0x48, 0x8b, 0x57, 0x08, 0x0f, 0x10, 0x04,
            0x06, 0x0f, 0x10, 0x4c, 0x06, 0x10, 0x0f, 0x10, 0x54, 0x06, 0x20,
            0x0f, 0x10, 0x5c, 0x06, 0x30, 0x0f, 0x11, 0x04, 0x16, 0x0f, 0x11,
            0x4c, 0x16, 0x10, 0x0f, 0x11, 0x54, 0x16, 0x20, 0x0f, 0x11, 0x5c,
            0x16, 0x30,
        ]),
    );
}

#[test]
fn a_sixty_four_byte_memory_copy_changes_exactly_its_destination() {
    const SOURCE: usize = 17;
    const DESTINATION: usize = 97;
    const LENGTH: usize = 64;

    let bytes = spelled(|emission| {
        emission.emit_MemoryCopy64(&carried::MemoryCopy64 {
            destination: guest(Guest::R29),
            source: guest(Guest::R11),
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("a sixty-four-byte copy and return");
    let mut file = [u64::default(); REGISTER_SET_WIDTH];
    file[usize::from(Guest::R29.number())] =
        u64::try_from(DESTINATION).expect("a destination offset");
    file[usize::from(Guest::R11.number())] =
        u64::try_from(SOURCE).expect("a source offset");
    let mut linear = [0x5a_u8; 192];
    for (index, byte) in linear[SOURCE..SOURCE + LENGTH].iter_mut().enumerate()
    {
        *byte = u8::try_from(index)
            .expect("a source byte index")
            .wrapping_mul(3)
            .wrapping_add(1);
    }
    let before = linear;
    let mut expected = before;
    expected[DESTINATION..DESTINATION + LENGTH]
        .copy_from_slice(&before[SOURCE..SOURCE + LENGTH]);

    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(linear, expected);
}

/// A move of a counted run carries both directions and the chip takes one.
///
/// The comparison is between the two host addresses and the low-end spelling
/// starts each of them at the last byte of the run, which is the count added
/// and one byte taken back.
#[test]
fn a_memory_move_carries_both_directions_and_chooses_at_run_time() {
    assert_eq!(
        spelled(|emission| emission.emit_MemoryMove(&carried::MemoryMove {
            destination: guest(Guest::R1),
            source: guest(Guest::R2),
            count: guest(Guest::R3),
        })),
        Some(vec![
            0x57, 0x56, 0x48, 0x8b, 0x47, 0x18, 0x48, 0x8b, 0xc8, 0x48, 0x8b,
            0x47, 0x10, 0x48, 0x03, 0xc6, 0x50, 0x48, 0x8b, 0x47, 0x08, 0x48,
            0x03, 0xc6, 0x48, 0x8b, 0xf8, 0x5e, 0x48, 0x39, 0xf7, 0x0f, 0x86,
            0x17, 0x00, 0x00, 0x00, 0x48, 0x03, 0xf1, 0x48, 0x03, 0xf9, 0x48,
            0x83, 0xee, 0x01, 0x48, 0x83, 0xef, 0x01, 0xfd, 0xf3, 0xa4, 0xfc,
            0xe9, 0x03, 0x00, 0x00, 0x00, 0xfc, 0xf3, 0xa4, 0x5e, 0x5f,
        ]),
        "… popq %rsi; cmpq %rsi, %rdi; jbe 23; addq %rcx, %rsi; addq %rcx, \
         %rdi; subq $1, %rsi; subq $1, %rdi; std; rep movsb; cld; jmp 3; cld; \
         rep movsb; popq %rsi; popq %rdi",
    );
}

/// A fill of a counted run is the processor's own repeated byte store.
///
/// The memory base keeps its register here, because the store reads no source
/// and only the file's register is taken.
#[test]
fn a_memory_set_is_the_repeated_byte_store() {
    assert_eq!(
        spelled(|emission| emission.emit_MemorySet(&carried::MemorySet {
            destination: guest(Guest::R1),
            fill: guest(Guest::R2),
            count: guest(Guest::R3),
        })),
        Some(vec![
            0x57, 0x48, 0x8b, 0x47, 0x18, 0x48, 0x8b, 0xc8, 0x48, 0x8b, 0x47,
            0x08, 0x48, 0x03, 0xc6, 0x50, 0x48, 0x8b, 0x47, 0x10, 0x5f, 0xfc,
            0xf3, 0xaa, 0x5f,
        ]),
        "pushq %rdi; movq 24(%rdi), %rax; movq %rax, %rcx; movq 8(%rdi), \
         %rax; addq %rsi, %rax; pushq %rax; movq 16(%rdi), %rax; popq %rdi; \
         cld; rep stosb; popq %rdi",
    );
}

/// A comparison of two counted runs answers a sign and never a difference.
///
/// The flags are set before the comparison as well as by it, so a run of no
/// bytes answers equal instead of reading whatever the address arithmetic
/// left behind.
#[test]
fn a_memory_compare_answers_one_of_three_signs() {
    assert_eq!(
        spelled(|emission| emission.emit_MemoryCompare(
            &carried::MemoryCompare {
                answer: guest(Guest::R0),
                lhs: guest(Guest::R1),
                rhs: guest(Guest::R2),
                count: guest(Guest::R3),
            }
        )),
        Some(vec![
            0x57, 0x56, 0x48, 0x8b, 0x47, 0x18, 0x48, 0x8b, 0xc8, 0x48, 0x8b,
            0x47, 0x08, 0x48, 0x03, 0xc6, 0x50, 0x48, 0x8b, 0x47, 0x10, 0x48,
            0x03, 0xc6, 0x48, 0x8b, 0xf8, 0x5e, 0xfc, 0x48, 0x85, 0xc9, 0xf3,
            0xa6, 0x40, 0x0f, 0x97, 0xc0, 0x40, 0x0f, 0x92, 0xc1, 0x48, 0x0f,
            0xb6, 0xc0, 0x48, 0x0f, 0xb6, 0xc9, 0x48, 0x2b, 0xc1, 0x5e, 0x5f,
            0x48, 0x89, 0x07,
        ]),
        "… cld; testq %rcx, %rcx; repe cmpsb; seta %al; setb %cl; movzbq %al, \
         %rax; movzbq %cl, %rcx; subq %rcx, %rax; popq %rsi; popq %rdi; movq \
         %rax, (%rdi)",
    );
}

/// A branch on a register reads the whole register and not its low half.
#[test]
fn a_branch_on_a_register_reads_the_whole_register() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_label(Labeled {
                step: u32::default(),
            })?;
            emission.emit_BrIf(&carried::BrIf {
                condition: guest(Guest::R2),
                target: u32::default(),
            })
        }),
        Some(vec![
            0x48, 0x8b, 0x47, 0x10, 0x48, 0x85, 0xc0, 0x0f, 0x85, 0xf3, 0xff,
            0xff, 0xff,
        ]),
        "movq 16(%rdi), %rax; testq %rax, %rax; jne -13",
    );
}

/// A branch on a register taken the other way reads it the same width.
#[test]
fn a_branch_on_an_empty_register_reads_it_the_same_width() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_label(Labeled {
                step: u32::default(),
            })?;
            emission.emit_BrIfNot(&carried::BrIfNot {
                condition: guest(Guest::R2),
                target: u32::default(),
            })
        }),
        Some(vec![
            0x48, 0x8b, 0x47, 0x10, 0x48, 0x85, 0xc0, 0x0f, 0x84, 0xf3, 0xff,
            0xff, 0xff,
        ]),
        "movq 16(%rdi), %rax; testq %rax, %rax; je -13",
    );
}

/// A narrow comparison carries no widening prefix, which is what makes it
/// narrow.
#[test]
fn a_narrow_comparison_carries_no_widening_prefix() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_label(Labeled {
                step: u32::default(),
            })?;
            emission.emit_BrIfXeq32(&carried::BrIfXeq32 {
                lhs: guest(Guest::R1),
                rhs: guest(Guest::R2),
                target: u32::default(),
            })
        }),
        Some(vec![
            0x8b, 0x47, 0x08, 0x3b, 0x47, 0x10, 0x0f, 0x84, 0xf4, 0xff, 0xff,
            0xff,
        ]),
        "movl 8(%rdi), %eax; cmpl 16(%rdi), %eax; je -12",
    );
}

/// A wide comparison is the same instructions with the widening prefix.
///
/// Held beside the narrow one because the prefix is the whole difference
/// between the two rows, and a body that dropped it would compare thirty-two
/// bits of a register the guest wrote sixty-four to.
#[test]
fn a_wide_comparison_is_the_narrow_one_with_the_prefix() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_label(Labeled {
                step: u32::default(),
            })?;
            emission.emit_BrIfXeq64(&carried::BrIfXeq64 {
                lhs: guest(Guest::R1),
                rhs: guest(Guest::R2),
                target: u32::default(),
            })
        }),
        Some(vec![
            0x48, 0x8b, 0x47, 0x08, 0x48, 0x3b, 0x47, 0x10, 0x0f, 0x84, 0xf2,
            0xff, 0xff, 0xff,
        ]),
        "movq 8(%rdi), %rax; cmpq 16(%rdi), %rax; je -14",
    );
}

/// The six narrow comparisons name six different conditions.
///
/// The denominator is every comparing branch this emitter answers at the
/// narrow width, and what is asserted of each is the condition byte the jump
/// carries — the one byte that separates them. Two rows folded onto one
/// condition would branch the same way on different questions, and nothing
/// else in this file would notice.
#[test]
fn the_narrow_comparisons_name_six_conditions_and_no_two_agree() {
    let lhs = guest(Guest::R1);
    let rhs = guest(Guest::R2);
    let target = u32::default();
    let spellings = [
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXeq32(&carried::BrIfXeq32 { lhs, rhs, target })
        }),
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXneq32(&carried::BrIfXneq32 { lhs, rhs, target })
        }),
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXslt32(&carried::BrIfXslt32 { lhs, rhs, target })
        }),
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXslteq32(&carried::BrIfXslteq32 {
                lhs,
                rhs,
                target,
            })
        }),
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXult32(&carried::BrIfXult32 { lhs, rhs, target })
        }),
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXulteq32(&carried::BrIfXulteq32 {
                lhs,
                rhs,
                target,
            })
        }),
    ];
    let conditions: Vec<Option<u8>> = spellings
        .iter()
        .map(|spelling| {
            spelling.as_ref().and_then(|bytes| bytes.get(7)).copied()
        })
        .collect();
    assert_eq!(
        conditions,
        vec![
            Some(0x84),
            Some(0x85),
            Some(0x8c),
            Some(0x8e),
            Some(0x82),
            Some(0x86),
        ],
        "je, jne, jl, jle, jb, jbe",
    );
}

/// The six wide comparisons name the same six conditions one prefix later.
#[test]
fn the_wide_comparisons_name_the_same_six_conditions() {
    let lhs = guest(Guest::R1);
    let rhs = guest(Guest::R2);
    let target = u32::default();
    let spellings = [
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXeq64(&carried::BrIfXeq64 { lhs, rhs, target })
        }),
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXneq64(&carried::BrIfXneq64 { lhs, rhs, target })
        }),
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXslt64(&carried::BrIfXslt64 { lhs, rhs, target })
        }),
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXslteq64(&carried::BrIfXslteq64 {
                lhs,
                rhs,
                target,
            })
        }),
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXult64(&carried::BrIfXult64 { lhs, rhs, target })
        }),
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXulteq64(&carried::BrIfXulteq64 {
                lhs,
                rhs,
                target,
            })
        }),
    ];
    let conditions: Vec<Option<u8>> = spellings
        .iter()
        .map(|spelling| {
            spelling.as_ref().and_then(|bytes| bytes.get(9)).copied()
        })
        .collect();
    assert_eq!(
        conditions,
        vec![
            Some(0x84),
            Some(0x85),
            Some(0x8c),
            Some(0x8e),
            Some(0x82),
            Some(0x86),
        ],
        "je, jne, jl, jle, jb, jbe",
    );
}

/// A move of a guest register moves the whole register.
#[test]
fn a_register_move_moves_the_whole_register() {
    assert_eq!(
        spelled(|emission| emission.emit_Xmov(&carried::Xmov {
            into: guest(Guest::R0),
            from: guest(Guest::R1),
        })),
        Some(vec![0x48, 0x8b, 0x47, 0x08, 0x48, 0x89, 0x07]),
        "movq 8(%rdi), %rax; movq %rax, (%rdi)",
    );
}

/// Nothing and one are written into the whole slot and not its low half.
#[test]
fn the_two_constant_rows_write_the_whole_slot() {
    assert_eq!(
        spelled(|emission| emission.emit_Xzero(&carried::Xzero {
            into: guest(Guest::R1),
        })),
        Some(vec![0x48, 0xc7, 0x47, 0x08, 0x00, 0x00, 0x00, 0x00]),
        "movq $0, 8(%rdi)",
    );
    assert_eq!(
        spelled(|emission| emission.emit_Xone(&carried::Xone {
            into: guest(Guest::R1),
        })),
        Some(vec![0x48, 0xc7, 0x47, 0x08, 0x01, 0x00, 0x00, 0x00]),
        "movq $1, 8(%rdi)",
    );
}

/// A narrow row forms its answer narrow and stores the whole register.
///
/// Both halves matter and neither is spelled by the other. The arithmetic is
/// narrow, so the processor clears the upper half of the register it writes,
/// which is the zero-filling the format states; the store is wide, so the
/// four bytes above the answer are the answer's own zeroes rather than what
/// the guest wrote into that slot before.
#[test]
fn a_narrow_row_forms_narrow_and_stores_wide() {
    assert_eq!(
        spelled(|emission| emission.emit_Xadd32(&carried::Xadd32 {
            into: guest(Guest::R0),
            lhs: guest(Guest::R1),
            rhs: guest(Guest::R2),
        })),
        Some(vec![0x8b, 0x47, 0x08, 0x03, 0x47, 0x10, 0x48, 0x89, 0x07,]),
        "movl 8(%rdi), %eax; addl 16(%rdi), %eax; movq %rax, (%rdi)",
    );
}

/// A wide row is the same three instructions all carrying the prefix.
#[test]
fn a_wide_row_carries_the_prefix_throughout() {
    assert_eq!(
        spelled(|emission| emission.emit_Xadd64(&carried::Xadd64 {
            into: guest(Guest::R0),
            lhs: guest(Guest::R1),
            rhs: guest(Guest::R2),
        })),
        Some(vec![
            0x48, 0x8b, 0x47, 0x08, 0x48, 0x03, 0x47, 0x10, 0x48, 0x89, 0x07,
        ]),
        "movq 8(%rdi), %rax; addq 16(%rdi), %rax; movq %rax, (%rdi)",
    );
}

/// A one-operand row works on the accumulator and stores it whole.
#[test]
fn the_one_operand_rows_name_two_different_operations() {
    assert_eq!(
        spelled(|emission| emission.emit_XBnot32(&carried::XBnot32 {
            into: guest(Guest::R0),
            from: guest(Guest::R1),
        })),
        Some(vec![0x8b, 0x47, 0x08, 0xf7, 0xd0, 0x48, 0x89, 0x07]),
        "movl 8(%rdi), %eax; notl %eax; movq %rax, (%rdi)",
    );
    assert_eq!(
        spelled(|emission| emission.emit_Xneg32(&carried::Xneg32 {
            into: guest(Guest::R0),
            from: guest(Guest::R1),
        })),
        Some(vec![0x8b, 0x47, 0x08, 0xf7, 0xd8, 0x48, 0x89, 0x07]),
        "movl 8(%rdi), %eax; negl %eax; movq %rax, (%rdi)",
    );
}

/// The narrow two-operand rows name six different operations.
///
/// The denominator is every narrow arithmetic row this emitter answers, and
/// what is read out of each is the opcode byte of its middle instruction —
/// the one byte that separates them. Two rows folded onto one opcode would
/// compute the same answer for different questions, and every other assertion
/// in this file would still pass.
#[test]
fn the_narrow_two_operand_rows_name_six_operations_and_no_two_agree() {
    let into = guest(Guest::R0);
    let lhs = guest(Guest::R1);
    let rhs = guest(Guest::R2);
    let spellings = [
        spelled(|emission| {
            emission.emit_Xadd32(&carried::Xadd32 { into, lhs, rhs })
        }),
        spelled(|emission| {
            emission.emit_Xsub32(&carried::Xsub32 { into, lhs, rhs })
        }),
        spelled(|emission| {
            emission.emit_XBand32(&carried::XBand32 { into, lhs, rhs })
        }),
        spelled(|emission| {
            emission.emit_XBor32(&carried::XBor32 { into, lhs, rhs })
        }),
        spelled(|emission| {
            emission.emit_XBxor32(&carried::XBxor32 { into, lhs, rhs })
        }),
    ];
    let operations: Vec<Option<u8>> = spellings
        .iter()
        .map(|spelling| {
            spelling.as_ref().and_then(|bytes| bytes.get(3)).copied()
        })
        .collect();
    assert_eq!(
        operations,
        vec![Some(0x03), Some(0x2b), Some(0x23), Some(0x0b), Some(0x33)],
        "addl, subl, andl, orl, xorl",
    );
    assert_eq!(
        spelled(|emission| {
            emission.emit_XMul32(&carried::XMul32 { into, lhs, rhs })
        }),
        Some(vec![
            0x8b, 0x47, 0x08, 0x0f, 0xaf, 0x47, 0x10, 0x48, 0x89, 0x07,
        ]),
        "movl 8(%rdi), %eax; imull 16(%rdi), %eax; movq %rax, (%rdi)",
    );
}

/// A call the guest computed is refused and never written to somewhere.
///
/// The refusal is the body: this emitter is lent no table of placements, and
/// a call assembled here would enter whatever the number happened to name.
#[test]
fn a_computed_call_reaches_the_dispatcher_the_host_installed() {
    assert_eq!(
        spelled(|emission| emission.emit_CallIndirect(
            &carried::CallIndirect {
                target: guest(Guest::R1),
            }
        )),
        Some(vec![
            0x41, 0x57, 0x41, 0x57, 0x4c, 0x8b, 0x7f, 0x08, 0xff, 0x97, 0x00,
            0x04, 0x00, 0x00, 0x41, 0x5f, 0x41, 0x5f,
        ]),
        "pushq %r15; pushq %r15; movq 8(%rdi), %r15; callq *1024(%rdi); popq %r15; popq %r15",
    );
}

/// A record that opens while one stands open is refused.
#[test]
fn a_second_record_cannot_open_while_one_stands_open() {
    assert_eq!(
        spelled(|emission| emission.open(u32::default())),
        None,
        "two records stood open at once",
    );
}

/// A jump waiting on a step nothing landed on is refused at the close.
///
/// The negative canary beside every branch above: the bytes of a jump whose
/// landing was never marked are a reachable displacement of nothing, so a
/// close that let them stand would leave a body running into itself.
#[test]
fn a_jump_waiting_on_a_step_nobody_landed_on_is_refused() {
    assert_eq!(
        spelled(|emission| emission.emit_Jump(&carried::Jump {
            target: u32::default(),
        })),
        None,
        "a jump waiting on nothing was left carrying empty bytes",
    );
}

#[test]
fn a_data_address_writes_its_linked_guest_address() {
    let mut bytes = [u8::default(); LENT];
    let mut linear = [u8::default(); LENT];
    let mut file = [u64::default(); REGISTER_SET_WIDTH];
    let mut landings: [Option<usize>; ROOM] = [None; ROOM];
    let mut transfers: [Option<Waiting>; ROOM] = [None; ROOM];
    let mut pendings: [Option<Pending>; ROOM] = [None; ROOM];
    let written = {
        let mut emission = NativeEmitter::create(NativeMachineInput {
            code: &mut bytes,
            capabilities: Capabilities::default(),
            landings: &mut landings,
            linear_memory: &mut linear,
            options: NativeMachineOptions::default(),
            pending_relocations: &mut pendings,
            register_file: &mut file,
            waiting_transfers: &mut transfers,
        })
        .expect("the native emitter");
        emission.open(0).expect("the open record");
        emission
            .emit_DataAddress(&carried::DataAddress {
                into: guest(Guest::R0),
                target_index: 0xfedc_ba98,
                target_offset: 29,
            })
            .expect("the data address");
        emission.close().expect("the closed record")
    };
    assert_eq!(
        &bytes[..written],
        &[0xb8, 0x98, 0xba, 0xdc, 0xfe, 0x48, 0x89, 0x07]
    );
    assert_eq!(pendings[0], None);
}

#[test]
fn a_function_address_preserves_its_function_relocation() {
    let mut bytes = [u8::default(); LENT];
    let mut linear = [u8::default(); LENT];
    let mut file = [u64::default(); REGISTER_SET_WIDTH];
    let mut landings: [Option<usize>; ROOM] = [None; ROOM];
    let mut transfers: [Option<Waiting>; ROOM] = [None; ROOM];
    let mut pendings: [Option<Pending>; ROOM] = [None; ROOM];
    let written = {
        let mut emission = NativeEmitter::create(NativeMachineInput {
            code: &mut bytes,
            capabilities: Capabilities::default(),
            landings: &mut landings,
            linear_memory: &mut linear,
            options: NativeMachineOptions::default(),
            pending_relocations: &mut pendings,
            register_file: &mut file,
            waiting_transfers: &mut transfers,
        })
        .expect("the native emitter");
        emission.open(0).expect("the open record");
        emission
            .emit_FunctionAddress(&carried::FunctionAddress {
                into: guest(Guest::R1),
                target_index: 31,
                target_offset: 43,
            })
            .expect("the function address");
        emission.close().expect("the closed record")
    };
    assert_eq!(
        &bytes[..written],
        &[0x48, 0x8d, 0x05, 0, 0, 0, 0, 0x48, 0x89, 0x47, 0x08]
    );
    assert_eq!(
        pendings[0],
        Some(Pending {
            transfer: Transfer { patch: 3, after: 7 },
            entered: Entered::Function {
                target_index: 31,
                target_offset: 43,
            },
        })
    );
}
