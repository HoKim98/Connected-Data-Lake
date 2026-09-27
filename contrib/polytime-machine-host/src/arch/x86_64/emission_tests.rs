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
    arch::x86_64::Ending,
    native::{Entered, NativeMachineInput, Pending},
    sys::linux::virtual_memory::VirtualMemory,
};
use ::polyasm_format::bank::Bank;
use ::polyasm_format::fault::Refusal;
use ::polyasm_format::{
    bank::{FloatFile, IntegerFile, VectorFile},
    executable::REGISTER_SET_WIDTH,
    operands::carried,
    register::{Banked, Register as Guest},
    syscall::Id,
};
use ::polytime_core::{
    capability::Capabilities,
    machine::{
        Asked, Forwarded, Forwarding, Labeled, Overwritten, Reaching, Serving,
        Standing, Taking, Trapped, Worth, taken,
    },
    portable::site::Site,
};
use ::wasm_direct_core::buf::{Buf, BufMut};

/// How many bytes one canary lends a record.
///
/// Wider than the longest row spelled below, because what a canary is testing
/// is the spelling and not the refusal a short slice would produce; the row
/// that runs out of room is held by the alphabet's own canary next door.
const LENT: usize = 4_096;

/// How many landings, jumps and entries one canary lends a record.
const ROOM: usize = 8;

const PAGE: usize = 4_096;

#[path = "integer_tests.rs"]
mod integer_tests;

#[path = "indexed_float_tests.rs"]
mod indexed_float_tests;

#[path = "indexed_cache_tests.rs"]
mod indexed_cache_tests;

#[path = "indexed_literal_tests.rs"]
mod indexed_literal_tests;

/// Stands one emitter up over the room it is lent and answers what a row
/// wrote.
///
/// The record is opened before the row and closed after it, because the two
/// are what make a jump's displacement a number: a jump is written before the
/// step it reaches, and the close is the first moment every step is a byte.
///
/// This is the machine as it stands with nothing said to it, so it moves when
/// the defaults move — which is what it is for. A canary about one *arm* of
/// the forwarding handles names that arm at [`seated`], [`walked`] or
/// [`adjacent`] and never here.
fn spelled<Row>(row: Row) -> Option<Vec<u8>>
where
    Row: FnOnce(&mut NativeEmitter<'_>) -> Result<()>,
{
    emitted(Emitting {
        options: NativeMachineOptions::default(),
        row,
    })
}

/// Stands one emitter up with the permission reaching every address of a row
/// and answers what that row wrote.
///
/// The widest of the three arms, and the one the default now stands at. It is
/// still spelled out here rather than left to [`NativeMachineOptions`],
/// because a canary that named an arm by *not saying anything* would follow
/// the default the day the default moved and would go on passing while it
/// held a different arm.
fn seated<Row>(row: Row) -> Option<Vec<u8>>
where
    Row: FnOnce(&mut NativeEmitter<'_>) -> Result<()>,
{
    emitted(Emitting {
        options: NativeMachineOptions {
            vouch_by_reading_back: true,
            seat_beyond_first_read: true,
            ..NativeMachineOptions::default()
        },
        row,
    })
}

/// Stands one emitter up with the bytes between read back, and the permission
/// still spent at a row's first address.
///
/// The middle of the three arms, which is what says the two handles are two:
/// the reading is what widens the window and the seating is what carries it
/// past a row's first read, and a canary that only ever turned both together
/// could not tell which one it was holding.
fn walked<Row>(row: Row) -> Option<Vec<u8>>
where
    Row: FnOnce(&mut NativeEmitter<'_>) -> Result<()>,
{
    emitted(Emitting {
        options: NativeMachineOptions {
            vouch_by_reading_back: true,
            seat_beyond_first_read: false,
            ..NativeMachineOptions::default()
        },
        row,
    })
}

/// Stands one emitter up whose only proof is position, and answers what a row
/// wrote.
///
/// The narrowest of the three arms: nothing is read back, so the window a
/// permission stands in is the byte after the store and nothing further, and
/// the permission is spent at the first address of the row it was given for.
/// Every number this machine recorded before the pair was turned on was taken
/// on this arm, and it is what the two wider arms are read against.
fn adjacent<Row>(row: Row) -> Option<Vec<u8>>
where
    Row: FnOnce(&mut NativeEmitter<'_>) -> Result<()>,
{
    emitted(Emitting {
        options: NativeMachineOptions {
            vouch_by_reading_back: false,
            seat_beyond_first_read: false,
            ..NativeMachineOptions::default()
        },
        row,
    })
}

/// Stands one emitter up that winds back a round trip of a cell whose cell
/// comes out holding what it held.
///
/// Named here rather than left to [`NativeMachineOptions`] for the reason
/// [`seated`] is: a canary that named this arm by saying nothing would follow
/// the default the day the default moved and would go on passing while it
/// held the other arm.
fn settled<Row>(row: Row) -> Option<Vec<u8>>
where
    Row: FnOnce(&mut NativeEmitter<'_>) -> Result<()>,
{
    emitted(Emitting {
        options: NativeMachineOptions {
            withdraw_settled_round_trips: true,
            ..NativeMachineOptions::default()
        },
        row,
    })
}

/// Stands one emitter up that spells every row a body spells.
///
/// The other half of [`settled`], and what makes the pair of canaries below a
/// reading rather than an assertion: the same two rows are spelled here and
/// wound back there, so the bytes that differ are the handle's and nothing
/// else's.
fn unfolded<Row>(row: Row) -> Option<Vec<u8>>
where
    Row: FnOnce(&mut NativeEmitter<'_>) -> Result<()>,
{
    emitted(Emitting {
        options: NativeMachineOptions {
            withdraw_settled_round_trips: false,
            ..NativeMachineOptions::default()
        },
        row,
    })
}

/// One row to spell, and what the machine is told before it spells it.
struct Emitting<Row>
where
    Row: FnOnce(&mut NativeEmitter<'_>) -> Result<()>,
{
    /// What the machine is told about how to spell what it writes.
    options: NativeMachineOptions,
    /// The row itself.
    row: Row,
}

fn emitted<Row>(emitting: Emitting<Row>) -> Option<Vec<u8>>
where
    Row: FnOnce(&mut NativeEmitter<'_>) -> Result<()>,
{
    let Emitting { options, row } = emitting;
    let mut bytes = [u8::default(); LENT];
    let mut linear = [u8::default(); LENT];
    let mut file = [u64::default(); REGISTER_SET_WIDTH];
    let mut landings: [Option<usize>; ROOM] = [None; ROOM];
    let mut transfers: [Option<Waiting>; ROOM] = [None; ROOM];
    let mut pending: [Option<Pending>; ROOM] = [None; ROOM];
    let written = {
        let mut emission = NativeEmitter::create(NativeMachineInput {
            code: &mut bytes,
            capabilities: Capabilities::default(),
            landings: &mut landings,
            linear_memory: &mut linear,
            options,
            pending_relocations: &mut pending,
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

/// The permission that reaches the step directed next and no step after it.
///
/// What every canary written before the lifetime was a value meant by naming
/// a cell, said in the words the lifetime is now said in. Held here rather
/// than at each of the sites, so a canary that means the narrow arm cannot
/// drift into meaning the wide one.
fn through_next_step(cell: Forwarded) -> Option<Forwarding> {
    Some(Forwarding {
        cell,
        standing: Standing::ThroughNextStep,
    })
}

/// The permission that reaches every step after it until the machine's own
/// writing ends it.
fn until_carrier_written(cell: Forwarded) -> Option<Forwarding> {
    Some(Forwarding {
        cell,
        standing: Standing::UntilCarrierWritten,
    })
}

/// The permission that rests on the cell alone, because no step wrote it.
///
/// The arm a value that arrives by being *loaded* stands under, held here for
/// the reason the two beside it are: a canary that meant this arm cannot
/// drift into meaning one of the others.
fn until_cell_written(cell: Forwarded) -> Option<Forwarding> {
    Some(Forwarding {
        cell,
        standing: Standing::UntilCellWritten,
    })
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

/// The guest vector register one canary names.
///
/// Stands apart from [`guest`] for the reason that one is written as a
/// struct literal: the bank is named at the site, so a canary that meant a
/// vector and wrote an integer stops the build at this field rather than
/// reaching the wrong bank of the file and passing.
fn vectored(register: Guest) -> Banked<VectorFile> {
    Banked {
        register,
        file: VectorFile,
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

/// Result transport must preserve every SSE result bit and destination alias.
#[test]
fn scalar_double_results_preserve_bits_aliases_and_other_banks() {
    let values = [
        0_u64,
        0x8000_0000_0000_0000,
        1,
        0x0010_0000_0000_0000,
        1.0_f64.to_bits(),
        (-1.0_f64).to_bits(),
        f64::MAX.to_bits(),
        f64::INFINITY.to_bits(),
        f64::NEG_INFINITY.to_bits(),
        0x7ff8_1234_5678_abcd,
        0x7ff0_0000_0000_0042,
    ];
    let floating = |register| Banked {
        register,
        file: FloatFile,
    };
    let base = crate::file::Region::Floating.slot() as usize;
    for residence in 0..3 {
        let resident = residence != 0;
        for right_register in [Guest::R0, Guest::R1] {
            for multiply in [false, true] {
                for destination in [Guest::R0, Guest::R1, Guest::R2, Guest::R31]
                {
                    let bytes = spelled(|emission| {
                        if resident {
                            let registers = if residence == 1 {
                                [destination; 12]
                            } else {
                                [
                                    Guest::R3,
                                    Guest::R4,
                                    Guest::R5,
                                    Guest::R6,
                                    Guest::R7,
                                    Guest::R8,
                                    Guest::R9,
                                    Guest::R29,
                                    Guest::R30,
                                    Guest::R0,
                                    Guest::R1,
                                    destination,
                                ]
                            };
                            let seats = registers.map(|register| {
                                ::polytime_core::machine::Seat {
                                    register,
                                    touches: 20,
                                    writes: 10,
                                    unwritten: false,
                                    crosses: true,
                                }
                            });
                            emission.floating_resident(
                                ::polytime_core::machine::Residence {
                                    seats: &seats,
                                },
                            )?;
                        }
                        if multiply {
                            emission.emit_Fmul64(&carried::Fmul64 {
                                into: floating(destination),
                                lhs: floating(Guest::R0),
                                rhs: floating(right_register),
                            })?;
                        } else {
                            emission.emit_Fadd64(&carried::Fadd64 {
                                into: floating(destination),
                                lhs: floating(Guest::R0),
                                rhs: floating(right_register),
                            })?;
                        }
                        // A dependent read also checks the emitter's remembered
                        // bank.
                        emission.emit_Fadd64(&carried::Fadd64 {
                            into: floating(Guest::R30),
                            lhs: floating(destination),
                            rhs: floating(Guest::R29),
                        })?;
                        emission.emit_Ret(&carried::Ret {})
                    })
                    .expect("scalar arithmetic followed by a dependent read");
                    for lhs in values {
                        for rhs in values {
                            let mut expected = f64::from_bits(lhs);
                            let right = f64::from_bits(
                                if right_register == Guest::R0 {
                                    lhs
                                } else {
                                    rhs
                                },
                            );
                            // SAFETY: SSE2 is required on x86_64. Exact
                            // instruction
                            // order gives an independent oracle even for NaN
                            // payloads.
                            unsafe {
                                if multiply {
                                    ::core::arch::asm!("mulsd {left}, {right}",
                                left = inout(xmm_reg) expected,
                                right = in(xmm_reg) right,
                                options(nostack, nomem));
                                } else {
                                    ::core::arch::asm!("addsd {left}, {right}",
                                left = inout(xmm_reg) expected,
                                right = in(xmm_reg) right,
                                options(nostack, nomem));
                                }
                            }
                            let first_bits = expected.to_bits();
                            // Match the dependent add without Rust NaN
                            // canonicalization.
                            unsafe {
                                ::core::arch::asm!("addsd {left}, {right}",
                            left = inout(xmm_reg) expected,
                            right = in(xmm_reg) 0.0_f64,
                            options(nostack, nomem));
                            }
                            let mut file = vec![
                                0xfeed_1234_dead_beef_u64;
                                crate::file::register_file_bytes(
                                ) / 8
                            ];
                            file[base] = lhs;
                            file[base + 1] = rhs;
                            file[base + 29] = 0;
                            let mut expected_file = file.clone();
                            expected_file
                                [base + usize::from(destination.number())] =
                                first_bits;
                            expected_file[base + 30] = expected.to_bits();
                            let mut linear = [0xa5_u8; 64];
                            assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
                            assert_eq!(
                                file, expected_file,
                                "residence={residence}, rhs_register={right_register:?}, multiply={multiply}, destination={destination:?}, lhs={lhs:x}, rhs={rhs:x}"
                            );
                            assert_eq!(linear, [0xa5_u8; 64]);
                        }
                    }
                }
            }
        }
    }
}

/// The narrow low-bits row is a load, a conjunction and a store.
#[test]
fn keeping_the_low_bits_of_a_narrow_register_is_one_conjunction() {
    assert_eq!(
        spelled(|emission| emission.emit_Xlowbits32U6(
            &carried::Xlowbits32U6 {
                into: guest(Guest::R0),
                from: guest(Guest::R1),
                by: 20,
            }
        )),
        Some(vec![
            0x8b, 0x47, 0x08, 0x81, 0xe0, 0xff, 0xff, 0x0f, 0x00, 0x48, 0x89,
            0x07,
        ]),
        "movl 8(%rdi), %eax; andl $1048575, %eax; movq %rax, (%rdi)",
    );
}

/// The wide low-bits row carries its mask in a register.
///
/// The conjunction this processor spells with an immediate widens that
/// immediate by its own sign, and forty low bits is not such a number, so the
/// mask is placed whole in the register a row forms what the accumulator
/// cannot hold in.
#[test]
fn keeping_the_low_bits_of_a_whole_register_places_its_mask() {
    assert_eq!(
        spelled(|emission| emission.emit_Xlowbits64U6(
            &carried::Xlowbits64U6 {
                into: guest(Guest::R0),
                from: guest(Guest::R1),
                by: 40,
            }
        )),
        Some(vec![
            0x48, 0x8b, 0x47, 0x08, 0x49, 0xbb, 0xff, 0xff, 0xff, 0xff, 0xff,
            0x00, 0x00, 0x00, 0x49, 0x23, 0xc3, 0x48, 0x89, 0x07,
        ]),
        "movq 8(%rdi), %rax; movabsq $1099511627775, %r11; andq %r11, %rax; \
         movq %rax, (%rdi)",
    );
}

/// A low-bits row keeps exactly the bits it names, and none where it names
/// none.
///
/// The count of nothing is the whole reason the row is not the pair of shifts
/// the guest arrives spelling: that pair shifts by the width, which this
/// processor reads as a shift by nothing, and would answer the value
/// unchanged where the row says the answer is nothing. So both are run — a
/// count that keeps some bits and a count that keeps none — and the second is
/// the one the shift spelling would fail.
#[test]
fn a_low_bits_row_of_no_count_keeps_no_bit() {
    const HELD: u64 = 0xfedc_ba98_7654_3210;

    let some = spelled(|emission| {
        emission.emit_Xlowbits64U6(&carried::Xlowbits64U6 {
            into: guest(Guest::R2),
            from: guest(Guest::R1),
            by: 40,
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("a wide low-bits row and return");
    let none = spelled(|emission| {
        emission.emit_Xlowbits64U6(&carried::Xlowbits64U6 {
            into: guest(Guest::R2),
            from: guest(Guest::R1),
            by: 0,
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("a wide low-bits row of no count and return");

    let mut file = [u64::default(); REGISTER_SET_WIDTH];
    let mut linear = [u8::default(); LENT];
    file[usize::from(Guest::R1.number())] = HELD;
    assert_eq!(ran(&some, &mut file, &mut linear), 0);
    assert_eq!(
        file[usize::from(Guest::R2.number())],
        HELD & 0xff_ffff_ffff,
        "a count of forty kept other than the low forty bits",
    );

    file[usize::from(Guest::R1.number())] = HELD;
    assert_eq!(ran(&none, &mut file, &mut linear), 0);
    assert_eq!(
        file[usize::from(Guest::R2.number())],
        u64::default(),
        "a count of nothing kept a bit",
    );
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
            0x89, 0x4f, 0x08, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x81, 0xf8, 0, 0,
            0, 0, 0x0f, 0x84, 1, 0, 0, 0, 0xc3,
        ]),
        "movq 8(%rdi), %rax; movq (%rdi), %rcx; movq %rax, (%rdi); movq \
         %rcx, 8(%rdi); call 0",
    );
}

/// Accumulating into a cell is one instruction against memory and never a
/// walk of the cell out and back.
///
/// **The whole of why this row exists.** The row it replaces spells the same
/// arithmetic in three instructions and sixteen bytes — a load of the cell, an
/// add in a host register, and a store of the register back into the cell —
/// and the census that named it counted 23,000 places in one lowered image
/// where the load and the store name the same displacement with exactly one
/// instruction between them. Here the read, the work and the write stand in
/// one instruction of ten bytes, so the byte count is what the canary holds:
/// a spelling that quietly went back to the three would still be correct and
/// would be worth nothing.
#[test]
fn accumulating_into_a_cell_is_one_instruction_against_memory() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_Xacc32U32(&carried::Xacc32U32 {
                lhs: guest(Guest::R25),
                rhs: 2,
            })
        }),
        Some(vec![
            0x81, 0x87, 0xc8, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
        ]),
        "addl $2, 200(%rdi)",
    );
}

/// Accumulating at the whole width widens the word before it adds it, so no
/// value of the word is added as its negative.
///
/// **The negative half, and the reason this row is two instructions.** What
/// this processor adds to memory in one instruction is a signed doubleword
/// widened to the whole width, and the word this row carries is unsigned: the
/// one-instruction spelling of two to the thirty-first is
/// `addq $-2147483648, 200(%rdi)`, which is the row answered as its own
/// negative. So the word is widened by the move that clears the half above a
/// doubleword, and the register is what is added.
///
/// The two-to-the-thirty-first case is held here beside the small one,
/// because it is the whole of the difference and a canary carrying only the
/// small one would pass on the spelling that is wrong.
#[test]
fn accumulating_at_the_whole_width_widens_the_word_before_adding_it() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_Xacc64U32(&carried::Xacc64U32 {
                lhs: guest(Guest::R25),
                rhs: 2,
            })
        }),
        Some(vec![
            0xc7, 0xc0, 0x02, 0x00, 0x00, 0x00, 0x48, 0x01, 0x87, 0xc8, 0x00,
            0x00, 0x00,
        ]),
        "movl $2, %eax; addq %rax, 200(%rdi)",
    );
    assert_eq!(
        spelled(|emission| {
            emission.emit_Xacc64U32(&carried::Xacc64U32 {
                lhs: guest(Guest::R25),
                rhs: 1 << 31,
            })
        }),
        Some(vec![
            0xc7, 0xc0, 0x00, 0x00, 0x00, 0x80, 0x48, 0x01, 0x87, 0xc8, 0x00,
            0x00, 0x00,
        ]),
        "movl $2147483648, %eax; addq %rax, 200(%rdi) — and never addq \
         $-2147483648, 200(%rdi)",
    );
}

/// The positive canary for the largest row of the immediate family: masking a
/// cell is one instruction against memory.
///
/// Three thousand and sixty-one sites of the shipped image spell this as a
/// load, an `and` of an immediate and a store back — the largest single
/// spelling of the gap-one round trip after the two register-operand
/// families. The byte count is what this holds: a spelling that quietly went
/// back to the three would still be correct and would be worth nothing.
///
/// The bytes are `Xacc32U32`'s with one field changed, which is the point —
/// the two rows are one shape at two operations, and the operation lives in
/// the ModRM register field and nowhere else.
#[test]
fn masking_a_cell_is_one_instruction_against_memory() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_Xand32U32(&carried::Xand32U32 {
                lhs: guest(Guest::R25),
                rhs: 2,
            })
        }),
        Some(vec![
            0x81, 0xa7, 0xc8, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
        ]),
        "andl $2, 200(%rdi)",
    );
}

/// The negative canary: masking at the whole width widens the word before it
/// masks with it, so no value of the word clears the wrong half.
///
/// **This row's negative half is stronger than [`Xacc64U32`]'s.** What this
/// processor ANDs into memory in one instruction is a signed doubleword
/// widened to the whole width, so the half above bit thirty-one arrives as
/// copies of the word's top bit. An unsigned mask says that half is zero.
/// Sign extension therefore answers wrongly for **every** word this row can
/// carry and not only for the ones from two to the thirty-first upward: the
/// one-instruction spelling of `2` is `andq $2, 200(%rdi)`, which leaves the
/// upper half standing where the row says to clear it.
///
/// So the small word is held here as the failing case and not as the safe
/// one, which is the difference between this canary and the accumulate's.
#[test]
fn masking_at_the_whole_width_widens_the_word_before_masking_with_it() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_Xand64U32(&carried::Xand64U32 {
                lhs: guest(Guest::R25),
                rhs: 2,
            })
        }),
        Some(vec![
            0xc7, 0xc0, 0x02, 0x00, 0x00, 0x00, 0x48, 0x21, 0x87, 0xc8, 0x00,
            0x00, 0x00,
        ]),
        "movl $2, %eax; andq %rax, 200(%rdi) — and never andq $2, 200(%rdi), \
         which would leave the upper half standing",
    );
    assert_eq!(
        spelled(|emission| {
            emission.emit_Xand64U32(&carried::Xand64U32 {
                lhs: guest(Guest::R25),
                rhs: 1 << 31,
            })
        }),
        Some(vec![
            0xc7, 0xc0, 0x00, 0x00, 0x00, 0x80, 0x48, 0x21, 0x87, 0xc8, 0x00,
            0x00, 0x00,
        ]),
        "movl $2147483648, %eax; andq %rax, 200(%rdi)",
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

/// Counted copies must preserve all bytes outside the destination and all
/// guest registers, including across both size boundaries and unaligned tails.
#[test]
fn a_counted_memory_copy_preserves_its_bounds_and_registers() {
    let bytes = spelled(|emission| {
        emission.emit_MemoryCopy(&carried::MemoryCopy {
            destination: guest(Guest::R1),
            source: guest(Guest::R2),
            count: guest(Guest::R3),
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("a counted copy and return");
    for length in [
        0, 1, 63, 64, 65, 255, 256, 257, 511, 512, 513, 4095, 4096, 4097, 8191,
        8192, 8193, 16384,
    ] {
        for (source, destination) in [(17, 32771), (32771, 17), (4096, 32832)] {
            let mut linear: Vec<u8> =
                (0..65536).map(|n| (n * 37 + n / 251) as u8).collect();
            let mut expected = linear.clone();
            expected[destination..destination + length]
                .copy_from_slice(&linear[source..source + length]);
            let mut file = [0xa537_91cd_8123_5678_u64; REGISTER_SET_WIDTH];
            file[1] = destination as u64;
            file[2] = source as u64;
            file[3] = length as u64;
            let before = file;
            assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
            assert_eq!(
                linear, expected,
                "length={length}, source={source}, destination={destination}"
            );
            assert_eq!(file, before);
        }
    }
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
            0x48, 0x8b, 0xd7, 0x48, 0x8b, 0x4f, 0x18, 0x4c, 0x8b, 0x5f, 0x08,
            0x4c, 0x03, 0xde, 0x48, 0x8b, 0x47, 0x10, 0x49, 0x8b, 0xfb, 0xfc,
            0xf3, 0xaa, 0x48, 0x8b, 0xfa,
        ]),
        "movq %rdi, %rdx; movq 24(%rdi), %rcx; movq 8(%rdi), %r11; \
         addq %rsi, %r11; movq 16(%rdi), %rax; movq %r11, %rdi; \
         cld; rep stosb; movq %rdx, %rdi",
    );
}

#[test]
fn a_memory_set_preserves_its_surroundings_and_following_row_inputs() {
    let bytes = spelled(|emission| {
        emission.emit_MemorySet(&carried::MemorySet {
            destination: guest(Guest::R17),
            fill: guest(Guest::R23),
            count: guest(Guest::R29),
        })?;
        // A later row must still find the register file and linear base.
        emission.emit_MemoryCopy8(&carried::MemoryCopy8 {
            destination: guest(Guest::R1),
            source: guest(Guest::R2),
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("a counted fill, a following copy and return");
    for count in [0_usize, 1, 7, 8, 63, 64, 255, 4_096] {
        for destination in [32_usize, 37] {
            for fill in [0_u64, 1, 0xa5, 0xff, 0x1234_5678_abcd_ef81] {
                let mut file = [0xfeed_u64; REGISTER_SET_WIDTH];
                file[usize::from(Guest::R17.number())] = destination as u64;
                file[usize::from(Guest::R23.number())] = fill;
                file[usize::from(Guest::R29.number())] = count as u64;
                file[usize::from(Guest::R1.number())] = 4_160;
                file[usize::from(Guest::R2.number())] = 8;
                let before_file = file;
                let mut linear = [0x5a_u8; 4_192];
                linear[8..16].copy_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7]);
                let mut expected = linear;
                expected[destination..destination + count].fill(fill as u8);
                expected[4_160..4_168]
                    .copy_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7]);
                assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
                assert_eq!(
                    linear, expected,
                    "count={count}, destination={destination}, fill={fill}"
                );
                assert_eq!(file, before_file);
            }
        }
    }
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

/// A cell nobody wrote is answered out of the register that fetched it.
///
/// **The whole of the second slot.** Both rows here read the same cell, and
/// no step of either wrote it: it arrived in the file and the first row
/// fetched it. A machine holding one slot has nothing in it at the second
/// read — the slot records stores and no store happened — so the second row
/// reads the file again. With a slot of its own the fetch is written down,
/// the second read is answered out of the register at the whole width, and
/// the reload is wound back rather than spelled.
///
/// The other arm is held beside it, because the bytes alone cannot say
/// whether a reload was refused or never offered.
#[test]
fn a_cell_nobody_wrote_is_answered_out_of_the_register_that_fetched_it() {
    let first = carried::Xmov {
        into: guest(Guest::R2),
        from: guest(Guest::R1),
    };
    let second = carried::Xmov {
        into: guest(Guest::R3),
        from: guest(Guest::R1),
    };
    assert_eq!(
        spelled(|emission| {
            emission.emit_Xmov(&first)?;
            emission.forwarded(until_cell_written(Forwarded {
                bank: Bank::Integer,
                register: Guest::R1,
            }));
            emission.emit_Xmov(&second)
        }),
        Some(vec![
            0x48, 0x8b, 0x47, 0x08, 0x48, 0x89, 0x47, 0x10, 0x48, 0x89, 0x47,
            0x18,
        ]),
        "movq 8(%rdi), %rax; movq %rax, 16(%rdi); movq %rax, 24(%rdi) — the \
         second fetch of a cell nobody wrote is wound back",
    );
    assert_eq!(
        emitted(Emitting {
            options: NativeMachineOptions {
                record_loaded_cells: false,
                ..NativeMachineOptions::default()
            },
            row: |emission: &mut NativeEmitter<'_>| {
                emission.emit_Xmov(&first)?;
                emission.forwarded(until_cell_written(Forwarded {
                    bank: Bank::Integer,
                    register: Guest::R1,
                }));
                emission.emit_Xmov(&second)
            },
        }),
        Some(vec![
            0x48, 0x8b, 0x47, 0x08, 0x48, 0x89, 0x47, 0x10, 0x48, 0x8b, 0x47,
            0x08, 0x48, 0x89, 0x47, 0x18,
        ]),
        "the same two rows with the fetch not written down, which reads the \
         file a second time",
    );
}

/// A whole register copied onto itself is spelled as nothing at all.
///
/// **The unconditional half of the fold.** A whole machine word read out of a
/// cell and written straight back into that same cell puts back every bit it
/// took, so the cell a reader can observe is the cell that stood there and
/// what stood above the value never enters it. Thirteen bytes, one read of
/// the register file and one write of it, for a program that is already what
/// it would be.
///
/// The image this was written against carries 119 of these out of 3,871,068
/// instructions.
///
/// The other arm is held beside it, because a row that spelled nothing for
/// the wrong reason — a refusal, a slice too short — would answer the empty
/// spelling too, and the two arms together say the emptiness came from the
/// handle.
#[test]
fn a_whole_register_copied_onto_itself_is_spelled_as_nothing() {
    assert_eq!(
        settled(|emission| emission.emit_Xmov(&carried::Xmov {
            into: guest(Guest::R1),
            from: guest(Guest::R1),
        })),
        Some(Vec::default()),
        "nothing at all, where movq 8(%rdi), %rax; movq %rax, 8(%rdi) stood",
    );
    assert_eq!(
        unfolded(|emission| emission.emit_Xmov(&carried::Xmov {
            into: guest(Guest::R1),
            from: guest(Guest::R1),
        })),
        Some(vec![0x48, 0x8b, 0x47, 0x08, 0x48, 0x89, 0x47, 0x08]),
        "movq 8(%rdi), %rax; movq %rax, 8(%rdi)",
    );
}

/// A cell widened onto itself is spelled as nothing where the half above its
/// value already stood at zero.
///
/// **The conditional half of the fold, and the whole of what the seating
/// handle is for.** The row reads the low half of a cell — which clears the
/// half above it in the host register — and writes the whole word back, so
/// the cell comes out with zeroes above its value. That is invisible exactly
/// where the cell already held zeroes there, and nothing about the two rows
/// says whether it did.
///
/// So the canary says it: the row before puts a widened value into the cell,
/// which is what leaves its upper half at zero, and the row after is wound
/// back. What survives is the first row alone.
#[test]
fn a_cell_widened_onto_itself_is_spelled_as_nothing_where_it_stood_cleared() {
    assert_eq!(
        settled(|emission| {
            emission.emit_Zext32(&carried::Zext32 {
                into: guest(Guest::R1),
                from: guest(Guest::R0),
            })?;
            emission.emit_Zext32(&carried::Zext32 {
                into: guest(Guest::R1),
                from: guest(Guest::R1),
            })
        }),
        Some(vec![0x8b, 0x07, 0x48, 0x89, 0x47, 0x08]),
        "movl (%rdi), %eax; movq %rax, 8(%rdi) — and the widening of that \
         cell onto itself after it spelled as nothing",
    );
}

/// A cell widened onto itself is spelled in full where nothing says what
/// stood above its value.
///
/// **The negative canary, and the one that decides the whole fold.** The two
/// rows here are the same two rows the canary above winds back, and the only
/// difference is that nothing has been said about the cell: no row before it
/// wrote it, so the half above its value holds whatever the caller left and
/// the widening is a value the guest can read.
///
/// A machine that folded here would be trading a correctness fact it cannot
/// state for a speed it can measure, which is the shape every silent
/// miscompile has. [`::polytime_core::machine::kept`] answers `Parted` for it
/// and both rows stand.
#[test]
fn a_cell_widened_onto_itself_is_spelled_in_full_where_nothing_stood() {
    assert_eq!(
        settled(|emission| {
            emission.emit_Zext32(&carried::Zext32 {
                into: guest(Guest::R1),
                from: guest(Guest::R1),
            })
        }),
        Some(vec![0x8b, 0x47, 0x08, 0x48, 0x89, 0x47, 0x08]),
        "movl 8(%rdi), %eax; movq %rax, 8(%rdi) — both rows, because nothing \
         says the half above that cell's value stood at zero",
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

/// A computed call uses the installed dispatcher and propagates its status.
#[test]
fn a_computed_call_reaches_the_dispatcher_the_host_installed() {
    assert_eq!(
        spelled(|emission| emission.emit_CallIndirect(
            &carried::CallIndirect {
                target: guest(Guest::R1),
            }
        )),
        Some(vec![
            0x4c, 0x8b, 0x5f, 0x08, 0xff, 0x97, 0x00, 0x04, 0x00, 0x00, 0x81,
            0xf8, 0, 0, 0, 0, 0x0f, 0x84, 1, 0, 0, 0, 0xc3,
        ]),
        "movq 8(%rdi), %r11; callq *1024(%rdi)",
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
    let mut pending: [Option<Pending>; ROOM] = [None; ROOM];
    let written = {
        let mut emission = NativeEmitter::create(NativeMachineInput {
            code: &mut bytes,
            capabilities: Capabilities::default(),
            landings: &mut landings,
            linear_memory: &mut linear,
            options: NativeMachineOptions::default(),
            pending_relocations: &mut pending,
            register_file: &mut file,
            waiting_transfers: &mut transfers,
        })
        .expect("the native emitter");
        emission.bind_data(crate::NativeDataBindings {
            placements: &[::polytime_core::portable::link::DataPlacement {
                record: ::polytime_core::portable::link::DataOrdinal {
                    ordinal: 7,
                },
                start: ::polytime_core::portable::link::LinkedAddress {
                    address: 0xfedc_ba7b,
                },
                end: ::polytime_core::portable::link::LinkedAddress {
                    address: 0xfedc_ba7b + 64,
                },
                writable: false,
            }],
        });
        emission.open(0).expect("the open record");
        emission
            .emit_DataAddress(&carried::DataAddress {
                into: guest(Guest::R0),
                target_index: 7,
                target_offset: 29,
            })
            .expect("the data address");
        emission.close().expect("the closed record")
    };
    assert_eq!(
        &bytes[..written],
        &[0xb8, 0x98, 0xba, 0xdc, 0xfe, 0x48, 0x89, 0x07]
    );
    assert_eq!(pending[0], None);
}

#[test]
fn a_function_address_preserves_its_function_relocation() {
    let mut bytes = [u8::default(); LENT];
    let mut linear = [u8::default(); LENT];
    let mut file = [u64::default(); REGISTER_SET_WIDTH];
    let mut landings: [Option<usize>; ROOM] = [None; ROOM];
    let mut transfers: [Option<Waiting>; ROOM] = [None; ROOM];
    let mut pending: [Option<Pending>; ROOM] = [None; ROOM];
    let written = {
        let mut emission = NativeEmitter::create(NativeMachineInput {
            code: &mut bytes,
            capabilities: Capabilities::default(),
            landings: &mut landings,
            linear_memory: &mut linear,
            options: NativeMachineOptions::default(),
            pending_relocations: &mut pending,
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
        pending[0],
        Some(Pending {
            source_pc: None,
            transfer: Transfer { patch: 3, after: 7 },
            entered: Entered::Function {
                target_index: 31,
                target_offset: 43,
            },
        })
    );
}

/// Each host-owned ePipe/runtime role has its own native call site and its
/// own relocation target.
///
/// The operands deliberately live outside the ABI's first cells. The bytes
/// therefore also hold that every row reads the named cells, forms only its
/// own C arguments and writes only its named answer.
#[test]
fn epipe_and_runtime_rows_emit_distinct_native_entries() {
    let mut bytes = [u8::default(); LENT];
    let mut linear = [u8::default(); LENT];
    let mut file = [u64::default(); REGISTER_SET_WIDTH];
    let mut landings: [Option<usize>; ROOM] = [None; ROOM];
    let mut transfers: [Option<Waiting>; ROOM] = [None; ROOM];
    let mut pending: [Option<Pending>; ROOM] = [None; ROOM];
    let written = {
        let mut emission = NativeEmitter::create(NativeMachineInput {
            code: &mut bytes,
            capabilities: Capabilities::default(),
            landings: &mut landings,
            linear_memory: &mut linear,
            options: NativeMachineOptions::default(),
            pending_relocations: &mut pending,
            register_file: &mut file,
            waiting_transfers: &mut transfers,
        })
        .expect("the native emitter");
        emission.open(0).expect("the open record");
        emission
            .emit_EpipeRunHost(&carried::EpipeRunHost {
                answer: guest(Guest::R7),
                return_slot: guest(Guest::R4),
                command_pointer: guest(Guest::R5),
                command_length: guest(Guest::R6),
            })
            .expect("the ePipe host command");
        emission
            .emit_RuntimeWorkRead(&carried::RuntimeWorkRead {
                answer: guest(Guest::R8),
            })
            .expect("the current runtime work read");
        emission
            .emit_RuntimeWorkAbort(&carried::RuntimeWorkAbort {
                target: guest(Guest::R9),
            })
            .expect("the targeted runtime abort");
        emission
            .emit_RuntimeWorkWake(&carried::RuntimeWorkWake {
                target: guest(Guest::R10),
            })
            .expect("the targeted runtime wake");
        emission
            .emit_RuntimeWorkWakeCurrent(&carried::RuntimeWorkWakeCurrent {})
            .expect("the current runtime wake");
        emission.close().expect("the closed record")
    };
    assert_eq!(
        &bytes[..written],
        &[
            0x48, 0x8b, 0x47, 0x20, 0x48, 0x8b, 0x4f, 0x28, 0x48, 0x8b, 0x57,
            0x30, 0x57, 0x56, 0x48, 0x03, 0xc6, 0x48, 0x03, 0xce, 0x48, 0x8b,
            0xf8, 0x48, 0x8b, 0xf1, 0xe8, 0, 0, 0, 0, 0x5e, 0x5f, 0x48, 0x89,
            0x47, 0x38, 0x57, 0x56, 0xe8, 0, 0, 0, 0, 0x5e, 0x5f, 0x48, 0x89,
            0x47, 0x40, 0x8b, 0x47, 0x48, 0x57, 0x56, 0x8b, 0xf8, 0xe8, 0, 0,
            0, 0, 0x5e, 0x5f, 0x8b, 0x47, 0x50, 0x57, 0x56, 0x8b, 0xf8, 0xe8,
            0, 0, 0, 0, 0x5e, 0x5f, 0x57, 0x56, 0xe8, 0, 0, 0, 0, 0x5e, 0x5f,
        ],
        "mov the ePipe/runtime operands; enter five distinct native calls; \
         store only the two answered identities",
    );
    assert_eq!(
        &pending[..5],
        &[
            Some(Pending {
            source_pc: None,
                transfer: Transfer {
                    patch: 27,
                    after: 31,
                },
                entered: Entered::EpipeRunHost,
            }),
            Some(Pending {
            source_pc: None,
                transfer: Transfer {
                    patch: 40,
                    after: 44,
                },
                entered: Entered::RuntimeWorkRead,
            }),
            Some(Pending {
            source_pc: None,
                transfer: Transfer {
                    patch: 58,
                    after: 62,
                },
                entered: Entered::RuntimeWorkAbort,
            }),
            Some(Pending {
            source_pc: None,
                transfer: Transfer {
                    patch: 72,
                    after: 76,
                },
                entered: Entered::RuntimeWorkWake,
            }),
            Some(Pending {
            source_pc: None,
                transfer: Transfer {
                    patch: 81,
                    after: 85,
                },
                entered: Entered::RuntimeWorkWakeCurrent,
            }),
        ],
    );
    assert!(pending[5..].iter().all(Option::is_none));
}

/// The generic host row retains only identities admitted by the closed
/// numeric table.
#[test]
fn a_generic_host_call_preserves_its_typed_operation() {
    let mut bytes = [u8::default(); LENT];
    let mut linear = [u8::default(); LENT];
    let mut file = [u64::default(); REGISTER_SET_WIDTH];
    let mut landings: [Option<usize>; ROOM] = [None; ROOM];
    let mut transfers: [Option<Waiting>; ROOM] = [None; ROOM];
    let mut pending: [Option<Pending>; ROOM] = [None; ROOM];
    let written = {
        let mut emission = NativeEmitter::create(NativeMachineInput {
            code: &mut bytes,
            capabilities: Capabilities::default(),
            landings: &mut landings,
            linear_memory: &mut linear,
            options: NativeMachineOptions::default(),
            pending_relocations: &mut pending,
            register_file: &mut file,
            waiting_transfers: &mut transfers,
        })
        .expect("the native emitter");
        emission.open(0).expect("the open record");
        emission
            .emit_CallIndirectHost(&carried::CallIndirectHost {
                syscall: Id::PipeGetMaxPipeSize.to_byte(),
            })
            .expect("the registered generic host call");
        emission.close().expect("the closed record")
    };
    assert_eq!(
        &bytes[..written],
        &[0x57, 0x56, 0xe8, 0, 0, 0, 0, 0x5e, 0x5f],
    );
    assert_eq!(
        pending[0],
        Some(Pending {
            source_pc: None,
            transfer: Transfer { patch: 3, after: 7 },
            entered: Entered::Host(Id::PipeGetMaxPipeSize),
        }),
    );
}

/// An unregistered byte can never become a generic host relocation.
#[test]
fn an_unregistered_generic_host_call_is_refused() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_CallIndirectHost(&carried::CallIndirectHost {
                syscall: u8::MAX,
            })
        }),
        None,
    );
}

/// Each byte shifted towards its high end, widened to a word and narrowed
/// back.
///
/// The two halves are widened against a zero, shifted by the count the
/// integer slot carries, stripped of everything a byte does not hold, and
/// packed back together.
#[test]
fn a_byte_shift_to_the_high_end_widens_shifts_and_narrows() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_VectorShiftLeft8X128(&carried::VectorShiftLeft8X128 {
                into: vectored(Guest::R0),
                lhs: vectored(Guest::R1),
                rhs: guest(Guest::R2),
            })
        }),
        Some(vec![
            0x0f, 0x10, 0x87, 0x10, 0x02, 0x00, 0x00, 0x0f, 0x10, 0x8f, 0x10,
            0x02, 0x00, 0x00, 0x66, 0x0f, 0xef, 0xd2, 0x66, 0x0f, 0x60, 0xc2,
            0x66, 0x0f, 0x68, 0xca, 0x66, 0x48, 0x0f, 0x6e, 0x57, 0x10, 0x66,
            0x0f, 0xf1, 0xc2, 0x66, 0x0f, 0xf1, 0xca, 0x66, 0x0f, 0x71, 0xf0,
            0x08, 0x66, 0x0f, 0x71, 0xd0, 0x08, 0x66, 0x0f, 0x71, 0xf1, 0x08,
            0x66, 0x0f, 0x71, 0xd1, 0x08, 0x66, 0x0f, 0x67, 0xc1, 0x0f, 0x11,
            0x87, 0x00, 0x02, 0x00, 0x00,
        ]),
        "movups 528(%rdi), %xmm0; movups 528(%rdi), %xmm1; pxor %xmm2, \
         %xmm2; punpcklbw %xmm2, %xmm0; punpckhbw %xmm2, %xmm1; movq \
         16(%rdi), %xmm2; psllw %xmm2, %xmm0; psllw %xmm2, %xmm1; psllw $8, \
         %xmm0; psrlw $8, %xmm0; psllw $8, %xmm1; psrlw $8, %xmm1; packuswb \
         %xmm1, %xmm0; movups %xmm0, 512(%rdi)",
    );
}

/// Each byte shifted towards its low end, filling with nothing.
#[test]
fn a_byte_shift_to_the_low_end_fills_with_nothing() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_VectorShiftRightUnsigned8X128(
                &carried::VectorShiftRightUnsigned8X128 {
                    into: vectored(Guest::R0),
                    lhs: vectored(Guest::R1),
                    rhs: guest(Guest::R2),
                },
            )
        }),
        Some(vec![
            0x0f, 0x10, 0x87, 0x10, 0x02, 0x00, 0x00, 0x0f, 0x10, 0x8f, 0x10,
            0x02, 0x00, 0x00, 0x66, 0x0f, 0xef, 0xd2, 0x66, 0x0f, 0x60, 0xc2,
            0x66, 0x0f, 0x68, 0xca, 0x66, 0x48, 0x0f, 0x6e, 0x57, 0x10, 0x66,
            0x0f, 0xd1, 0xc2, 0x66, 0x0f, 0xd1, 0xca, 0x66, 0x0f, 0x67, 0xc1,
            0x0f, 0x11, 0x87, 0x00, 0x02, 0x00, 0x00,
        ]),
        "movups 528(%rdi), %xmm0; movups 528(%rdi), %xmm1; pxor %xmm2, \
         %xmm2; punpcklbw %xmm2, %xmm0; punpckhbw %xmm2, %xmm1; movq \
         16(%rdi), %xmm2; psrlw %xmm2, %xmm0; psrlw %xmm2, %xmm1; packuswb \
         %xmm1, %xmm0; movups %xmm0, 512(%rdi)",
    );
}

/// Each byte shifted towards its low end, filling with the sign.
///
/// Widened against itself rather than against a zero, so the byte sits in
/// the high half of its word and a shift of a byte's width filling with the
/// sign leaves the word holding that byte read as signed.
#[test]
fn a_byte_shift_to_the_low_end_fills_with_the_sign() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_VectorShiftRightSigned8X128(
                &carried::VectorShiftRightSigned8X128 {
                    into: vectored(Guest::R0),
                    lhs: vectored(Guest::R1),
                    rhs: guest(Guest::R2),
                },
            )
        }),
        Some(vec![
            0x0f, 0x10, 0x87, 0x10, 0x02, 0x00, 0x00, 0x0f, 0x10, 0x8f, 0x10,
            0x02, 0x00, 0x00, 0x66, 0x0f, 0x60, 0xc0, 0x66, 0x0f, 0x68, 0xc9,
            0x66, 0x0f, 0x71, 0xe0, 0x08, 0x66, 0x0f, 0x71, 0xe1, 0x08, 0x66,
            0x48, 0x0f, 0x6e, 0x57, 0x10, 0x66, 0x0f, 0xe1, 0xc2, 0x66, 0x0f,
            0xe1, 0xca, 0x66, 0x0f, 0x63, 0xc1, 0x0f, 0x11, 0x87, 0x00, 0x02,
            0x00, 0x00,
        ]),
        "movups 528(%rdi), %xmm0; movups 528(%rdi), %xmm1; punpcklbw %xmm0, \
         %xmm0; punpckhbw %xmm1, %xmm1; psraw $8, %xmm0; psraw $8, %xmm1; \
         movq 16(%rdi), %xmm2; psraw %xmm2, %xmm0; psraw %xmm2, %xmm1; \
         packsswb %xmm1, %xmm0; movups %xmm0, 512(%rdi)",
    );
}

/// A guest's own refusal carries the registry's reason and does not return.
///
/// The last byte is what the canary exists for. A return here is the defect
/// this row had: the caller of a stopped body is guest code with no
/// instruction reading the result register, so a refusal spelled as a return
/// is a call that produced nothing while its caller went on as though it had.
#[test]
fn a_guest_refusal_answers_the_registrys_reason_and_reaches_nothing_after_it() {
    assert_eq!(
        spelled(|emission| emission.emit_Trap(&carried::Trap {
            site: u32::default(),
        })),
        Some(vec![0xb8, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x0b]),
        "movl $0, %eax; ud2",
    );
}

/// A site the machine could not spell carries the guard's reason and does not
/// return.
///
/// The number is not this file's and not the machine's. The guard that closed
/// the site handed a named reason over, and what stands in the bytes is that
/// name's own code.
#[test]
fn a_closed_site_answers_the_reason_the_guard_named() {
    assert_eq!(
        spelled(|emission| emission.emit_trap(Trapped {
            refusal: Refusal::Unsupported,
            site: Site {
                function: u32::default(),
                pc: u32::default(),
            },
        })),
        Some(vec![0xb8, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x0b]),
        "movl $1, %eax; ud2",
    );
}

/// A guard naming a different reason writes a different byte.
///
/// The discriminating half of the canary above. A body that ignored what it
/// was handed and wrote one number would pass that one and fail this, which
/// is the mistake the row carried until now: it wrote a build option and the
/// guard's decision reached the bytes nowhere.
#[test]
fn a_closed_site_writes_the_reason_it_was_handed_and_not_one_of_its_own() {
    assert_eq!(
        spelled(|emission| emission.emit_trap(Trapped {
            refusal: Refusal::Zero,
            site: Site {
                function: u32::default(),
                pc: u32::default(),
            },
        })),
        Some(vec![0xb8, 0x03, 0x00, 0x00, 0x00, 0x0f, 0x0b]),
        "movl $3, %eax; ud2",
    );
}

/// Whether a whole register holds anything, spread over another.
///
/// The negation is the test and the subtraction with borrow is the spread,
/// so no landing and no conditional set appear in the bytes: what a
/// disassembler reads back is four instructions and none of them a branch.
#[test]
fn a_whole_mask_is_a_negation_and_a_subtraction_with_borrow() {
    assert_eq!(
        spelled(|emission| emission.emit_Xbmask64(&carried::Xbmask64 {
            into: guest(Guest::R1),
            from: guest(Guest::R2),
        })),
        Some(vec![
            0x48, 0x8b, 0x47, 0x10, 0x48, 0xf7, 0xd8, 0x48, 0x1b, 0xc0, 0x48,
            0x89, 0x47, 0x08,
        ]),
        "movq 16(%rdi), %rax; negq %rax; sbbq %rax, %rax; movq %rax, 8(%rdi)",
    );
}

/// The low half tested and spread, and the whole slot written.
///
/// The arithmetic is doubleword-wide and the store is quadword-wide, so the
/// upper half of the slot carries this processor's own zero rather than
/// whatever the guest register held before.
#[test]
fn a_narrow_mask_tests_the_low_half_and_writes_the_whole_slot() {
    assert_eq!(
        spelled(|emission| emission.emit_Xbmask32(&carried::Xbmask32 {
            into: guest(Guest::R1),
            from: guest(Guest::R2),
        })),
        Some(vec![
            0x8b, 0x47, 0x10, 0xf7, 0xd8, 0x1b, 0xc0, 0x48, 0x89, 0x47, 0x08,
        ]),
        "movl 16(%rdi), %eax; negl %eax; sbbl %eax, %eax; movq %rax, 8(%rdi)",
    );
}

/// Zero answers no bits and anything else answers every bit.
///
/// Both directions in one record, because a mask that answered every bit
/// unconditionally and a mask that answered none would each pass a canary
/// holding only the other one.
#[test]
fn a_whole_mask_answers_no_bits_for_zero_and_every_bit_for_anything_else() {
    let bytes = spelled(|emission| {
        emission.emit_Xbmask64(&carried::Xbmask64 {
            into: guest(Guest::R1),
            from: guest(Guest::R2),
        })?;
        emission.emit_Xbmask64(&carried::Xbmask64 {
            into: guest(Guest::R3),
            from: guest(Guest::R4),
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("two whole masks and a return");
    let mut file = [u64::default(); REGISTER_SET_WIDTH];
    file[usize::from(Guest::R2.number())] = u64::default();
    file[usize::from(Guest::R4.number())] = 0x0000_0001_0000_0000;
    let mut linear = [u8::default(); 8];

    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(file[usize::from(Guest::R1.number())], u64::default());
    assert_eq!(file[usize::from(Guest::R3.number())], u64::MAX);
}

/// The narrow mask reads no bit above the low half.
///
/// The register it reads holds nothing in its low half and something above
/// it, which is the one input that tells a doubleword test from a quadword
/// one.
#[test]
fn a_narrow_mask_answers_no_bits_for_a_value_that_is_zero_in_its_low_half() {
    let bytes = spelled(|emission| {
        emission.emit_Xbmask32(&carried::Xbmask32 {
            into: guest(Guest::R1),
            from: guest(Guest::R2),
        })?;
        emission.emit_Xbmask32(&carried::Xbmask32 {
            into: guest(Guest::R3),
            from: guest(Guest::R4),
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("two narrow masks and a return");
    let mut file = [u64::default(); REGISTER_SET_WIDTH];
    file[usize::from(Guest::R2.number())] = 0x0000_0001_0000_0000;
    file[usize::from(Guest::R4.number())] = 0x0000_0000_8000_0000;
    let mut linear = [u8::default(); 8];

    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(file[usize::from(Guest::R1.number())], u64::default());
    assert_eq!(file[usize::from(Guest::R3.number())], u64::from(u32::MAX));
}

/// The narrow stepping branch reads the slot once, forms the sum in a
/// register, writes the slot, and asks its question of the register.
///
/// The question is asked of the register and not of the slot, which is the
/// whole of why this row exists: the two rows it replaces compared the slot
/// the store beside it had just written, and that comparison waits on the
/// store. Nothing here waits.
#[test]
fn a_narrow_stepping_branch_asks_its_question_of_the_register() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_label(Labeled {
                step: u32::default(),
            })?;
            emission.emit_XaddBrIfXneq32I32(&carried::XaddBrIfXneq32I32 {
                lhs: guest(Guest::R1),
                by: 8,
                rhs: 1000,
                landing: u32::default(),
            })
        }),
        Some(vec![
            0x8b, 0x47, 0x08, 0x81, 0xc0, 0x08, 0x00, 0x00, 0x00, 0x48, 0x89,
            0x47, 0x08, 0x81, 0xf8, 0xe8, 0x03, 0x00, 0x00, 0x0f, 0x85, 0xe7,
            0xff, 0xff, 0xff,
        ]),
        "movl 8(%rdi), %eax; addl $8, %eax; movq %rax, 8(%rdi); cmpl $1000, \
         %eax; jne -25",
    );
}

/// The wide stepping branch is the narrow one with the widening prefix on
/// every instruction that reads or writes the register.
#[test]
fn a_wide_stepping_branch_is_the_narrow_one_with_the_prefix() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_label(Labeled {
                step: u32::default(),
            })?;
            emission.emit_XaddBrIfXneq64I32(&carried::XaddBrIfXneq64I32 {
                lhs: guest(Guest::R1),
                by: 8,
                rhs: 1000,
                landing: u32::default(),
            })
        }),
        Some(vec![
            0x48, 0x8b, 0x47, 0x08, 0x48, 0x81, 0xc0, 0x08, 0x00, 0x00, 0x00,
            0x48, 0x89, 0x47, 0x08, 0x48, 0x81, 0xf8, 0xe8, 0x03, 0x00, 0x00,
            0x0f, 0x85, 0xe4, 0xff, 0xff, 0xff,
        ]),
        "movq 8(%rdi), %rax; addq $8, %rax; movq %rax, 8(%rdi); cmpq $1000, \
         %rax; jne -28",
    );
}

/// The narrow stepping branch runs until the sum reaches the bound and
/// leaves the register holding it.
///
/// The bytes run, so a sum written to the wrong slot or a question asked of
/// the wrong width answers a different number here rather than a different
/// spelling.
#[test]
fn a_narrow_stepping_branch_stops_where_its_bound_names() {
    let bytes = spelled(|emission| {
        emission.emit_label(Labeled {
            step: u32::default(),
        })?;
        emission.emit_XaddBrIfXneq32I32(&carried::XaddBrIfXneq32I32 {
            lhs: guest(Guest::R1),
            by: 8,
            rhs: 1000,
            landing: u32::default(),
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("a narrow stepping branch and a return");
    let mut file = [u64::default(); REGISTER_SET_WIDTH];
    let mut linear = [u8::default(); 8];

    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(file[usize::from(Guest::R1.number())], 1000);
}

/// The frame pointer a saved frame opens with is the guest's own address and
/// carries no host base, because a row hands it straight back to the guest.
///
/// [`Emitter::emit_XmovFp`] stores that register into a guest slot without
/// touching it. So whatever the frame rows leave in it is what the guest
/// reads as its own frame address, and a spelling that added the memory base
/// into it — the way the reading rows above do, to buy a simpler address —
/// would hand the guest a host pointer and be seen nowhere until the guest
/// dereferenced it. That is why the frame rows keep the base inside the
/// scaled index byte where the reading rows gave it up: theirs is a register
/// nobody else reads, and this one is read by the guest.
///
/// The canary opens a frame that preserves nothing, hands the pointer to a
/// guest register and closes the frame, over a linear memory whose host
/// address is nowhere near zero. It answers the guest's own offset or it
/// answers that offset plus wherever the memory happened to be mapped.
#[test]
fn a_saved_frame_hands_the_guest_its_own_frame_address() {
    const FRAME: u64 = 200;

    let bytes = spelled(|emission| {
        emission.emit_PushFrameSave(&carried::PushFrameSave {
            extent: None,
            preserved: u32::default(),
        })?;
        emission.emit_XmovFp(&carried::XmovFp {
            into: guest(Guest::R1),
        })?;
        emission.emit_PopFrameRestore(&carried::PopFrameRestore {
            extent: None,
            preserved: u32::default(),
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("a saved frame, a frame pointer read and a return");
    let mut file = [u64::default(); REGISTER_SET_WIDTH];
    file[usize::from(Guest::R30.number())] = FRAME;
    let mut linear = [u8::default(); 256];

    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(file[usize::from(Guest::R1.number())], FRAME);
}

/// A narrow read of the guest's memory names the memory's base and the
/// guest's address together in one operand byte.
///
/// The three instructions are the guest address read out of its slot, the
/// read at base plus that address plus the row's displacement, and the store
/// of what was read into the value's slot.
///
/// # The fold this canary used to refuse
///
/// It held the addition, and the value it held it on was this: the folded
/// image ran `malloc-0-uninit-1000-x` at 348 ns against 224 for the
/// addition, over three alternations, and the reason given was that a load
/// whose address comes out of another load is reached one cycle sooner when
/// the address is one register and a displacement.
///
/// That was a fact about a machine that had no residence. The index it
/// folded then was a register loaded out of the file one instruction
/// earlier — a dependent load, and the reason holds for one. The index
/// folded now is a seat: [`super::RESIDENCE`] holds the guest's hot cells in
/// host registers from the record's opening, so the address is already in a
/// register and there is no load for the fold to depend on.
///
/// Read again on this machine, one host and one `.poly` serving both arms
/// and the arm that adds building bit for bit the image the default built:
/// `malloc-0-uninit-1000-x` answers **105.16 and 105.14 ns adding against
/// 105.10 and 105.13 folding**, two alternations whose bands overlap — a tie,
/// and the 348 against 224 does not reproduce. `noop` is flat at 12.435
/// against 12.441. And the two names that spend their time in bodies the
/// fold reaches win outright: `malloc-64-uninit-1000-x` 109.06, 109.63 and
/// 109.17 µs against 95.074, 95.072 and 95.118, and
/// `malloc-8-uninit-1000-x` 106.79, 106.70 and 106.72 against 94.583, 94.982
/// and 95.228 — thirteen and eleven per cent, no band of either arm crossing
/// a band of the other in any of the six rounds.
///
/// So the addition is what the value now refuses, and this canary holds the
/// fold.
#[test]
fn a_narrow_guest_read_folds_the_memory_base_into_its_address() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_XLoad32LeO32(&carried::XLoad32LeO32 {
                value: guest(Guest::R1),
                base: guest(Guest::R2),
                displacement: 0x30,
            })
        }),
        Some(vec![
            0x8b, 0x47, 0x10, 0x8b, 0x44, 0x06, 0x30, 0x48, 0x89, 0x47, 0x08,
        ]),
    );
}

/// A narrow write of the guest's memory names the memory's base and the
/// guest's address together in one operand byte.
///
/// The address register named here is the extended one, so the write carries
/// the prefix bit that reaches it — and it carries it in the *index* field of
/// the prefix rather than the base field, because the folded spelling puts
/// the guest's address in the index and the memory's base in the base. A
/// spelling that set the wrong one of those two bits would name the low
/// register of the same three and write somewhere else entirely.
#[test]
fn a_narrow_guest_write_folds_the_memory_base_into_its_address() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_XStore32LeO32(&carried::XStore32LeO32 {
                value: guest(Guest::R1),
                base: guest(Guest::R2),
                displacement: 0x30,
            })
        }),
        Some(vec![
            0x44, 0x8b, 0x5f, 0x10, 0x48, 0x8b, 0x47, 0x08, 0x42, 0x89, 0x44,
            0x1e, 0x30,
        ]),
    );
}

/// The three two-byte writes of the guest's memory carry the operand-size
/// prefix on the store and not on the address they added.
///
/// The prefix is a legacy byte and the byte it changes is the one the
/// decoder reaches after every prefix of that instruction, so a prefix
/// written one instruction early is not a spelling that says the same thing
/// more slowly: it makes the addition sixteen bits wide, which a
/// sixty-four-bit register addition ignores, and leaves the store thirty-two
/// bits wide, which writes two bytes past the address the row named. All
/// three rows below spell `movw`, and the row next door that is genuinely
/// sixteen-bit arithmetic is not one of them.
#[test]
fn the_two_byte_guest_writes_carry_the_prefix_on_the_store() {
    assert_eq!(
        spelled(|emission| {
            emission.emit_XStore16LeO32(&carried::XStore16LeO32 {
                value: guest(Guest::R1),
                base: guest(Guest::R2),
                displacement: 0x30,
            })
        }),
        Some(vec![
            0x44, 0x8b, 0x5f, 0x10, 0x48, 0x8b, 0x47, 0x08, 0x4c, 0x03, 0xde,
            0x66, 0x41, 0x89, 0x43, 0x30,
        ]),
        "movl 16(%rdi), %r11d; movq 8(%rdi), %rax; addq %rsi, %r11; \
         movw %ax, 48(%r11)",
    );
    assert_eq!(
        spelled(|emission| {
            emission.emit_XStore16LeO64(&carried::XStore16LeO64 {
                value: guest(Guest::R1),
                base: guest(Guest::R2),
                displacement: 0x30,
            })
        }),
        Some(vec![
            0x4c, 0x8b, 0x5f, 0x10, 0x48, 0x8b, 0x47, 0x08, 0x4c, 0x03, 0xde,
            0x66, 0x41, 0x89, 0x43, 0x30,
        ]),
        "movq 16(%rdi), %r11; movq 8(%rdi), %rax; addq %rsi, %r11; \
         movw %ax, 48(%r11)",
    );
    assert_eq!(
        spelled(|emission| {
            emission.emit_XStore16LeZ(&carried::XStore16LeZ {
                value: guest(Guest::R1),
                base: guest(Guest::R2),
                displacement: 0x30,
            })
        }),
        Some(vec![
            0x8b, 0x47, 0x10, 0x48, 0x85, 0xc0, 0x0f, 0x85, 0x06, 0x00, 0x00,
            0x00, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0x4c, 0x8b, 0xd8, 0x48,
            0x8b, 0x47, 0x08, 0x4c, 0x03, 0xde, 0x66, 0x41, 0x89, 0x43, 0x30,
        ]),
        "movl 16(%rdi), %eax; testq %rax, %rax; jne 6; movl $1, %eax; retq; \
         movq %rax, %r11; movq 8(%rdi), %rax; addq %rsi, %r11; \
         movw %ax, 48(%r11)",
    );
}

/// A two-byte write of the guest's memory reaches exactly the two bytes its
/// address names and no byte beside them.
///
/// This is the half a byte canary cannot hold on its own: the bytes run, and
/// the whole slot is filled with a number whose third and fourth bytes are
/// not the fill, so a store that stayed thirty-two bits wide answers a
/// different memory here rather than a different spelling.
#[test]
fn a_two_byte_guest_write_reaches_exactly_the_bytes_its_address_names() {
    const BASE: usize = 24;
    const AWAY: usize = 0x30;

    let bytes = spelled(|emission| {
        emission.emit_XStore16LeO32(&carried::XStore16LeO32 {
            value: guest(Guest::R1),
            base: guest(Guest::R2),
            displacement: 0x30,
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("a two-byte guest write and a return");
    let mut file = [u64::default(); REGISTER_SET_WIDTH];
    file[usize::from(Guest::R1.number())] = 0xfedc_ba98_7654_3210;
    file[usize::from(Guest::R2.number())] =
        u64::try_from(BASE).expect("a base offset");
    let mut linear = [0xa5_u8; 192];
    let mut expected = linear;
    expected[BASE + AWAY..BASE + AWAY + 2].copy_from_slice(&[0x10, 0x32]);

    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(linear, expected);
}

/// A narrow read of the guest's memory reaches the four bytes its address
/// names and fills the whole slot with them.
///
/// The bytes run, so a displacement folded into the wrong operand or a base
/// and index exchanged answers a different number here rather than a
/// different spelling.
#[test]
fn a_narrow_guest_read_reaches_the_bytes_its_address_names() {
    const BASE: usize = 24;
    const AWAY: usize = 0x30;

    let bytes = spelled(|emission| {
        emission.emit_XLoad32LeO32(&carried::XLoad32LeO32 {
            value: guest(Guest::R1),
            base: guest(Guest::R2),
            displacement: 0x30,
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("a narrow guest read and a return");
    let mut file = [u64::default(); REGISTER_SET_WIDTH];
    file[usize::from(Guest::R1.number())] = u64::MAX;
    file[usize::from(Guest::R2.number())] =
        u64::try_from(BASE).expect("a base offset");
    let mut linear = [0xa5_u8; 192];
    linear[BASE + AWAY..BASE + AWAY + 4]
        .copy_from_slice(&[0x10, 0x32, 0x54, 0x76]);

    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(file[usize::from(Guest::R1.number())], 0x7654_3210);
}

/// A narrow write of the guest's memory reaches exactly the four bytes its
/// address names and no byte beside them.
#[test]
fn a_narrow_guest_write_reaches_exactly_the_bytes_its_address_names() {
    const BASE: usize = 24;
    const AWAY: usize = 0x30;

    let bytes = spelled(|emission| {
        emission.emit_XStore32LeO32(&carried::XStore32LeO32 {
            value: guest(Guest::R1),
            base: guest(Guest::R2),
            displacement: 0x30,
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("a narrow guest write and a return");
    let mut file = [u64::default(); REGISTER_SET_WIDTH];
    file[usize::from(Guest::R1.number())] = 0xfedc_ba98_7654_3210;
    file[usize::from(Guest::R2.number())] =
        u64::try_from(BASE).expect("a base offset");
    let mut linear = [0xa5_u8; 192];
    let mut expected = linear;
    expected[BASE + AWAY..BASE + AWAY + 4]
        .copy_from_slice(&[0x10, 0x32, 0x54, 0x76]);

    assert_eq!(ran(&bytes, &mut file, &mut linear), 0);
    assert_eq!(linear, expected);
}

/// A cell the walk says forwards is read out of the register it was written
/// from, and every other answer reads it out of the file.
///
/// The denominator is one pair of steps spelled four ways over the same two
/// rows: the second step's first instruction is a reload of the cell the
/// first step stored, and only the first spelling below is permitted to
/// close it. The three that follow are the three ways the permission can be
/// wrong, and each of them has to spell the reload —
///
/// - nothing was said, which is what every walk in this tree says today;
/// - the cell named is of the floating bank, whose register of that number is a
///   different cell of the file that the same number would compare equal
///   against;
/// - the cell named is an integer cell the step before did not write.
///
/// A machine that read only the register number would close the reload in
/// the second of those and hand the guest an integer where it asked for a
/// float.
#[test]
fn a_forwarded_cell_closes_the_reload_and_no_other_answer_does() {
    let first = carried::Xadd32 {
        into: guest(Guest::R4),
        lhs: guest(Guest::R1),
        rhs: guest(Guest::R2),
    };
    let second = carried::Xadd32 {
        into: guest(Guest::R5),
        lhs: guest(Guest::R4),
        rhs: guest(Guest::R2),
    };
    let filed = Some(vec![
        0x8b, 0x47, 0x08, 0x03, 0x47, 0x10, 0x48, 0x89, 0x47, 0x20, 0x8b, 0x47,
        0x20, 0x03, 0x47, 0x10, 0x48, 0x89, 0x47, 0x28,
    ]);

    assert_eq!(
        spelled(|emission| {
            emission.emit_Xadd32(&first)?;
            emission.forwarded(through_next_step(Forwarded {
                bank: Bank::Integer,
                register: Guest::R4,
            }));
            emission.emit_Xadd32(&second)
        }),
        Some(vec![
            0x8b, 0x47, 0x08, 0x03, 0x47, 0x10, 0x48, 0x89, 0x47, 0x20, 0x8b,
            0xc0, 0x03, 0x47, 0x10, 0x48, 0x89, 0x47, 0x28,
        ]),
        "movl 8(%rdi), %eax; addl 16(%rdi), %eax; movq %rax, 32(%rdi); movl \
         %eax, %eax; addl 16(%rdi), %eax; movq %rax, 40(%rdi)",
    );
    assert_eq!(
        spelled(|emission| {
            emission.emit_Xadd32(&first)?;
            emission.emit_Xadd32(&second)
        }),
        filed,
        "nothing said reloads the cell out of the file",
    );
    assert_eq!(
        spelled(|emission| {
            emission.emit_Xadd32(&first)?;
            emission.forwarded(through_next_step(Forwarded {
                bank: Bank::Float,
                register: Guest::R4,
            }));
            emission.emit_Xadd32(&second)
        }),
        filed,
        "a floating cell of the same number is a different cell",
    );
    assert_eq!(
        spelled(|emission| {
            emission.emit_Xadd32(&first)?;
            emission.forwarded(through_next_step(Forwarded {
                bank: Bank::Integer,
                register: Guest::R1,
            }));
            emission.emit_Xadd32(&second)
        }),
        filed,
        "a cell the step before did not write is read out of the file",
    );
}

/// A forwarded cell compared against is compared in the register, not in the
/// file.
///
/// The landing began by answering loads alone, and a load is not the only
/// instruction that reads a cell and writes nothing back to it. A comparison
/// against an immediate reads the slot where it lies — that is the whole
/// reason its row spells no load — so a cell whose value is already in a
/// register is a comparison whose memory field can name that register and
/// whose displacement is not written at all.
///
/// The denominators are the same pair with nothing said and with the wrong
/// cell named, and both have to reach the file. What separates the arms is
/// one byte of the comparison and the displacement of the jump that follows
/// it, and the jump is what makes a wrongly wound emission impossible to miss
/// here: every byte after the comparison moves with it.
#[test]
fn a_forwarded_cell_compared_against_is_compared_in_the_register() {
    let first = carried::Xadd64 {
        into: guest(Guest::R4),
        lhs: guest(Guest::R1),
        rhs: guest(Guest::R2),
    };
    let branch = carried::BrIfXeq32I8 {
        lhs: guest(Guest::R4),
        rhs: 7,
        target: u32::default(),
    };
    let filed = Some(vec![
        0x48, 0x8b, 0x47, 0x08, 0x48, 0x03, 0x47, 0x10, 0x48, 0x89, 0x47, 0x20,
        0x83, 0x7f, 0x20, 0x07, 0x0f, 0x84, 0xea, 0xff, 0xff, 0xff,
    ]);

    assert_eq!(
        spelled(|emission| {
            emission.emit_label(Labeled {
                step: u32::default(),
            })?;
            emission.emit_Xadd64(&first)?;
            emission.forwarded(through_next_step(Forwarded {
                bank: Bank::Integer,
                register: Guest::R4,
            }));
            emission.emit_BrIfXeq32I8(&branch)
        }),
        Some(vec![
            0x48, 0x8b, 0x47, 0x08, 0x48, 0x03, 0x47, 0x10, 0x48, 0x89, 0x47,
            0x20, 0x83, 0xf8, 0x07, 0x0f, 0x84, 0xeb, 0xff, 0xff, 0xff,
        ]),
        "movq 8(%rdi), %rax; addq 16(%rdi), %rax; movq %rax, 32(%rdi); cmpl \
         $7, %eax; je -21",
    );
    assert_eq!(
        spelled(|emission| {
            emission.emit_label(Labeled {
                step: u32::default(),
            })?;
            emission.emit_Xadd64(&first)?;
            emission.emit_BrIfXeq32I8(&branch)
        }),
        filed,
        "nothing said compares against the cell in the file",
    );
    assert_eq!(
        spelled(|emission| {
            emission.emit_label(Labeled {
                step: u32::default(),
            })?;
            emission.emit_Xadd64(&first)?;
            emission.forwarded(through_next_step(Forwarded {
                bank: Bank::Integer,
                register: Guest::R1,
            }));
            emission.emit_BrIfXeq32I8(&branch)
        }),
        filed,
        "a cell the step before did not write is compared in the file",
    );
    assert_eq!(
        spelled(|emission| {
            emission.emit_label(Labeled {
                step: u32::default(),
            })?;
            emission.emit_Xadd64(&first)?;
            emission.forwarded(through_next_step(Forwarded {
                bank: Bank::Float,
                register: Guest::R4,
            }));
            emission.emit_BrIfXeq32I8(&branch)
        }),
        filed,
        "a floating cell of the same number is a different cell",
    );
}

/// A comparison answered out of a register takes the branch where the one
/// spelled against the file takes it.
///
/// The canary above holds the bytes; this one runs both arms over the same
/// file and compares them against each other. A comparison that read the
/// wrong register would still assemble, still jump, and disagree here.
#[test]
fn a_compared_forwarded_cell_branches_where_the_filed_one_branches() {
    let first = carried::Xadd64 {
        into: guest(Guest::R4),
        lhs: guest(Guest::R1),
        rhs: guest(Guest::R2),
    };
    let branch = carried::BrIfXeq32I8 {
        lhs: guest(Guest::R4),
        rhs: 3,
        target: 1,
    };
    let landed = carried::Xadd64 {
        into: guest(Guest::R5),
        lhs: guest(Guest::R1),
        rhs: guest(Guest::R1),
    };
    let closed = spelled(|emission| {
        emission.emit_Xadd64(&first)?;
        emission.forwarded(through_next_step(Forwarded {
            bank: Bank::Integer,
            register: Guest::R4,
        }));
        emission.emit_BrIfXeq32I8(&branch)?;
        emission.emit_Xadd64(&landed)?;
        emission.emit_label(Labeled { step: 1 })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("a store, a branch, a row and a return");
    let spelt = spelled(|emission| {
        emission.emit_Xadd64(&first)?;
        emission.emit_BrIfXeq32I8(&branch)?;
        emission.emit_Xadd64(&landed)?;
        emission.emit_label(Labeled { step: 1 })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("a store, a branch, a row and a return");

    assert!(
        closed.len() < spelt.len(),
        "the closed arm spells {} bytes and the filed arm spells {}",
        closed.len(),
        spelt.len(),
    );

    let mut linear = [u8::default(); 8];
    let mut taken = [u64::default(); REGISTER_SET_WIDTH];
    taken[usize::from(Guest::R1.number())] = 1;
    taken[usize::from(Guest::R2.number())] = 2;
    let mut taken_filed = taken;
    let mut missed = [u64::default(); REGISTER_SET_WIDTH];
    missed[usize::from(Guest::R1.number())] = 5;
    missed[usize::from(Guest::R2.number())] = 6;
    let mut missed_filed = missed;

    assert_eq!(ran(&closed, &mut taken, &mut linear), 0);
    assert_eq!(ran(&spelt, &mut taken_filed, &mut linear), 0);
    assert_eq!(taken, taken_filed);
    assert_eq!(taken[usize::from(Guest::R5.number())], u64::default());

    assert_eq!(ran(&closed, &mut missed, &mut linear), 0);
    assert_eq!(ran(&spelt, &mut missed_filed, &mut linear), 0);
    assert_eq!(missed, missed_filed);
    assert_eq!(missed[usize::from(Guest::R5.number())], 10);
}

/// A forwarded cell read back whole is not spelled at all.
///
/// The narrow canary above closes its reload into a move of a register onto
/// itself, which at that width clears the upper half of the register and is
/// therefore a value. At the full width of the machine the same move leaves
/// every bit as it found it, so the three bytes that spell it are three bytes
/// that say nothing, and the arm below holds that they are absent.
///
/// The denominator is the same pair of rows with nothing said, which spells
/// the reload out of the file. The two answers are held against each other
/// byte for byte, so a withdrawal that wound back too far — over the store
/// that fills the cell, or over the row before it — is caught by the bytes
/// that went missing beside it rather than by a length written down here.
#[test]
fn a_forwarded_cell_read_whole_is_not_spelled_at_all() {
    let first = carried::Xadd64 {
        into: guest(Guest::R4),
        lhs: guest(Guest::R1),
        rhs: guest(Guest::R2),
    };
    let second = carried::Xadd64 {
        into: guest(Guest::R5),
        lhs: guest(Guest::R4),
        rhs: guest(Guest::R2),
    };

    assert_eq!(
        spelled(|emission| {
            emission.emit_Xadd64(&first)?;
            emission.forwarded(through_next_step(Forwarded {
                bank: Bank::Integer,
                register: Guest::R4,
            }));
            emission.emit_Xadd64(&second)
        }),
        Some(vec![
            0x48, 0x8b, 0x47, 0x08, 0x48, 0x03, 0x47, 0x10, 0x48, 0x89, 0x47,
            0x20, 0x48, 0x03, 0x47, 0x10, 0x48, 0x89, 0x47, 0x28,
        ]),
        "movq 8(%rdi), %rax; addq 16(%rdi), %rax; movq %rax, 32(%rdi); addq \
         16(%rdi), %rax; movq %rax, 40(%rdi)",
    );
    assert_eq!(
        spelled(|emission| {
            emission.emit_Xadd64(&first)?;
            emission.emit_Xadd64(&second)
        }),
        Some(vec![
            0x48, 0x8b, 0x47, 0x08, 0x48, 0x03, 0x47, 0x10, 0x48, 0x89, 0x47,
            0x20, 0x48, 0x8b, 0x47, 0x20, 0x48, 0x03, 0x47, 0x10, 0x48, 0x89,
            0x47, 0x28,
        ]),
        "nothing said reloads the whole cell out of the file",
    );
    assert_eq!(
        spelled(|emission| {
            emission.emit_Xadd64(&first)?;
            emission.forwarded(through_next_step(Forwarded {
                bank: Bank::Float,
                register: Guest::R4,
            }));
            emission.emit_Xadd64(&second)
        }),
        Some(vec![
            0x48, 0x8b, 0x47, 0x08, 0x48, 0x03, 0x47, 0x10, 0x48, 0x89, 0x47,
            0x20, 0x48, 0x8b, 0x47, 0x20, 0x48, 0x03, 0x47, 0x10, 0x48, 0x89,
            0x47, 0x28,
        ]),
        "a floating cell of the same number is a different cell",
    );
    assert_eq!(
        spelled(|emission| {
            emission.emit_Xadd64(&first)?;
            emission.forwarded(through_next_step(Forwarded {
                bank: Bank::Integer,
                register: Guest::R1,
            }));
            emission.emit_Xadd64(&second)
        }),
        Some(vec![
            0x48, 0x8b, 0x47, 0x08, 0x48, 0x03, 0x47, 0x10, 0x48, 0x89, 0x47,
            0x20, 0x48, 0x8b, 0x47, 0x20, 0x48, 0x03, 0x47, 0x10, 0x48, 0x89,
            0x47, 0x28,
        ]),
        "a cell the step before did not write is read out of the file",
    );
}

/// A reload that was never spelled leaves the file where spelling it would
/// have.
///
/// The canary above holds the bytes; this one runs them. Both spellings are
/// entered over the same file and the two files are compared against each
/// other rather than against a number written here, so a withdrawal that
/// dropped an instruction the guest needed is caught by the arm it disagrees
/// with.
#[test]
fn a_withdrawn_reload_leaves_the_file_where_the_reload_would_have() {
    let first = carried::Xadd64 {
        into: guest(Guest::R4),
        lhs: guest(Guest::R1),
        rhs: guest(Guest::R2),
    };
    let second = carried::Xadd64 {
        into: guest(Guest::R5),
        lhs: guest(Guest::R4),
        rhs: guest(Guest::R2),
    };
    let withdrawn = spelled(|emission| {
        emission.emit_Xadd64(&first)?;
        emission.forwarded(through_next_step(Forwarded {
            bank: Bank::Integer,
            register: Guest::R4,
        }));
        emission.emit_Xadd64(&second)?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("two whole rows and a return");
    let spelt = spelled(|emission| {
        emission.emit_Xadd64(&first)?;
        emission.emit_Xadd64(&second)?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("two whole rows and a return");

    assert!(
        withdrawn.len() < spelt.len(),
        "the withdrawn arm spells {} bytes and the filed arm spells {}",
        withdrawn.len(),
        spelt.len(),
    );

    let mut linear = [u8::default(); 8];
    let mut left = [u64::default(); REGISTER_SET_WIDTH];
    left[usize::from(Guest::R1.number())] = 0x1111_1111_1111_1111;
    left[usize::from(Guest::R2.number())] = 0x2222_2222_2222_2222;
    let mut right = left;

    assert_eq!(ran(&withdrawn, &mut left, &mut linear), 0);
    assert_eq!(ran(&spelt, &mut right, &mut linear), 0);
    assert_eq!(left, right);
    assert_eq!(left[usize::from(Guest::R4.number())], 0x3333_3333_3333_3333);
    assert_eq!(left[usize::from(Guest::R5.number())], 0x5555_5555_5555_5555);
}

/// A closed reload leaves the register file where spelling it would have.
///
/// The canary above holds the bytes; this one runs them. Both spellings are
/// entered over the same file and the two files are compared against each
/// other rather than against a number written here, so a closure that read
/// the wrong register is caught by the row it disagrees with rather than by
/// an expectation that was filled in from the same mistake.
#[test]
fn a_closed_reload_leaves_the_file_where_the_reload_would_have() {
    let first = carried::Xadd32 {
        into: guest(Guest::R4),
        lhs: guest(Guest::R1),
        rhs: guest(Guest::R2),
    };
    let second = carried::Xadd32 {
        into: guest(Guest::R5),
        lhs: guest(Guest::R4),
        rhs: guest(Guest::R2),
    };
    let closed = spelled(|emission| {
        emission.emit_Xadd32(&first)?;
        emission.forwarded(through_next_step(Forwarded {
            bank: Bank::Integer,
            register: Guest::R4,
        }));
        emission.emit_Xadd32(&second)?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("two rows and a return");
    let spelt = spelled(|emission| {
        emission.emit_Xadd32(&first)?;
        emission.emit_Xadd32(&second)?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("two rows and a return");

    let mut linear = [u8::default(); 8];
    let mut left = [u64::default(); REGISTER_SET_WIDTH];
    left[usize::from(Guest::R1.number())] = 0x1111_1111;
    left[usize::from(Guest::R2.number())] = 0x2222_2222;
    let mut right = left;

    assert_eq!(ran(&closed, &mut left, &mut linear), 0);
    assert_eq!(ran(&spelt, &mut right, &mut linear), 0);
    assert_eq!(left, right);
    assert_eq!(left[usize::from(Guest::R4.number())], 0x3333_3333);
    assert_eq!(left[usize::from(Guest::R5.number())], 0x5555_5555);
}

/// A reversed comparison is the same instructions under another condition.
///
/// The bytes are LLVM's, and the two widths are held together because the
/// widening prefix is the whole difference between them: a wide body that
/// dropped it would answer a thirty-two-bit question about a register the
/// guest wrote sixty-four bits of.
#[test]
fn a_reversed_comparison_spells_the_test_under_the_turned_condition() {
    assert_eq!(
        spelled(|emission| emission.emit_Xsgt32(&carried::Xsgt32 {
            into: guest(Guest::R0),
            lhs: guest(Guest::R1),
            rhs: guest(Guest::R2),
        })),
        Some(vec![
            0x8b, 0x47, 0x08, 0x3b, 0x47, 0x10, 0x0f, 0x9f, 0xc0, 0x0f, 0xb6,
            0xc0, 0x48, 0x89, 0x07,
        ]),
        "movl 8(%rdi), %eax; cmpl 16(%rdi), %eax; setg %al; movzbl %al, \
         %eax; movq %rax, (%rdi)",
    );
    assert_eq!(
        spelled(|emission| emission.emit_Xugteq64(&carried::Xugteq64 {
            into: guest(Guest::R0),
            lhs: guest(Guest::R1),
            rhs: guest(Guest::R2),
        })),
        Some(vec![
            0x48, 0x8b, 0x47, 0x08, 0x48, 0x3b, 0x47, 0x10, 0x0f, 0x93, 0xc0,
            0x0f, 0xb6, 0xc0, 0x48, 0x89, 0x07,
        ]),
        "movq 8(%rdi), %rax; cmpq 16(%rdi), %rax; setae %al; movzbl %al, \
         %eax; movq %rax, (%rdi)",
    );
}

/// The eight reversed comparisons name eight conditions and no two agree.
///
/// The denominator is every reversed comparison this emitter answers, four at
/// each width, and what is asserted of each is the one byte that separates it
/// from its neighbours. Two rows folded onto one condition would answer the
/// same number to different questions, and no other canary here would see it.
#[test]
fn the_eight_reversed_comparisons_name_eight_conditions() {
    let into = guest(Guest::R0);
    let lhs = guest(Guest::R1);
    let rhs = guest(Guest::R2);
    let narrow = [
        spelled(|emission| {
            emission.emit_Xsgt32(&carried::Xsgt32 { into, lhs, rhs })
        }),
        spelled(|emission| {
            emission.emit_Xsgteq32(&carried::Xsgteq32 { into, lhs, rhs })
        }),
        spelled(|emission| {
            emission.emit_Xugt32(&carried::Xugt32 { into, lhs, rhs })
        }),
        spelled(|emission| {
            emission.emit_Xugteq32(&carried::Xugteq32 { into, lhs, rhs })
        }),
    ];
    let wide = [
        spelled(|emission| {
            emission.emit_Xsgt64(&carried::Xsgt64 { into, lhs, rhs })
        }),
        spelled(|emission| {
            emission.emit_Xsgteq64(&carried::Xsgteq64 { into, lhs, rhs })
        }),
        spelled(|emission| {
            emission.emit_Xugt64(&carried::Xugt64 { into, lhs, rhs })
        }),
        spelled(|emission| {
            emission.emit_Xugteq64(&carried::Xugteq64 { into, lhs, rhs })
        }),
    ];
    let conditions: Vec<Option<u8>> = narrow
        .iter()
        .map(|spelling| {
            spelling.as_ref().and_then(|bytes| bytes.get(7)).copied()
        })
        .collect();
    assert_eq!(
        conditions,
        vec![Some(0x9f), Some(0x9d), Some(0x97), Some(0x93)],
        "setg, setge, seta, setae",
    );
    let conditions: Vec<Option<u8>> = wide
        .iter()
        .map(|spelling| {
            spelling.as_ref().and_then(|bytes| bytes.get(9)).copied()
        })
        .collect();
    assert_eq!(
        conditions,
        vec![Some(0x9f), Some(0x9d), Some(0x97), Some(0x93)],
        "setg, setge, seta, setae",
    );
}

/// The eight reversed branches name eight conditions and no two agree.
#[test]
fn the_eight_reversed_branches_name_eight_conditions() {
    let lhs = guest(Guest::R1);
    let rhs = guest(Guest::R2);
    let target = u32::default();
    let narrow = [
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXsgt32(&carried::BrIfXsgt32 { lhs, rhs, target })
        }),
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXsgteq32(&carried::BrIfXsgteq32 {
                lhs,
                rhs,
                target,
            })
        }),
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXugt32(&carried::BrIfXugt32 { lhs, rhs, target })
        }),
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXugteq32(&carried::BrIfXugteq32 {
                lhs,
                rhs,
                target,
            })
        }),
    ];
    let wide = [
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXsgt64(&carried::BrIfXsgt64 { lhs, rhs, target })
        }),
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXsgteq64(&carried::BrIfXsgteq64 {
                lhs,
                rhs,
                target,
            })
        }),
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXugt64(&carried::BrIfXugt64 { lhs, rhs, target })
        }),
        spelled(|emission| {
            emission.emit_label(Labeled { step: target })?;
            emission.emit_BrIfXugteq64(&carried::BrIfXugteq64 {
                lhs,
                rhs,
                target,
            })
        }),
    ];
    let conditions: Vec<Option<u8>> = narrow
        .iter()
        .map(|spelling| {
            spelling.as_ref().and_then(|bytes| bytes.get(7)).copied()
        })
        .collect();
    assert_eq!(
        conditions,
        vec![Some(0x8f), Some(0x8d), Some(0x87), Some(0x83)],
        "jg, jge, ja, jae",
    );
    let conditions: Vec<Option<u8>> = wide
        .iter()
        .map(|spelling| {
            spelling.as_ref().and_then(|bytes| bytes.get(9)).copied()
        })
        .collect();
    assert_eq!(
        conditions,
        vec![Some(0x8f), Some(0x8d), Some(0x87), Some(0x83)],
        "jg, jge, ja, jae",
    );
}

/// Reversing a branch is not negating it.
///
/// The two operations answer different rows and the difference shows only
/// where the sources are equal, which is exactly where a body that confused
/// them would run and answer something else. `BrIfXslt32` is spelled `jl`;
/// the row it is *negated* to is `BrIfXsgteq32`, spelled `jge`, and the row
/// it is *reversed* to is `BrIfXsgt32`, spelled `jg`. Held as a negative
/// canary beside the positive ones because the two reversed rows above are
/// the two a consumer picking the wrong one would reach.
#[test]
fn reversing_a_branch_is_not_negating_it() {
    let lhs = guest(Guest::R1);
    let rhs = guest(Guest::R2);
    let target = u32::default();
    let condition = |spelling: Option<Vec<u8>>| {
        spelling.and_then(|bytes| bytes.get(7).copied())
    };
    let ordered = condition(spelled(|emission| {
        emission.emit_label(Labeled { step: target })?;
        emission.emit_BrIfXslt32(&carried::BrIfXslt32 { lhs, rhs, target })
    }));
    let reversed = condition(spelled(|emission| {
        emission.emit_label(Labeled { step: target })?;
        emission.emit_BrIfXsgt32(&carried::BrIfXsgt32 { lhs, rhs, target })
    }));
    let negated = condition(spelled(|emission| {
        emission.emit_label(Labeled { step: target })?;
        emission.emit_BrIfXsgteq32(&carried::BrIfXsgteq32 { lhs, rhs, target })
    }));
    assert_eq!(ordered, Some(0x8c), "jl");
    assert_eq!(reversed, Some(0x8f), "jg");
    assert_eq!(negated, Some(0x8d), "jge");
    assert_ne!(reversed, negated, "jg is not jge");
}

/// A reversed comparison answers what its twin answers, sources exchanged.
///
/// Run rather than read, and held against its twin rather than against a
/// number written here: the reversed row's whole claim is that it answers
/// *the same question* the unreversed one does, so the two spellings are
/// entered over the same file and the files compared. The third arm is the
/// negative one — the reversed row written with the sources left alone
/// answers the other number — which is what makes the first two an
/// assertion about the exchange and not about the condition alone.
#[test]
fn a_reversed_comparison_answers_its_twin_with_the_sources_exchanged() {
    let below = spelled(|emission| {
        emission.emit_Xslt32(&carried::Xslt32 {
            into: guest(Guest::R3),
            lhs: guest(Guest::R1),
            rhs: guest(Guest::R2),
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("a comparison and a return");
    let turned = spelled(|emission| {
        emission.emit_Xsgt32(&carried::Xsgt32 {
            into: guest(Guest::R3),
            lhs: guest(Guest::R2),
            rhs: guest(Guest::R1),
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("a comparison and a return");
    let unexchanged = spelled(|emission| {
        emission.emit_Xsgt32(&carried::Xsgt32 {
            into: guest(Guest::R3),
            lhs: guest(Guest::R1),
            rhs: guest(Guest::R2),
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("a comparison and a return");

    let mut linear = [u8::default(); 8];
    let mut left = [u64::default(); REGISTER_SET_WIDTH];
    left[usize::from(Guest::R1.number())] = 1;
    left[usize::from(Guest::R2.number())] = 2;
    let mut right = left;
    let mut wrong = left;

    assert_eq!(ran(&below, &mut left, &mut linear), 0);
    assert_eq!(ran(&turned, &mut right, &mut linear), 0);
    assert_eq!(ran(&unexchanged, &mut wrong, &mut linear), 0);
    assert_eq!(left, right);
    assert_eq!(left[usize::from(Guest::R3.number())], 1);
    assert_eq!(wrong[usize::from(Guest::R3.number())], 0);
}

/// The reversed row closes the load the unreversed one could not.
///
/// This is what the family is for. The machine's permission reaches the first
/// address of a step and no other, so the source a row *loads* is the only
/// one a held cell can be answered out of. Both spellings below ask the same
/// question of the same two registers with the same cell held; the reversed
/// one names the held cell first and the load is withdrawn, the unreversed
/// one names it second and the load stands. The shorter spelling is the seat,
/// and the two files are compared so that shorter is not also different.
#[test]
fn a_reversed_comparison_closes_the_load_its_twin_could_not() {
    let formed = carried::Xadd32 {
        into: guest(Guest::R4),
        lhs: guest(Guest::R1),
        rhs: guest(Guest::R2),
    };
    let turned = spelled(|emission| {
        emission.emit_Xadd32(&formed)?;
        emission.forwarded(through_next_step(Forwarded {
            bank: Bank::Integer,
            register: Guest::R4,
        }));
        emission.emit_Xsgt32(&carried::Xsgt32 {
            into: guest(Guest::R5),
            lhs: guest(Guest::R4),
            rhs: guest(Guest::R2),
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("two rows and a return");
    let ordered = spelled(|emission| {
        emission.emit_Xadd32(&formed)?;
        emission.forwarded(through_next_step(Forwarded {
            bank: Bank::Integer,
            register: Guest::R4,
        }));
        emission.emit_Xslt32(&carried::Xslt32 {
            into: guest(Guest::R5),
            lhs: guest(Guest::R2),
            rhs: guest(Guest::R4),
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("two rows and a return");

    assert_eq!(
        ordered.len().checked_sub(turned.len()),
        Some(1),
        "the withdrawn load is one byte of displacement shorter than the \
         register the reversed row reads instead",
    );

    let mut linear = [u8::default(); 8];
    let mut left = [u64::default(); REGISTER_SET_WIDTH];
    left[usize::from(Guest::R1.number())] = 0x1111_1111;
    left[usize::from(Guest::R2.number())] = 0x2222_2222;
    let mut right = left;

    assert_eq!(ran(&turned, &mut left, &mut linear), 0);
    assert_eq!(ran(&ordered, &mut right, &mut linear), 0);
    assert_eq!(left, right);
    assert_eq!(left[usize::from(Guest::R4.number())], 0x3333_3333);
    assert_eq!(left[usize::from(Guest::R5.number())], 1);
}

/// A forwarded cell a row does not read first is reached all the same, once
/// the machine reads the bytes between rather than counting on position.
///
/// **The permission is read and no longer spent.** While adjacency was the
/// whole rule, the only address a permission could reach was a row's first,
/// because every later one was spelled after something might have written the
/// register — and the machine had no way to know whether anything had. It has
/// one now: it walks its own bytes. So a row whose forwarded operand is its
/// *second* read reaches it exactly when the first read left the carrier
/// alone.
///
/// The row here loads its address operand into the eleventh register and its
/// value operand into the accumulator, in that order. The forwarded cell is
/// the value, so the seat is the second load — and because that load reads
/// the cell into the very register it was written out of, at the machine's own
/// width, it is the move a register makes to itself and is not spelled at all.
///
/// The denominator is the same pair with nothing said, which spells the load.
/// Four bytes separate the arms and every byte after them moves, so a wrongly
/// wound emission cannot pass.
///
/// This is the narrow arm of the contract and not the wide one: the read is
/// in the step directed next. What it shows is that the widening had a second
/// thing standing in its way, and that this was it.
#[test]
fn a_forwarded_cell_a_row_reads_second_is_reached_where_the_first_read_spares_it()
 {
    let first = carried::Xadd32 {
        into: guest(Guest::R4),
        lhs: guest(Guest::R1),
        rhs: guest(Guest::R2),
    };
    let second = carried::XStore32LeO32 {
        value: guest(Guest::R4),
        base: guest(Guest::R2),
        displacement: 0x30,
    };
    let cell = Forwarded {
        bank: Bank::Integer,
        register: Guest::R4,
    };
    let row = move |permission| {
        move |emission: &mut NativeEmitter<'_>| {
            emission.forwarded(None);
            emission.emit_Xadd32(&first)?;
            emission.forwarded(permission);
            emission.emit_XStore32LeO32(&second)
        }
    };
    let reloaded = Some(vec![
        0x8b, 0x47, 0x08, 0x03, 0x47, 0x10, 0x48, 0x89, 0x47, 0x20, 0x44, 0x8b,
        0x5f, 0x10, 0x48, 0x8b, 0x47, 0x20, 0x42, 0x89, 0x44, 0x1e, 0x30,
    ]);

    assert_eq!(
        seated(row(through_next_step(cell))),
        Some(vec![
            0x8b, 0x47, 0x08, 0x03, 0x47, 0x10, 0x48, 0x89, 0x47, 0x20, 0x44,
            0x8b, 0x5f, 0x10, 0x42, 0x89, 0x44, 0x1e, 0x30,
        ]),
        "movl 8(%rdi), %eax; addl 16(%rdi), %eax; movq %rax, 32(%rdi); movl \
         16(%rdi), %r11d; movl %eax, 0x30(%rsi,%r11,1)",
    );
    assert_eq!(
        seated(row(None)),
        reloaded,
        "nothing said spells the reload of the cell into the accumulator",
    );
    assert_eq!(
        seated(row(until_carrier_written(cell))),
        seated(row(through_next_step(cell))),
        "the step directed next reaches the cell under either arm",
    );
    assert_eq!(
        adjacent(row(until_carrier_written(cell))),
        reloaded,
        "a permission spent at the row's first address never reaches its \
         second, whatever the lifetime says",
    );
}

/// A permission that outlives one step closes a reload the narrow one cannot,
/// and the machine reads the step in between out of its own bytes to say so.
///
/// **The positive half of the widened contract.** Three steps: one writes a
/// cell out of the accumulator, one writes a *different* cell without
/// touching the accumulator at all, and the third reads the first cell back.
/// Under [`Standing::ThroughNextStep`] the permission has already ended by
/// the third step and the reload is spelled; under
/// [`Standing::UntilCarrierWritten`] it has not, and the load is answered out
/// of the register.
///
/// The denominators are the same three steps with the narrow permission and
/// with nothing said at all, and both reach the file. What separates the arms
/// is one instruction of two bytes against one of three, so an emission wound
/// to the wrong byte moves every byte after it and cannot be missed.
///
/// The step in between is the whole of the point. It writes the file — which
/// is the one thing that could make the held value stale — and it writes a
/// cell forty-eight bytes down where the held one sits at thirty-two, so the
/// machine has to have read the displacement back and compared it rather than
/// stopping at the base register.
///
/// [`Standing::ThroughNextStep`]: ::polytime_core::machine::Standing::ThroughNextStep
/// [`Standing::UntilCarrierWritten`]: ::polytime_core::machine::Standing::UntilCarrierWritten
#[test]
fn a_permission_that_outlives_one_step_closes_a_reload_the_narrow_one_keeps() {
    let first = carried::Xadd32 {
        into: guest(Guest::R4),
        lhs: guest(Guest::R1),
        rhs: guest(Guest::R2),
    };
    let between = carried::Xzero {
        into: guest(Guest::R6),
    };
    let third = carried::Xadd32 {
        into: guest(Guest::R5),
        lhs: guest(Guest::R4),
        rhs: guest(Guest::R2),
    };
    let cell = Forwarded {
        bank: Bank::Integer,
        register: Guest::R4,
    };
    let filed = Some(vec![
        0x8b, 0x47, 0x08, 0x03, 0x47, 0x10, 0x48, 0x89, 0x47, 0x20, 0x48, 0xc7,
        0x47, 0x30, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x47, 0x20, 0x03, 0x47, 0x10,
        0x48, 0x89, 0x47, 0x28,
    ]);

    let three = move |permission| {
        move |emission: &mut NativeEmitter<'_>| {
            emission.forwarded(None);
            emission.emit_Xadd32(&first)?;
            emission.forwarded(None);
            emission.emit_Xzero(&between)?;
            emission.forwarded(permission);
            emission.emit_Xadd32(&third)
        }
    };

    assert_eq!(
        walked(three(until_carrier_written(cell))),
        Some(vec![
            0x8b, 0x47, 0x08, 0x03, 0x47, 0x10, 0x48, 0x89, 0x47, 0x20, 0x48,
            0xc7, 0x47, 0x30, 0x00, 0x00, 0x00, 0x00, 0x8b, 0xc0, 0x03, 0x47,
            0x10, 0x48, 0x89, 0x47, 0x28,
        ]),
        "movl 8(%rdi), %eax; addl 16(%rdi), %eax; movq %rax, 32(%rdi); movq \
         $0, 48(%rdi); movl %eax, %eax; addl 16(%rdi), %eax; movq %rax, \
         40(%rdi)",
    );
    assert_eq!(
        walked(three(through_next_step(cell))),
        filed,
        "a permission that reaches the step directed next has already ended \
         by the step after it",
    );
    assert_eq!(
        walked(three(None)),
        filed,
        "nothing said reloads the cell out of the file",
    );
    assert_eq!(
        adjacent(three(until_carrier_written(cell))),
        filed,
        "a machine that reads nothing back can vouch for nothing, so the \
         widest permission there is reaches no further than the byte after \
         the store",
    );
}

/// A widened permission whose carrier the step between wrote is refused, and
/// one whose read a landing stands before is not.
///
/// **The negative half, and the one thing beside it that is not this
/// machine's to refuse.** What ends a window inside the run the walk gave its
/// permission over is a write only the machine sees, and the carrier being
/// written is one: the step between loads its own operand into the very
/// register the held value stands in, which destroys the value, and both arms
/// of the contract fall.
///
/// A landing is the other thing that stands between a write and a read, and
/// it is not the same thing at all. It spells no bytes, so there is nothing
/// here for this machine to read back; what it would be answering is which
/// roads reach the byte and what each leaves in the register, and that is the
/// walk's question over the whole body. The walk asks it — a reading step
/// that landed is granted nothing unless every road reaching it wrote the
/// cell — so a machine that took the pair here would be refusing the one
/// permission that had already been vouched for. It is refused nowhere and
/// costs the head of every loop its carried value: the whole of
/// `malloc-0-uninit-1000-x` is one such head, at 98.86 ns answered out of the
/// register against 247 ns read back out of the file.
///
/// The denominator for both is the same emission with nothing said, which
/// reaches the file. The adjacency canary next door is the other denominator:
/// the widened permission is refused *here* for the carrier and granted
/// *there*, so a machine that had stopped folding altogether would fail that
/// one instead of passing this.
#[test]
fn a_widened_permission_ends_where_the_machine_writes_over_what_it_rests_on() {
    let first = carried::Xadd32 {
        into: guest(Guest::R4),
        lhs: guest(Guest::R1),
        rhs: guest(Guest::R2),
    };
    let between = carried::XStore32LeO32 {
        value: guest(Guest::R1),
        base: guest(Guest::R2),
        displacement: 0x30,
    };
    let third = carried::Xadd32 {
        into: guest(Guest::R5),
        lhs: guest(Guest::R4),
        rhs: guest(Guest::R2),
    };
    let cell = Forwarded {
        bank: Bank::Integer,
        register: Guest::R4,
    };
    let carrier = |permission| {
        walked(move |emission| {
            emission.forwarded(None);
            emission.emit_Xadd32(&first)?;
            emission.forwarded(None);
            emission.emit_XStore32LeO32(&between)?;
            emission.forwarded(permission);
            emission.emit_Xadd32(&third)
        })
    };
    let landed = |permission| {
        walked(move |emission| {
            emission.forwarded(None);
            emission.emit_Xadd32(&first)?;
            emission.emit_label(Labeled { step: 1 })?;
            emission.forwarded(permission);
            emission.emit_Xadd32(&third)
        })
    };

    assert_eq!(
        carrier(until_carrier_written(cell)),
        carrier(None),
        "the step between reads its own operand into the accumulator, so the \
         value the permission rested on is gone",
    );
    assert_eq!(
        carrier(until_carrier_written(cell)),
        carrier(through_next_step(cell)),
        "neither arm of the contract survives the carrier being written",
    );
    assert_ne!(
        landed(until_carrier_written(cell)),
        landed(None),
        "a landing spells no bytes, so it is not this machine's to refuse: \
         the walk asks whether every road reaching the landing wrote the \
         cell before it grants the permission at all, and a machine that \
         took the pair here would refuse the one permission that had already \
         been vouched for",
    );
    assert_eq!(
        landed(until_carrier_written(cell)),
        landed(through_next_step(cell)),
        "a landing ends neither arm of the contract, so both answer alike",
    );
}

/// Every ending this machine can name says which half of the permission it
/// overwrote, or says nothing at all — and the two that say nothing are not
/// the same as nothing being written.
///
/// **The arm-by-arm canary.** [`Overwritten`] has two arms and this machine
/// sees ten endings, so the mapping is where the two vocabularies meet and
/// where a wrong answer would be silent: an ending handed over as [`None`]
/// reads at [`Forwarding::stands_after`] as *nothing was written*, which
/// grants the widened permission. So each of the ten is written out on its
/// own line, and an ending added beside them stops the build at
/// [`super::Ending::overwriting`] rather than falling to a wildcard that
/// would have granted it.
///
/// The seven that answer nothing are held here beside the three that answer
/// something, because it is exactly those seven whose refusal is spelled at
/// the site rather than by the contract.
///
/// [`Forwarding::stands_after`]: ::polytime_core::machine::Forwarding::stands_after
#[test]
fn each_ending_names_the_half_of_the_permission_it_overwrote() {
    assert_eq!(Ending::Accumulator.overwriting(), Overwritten::Carrier);
    assert_eq!(Ending::Stored.overwriting(), Overwritten::Cell);
    assert_eq!(Ending::Cell.overwriting(), Overwritten::Cell);
    assert_eq!(Ending::Landing.overwriting(), Overwritten::Parted);
    assert_eq!(Ending::Called.overwriting(), Overwritten::Parted);
    assert_eq!(Ending::Hosted.overwriting(), Overwritten::Parted);
    assert_eq!(Ending::Returned.overwriting(), Overwritten::Parted);
    assert_eq!(Ending::Trapped.overwriting(), Overwritten::Parted);
    assert_eq!(Ending::Record.overwriting(), Overwritten::Parted);
    assert_eq!(Ending::Unread.overwriting(), Overwritten::Parted);

    let widened = Forwarding {
        cell: Forwarded {
            bank: Bank::Integer,
            register: Guest::R4,
        },
        standing: Standing::UntilCarrierWritten,
    };
    assert!(
        widened.stands_after(None),
        "nothing written is the one thing that keeps the widened permission",
    );
    assert!(
        !widened.stands_after(Some(Ending::Landing.overwriting())),
        "a landing ends the window without writing either half, and the \
         contract now has the word for that — so the refusal is the \
         contract's and no longer a second rule written where this is asked",
    );
    assert_eq!(
        taken(Taking {
            asked: Asked {
                reaching: Reaching::Next,
                serving: Serving::Reader,
                overwritten: Some(Ending::Landing.overwriting()),
            },
            permission: Some(&widened),
        }),
        Worth::Declined,
        "the step directed next is where handing over None granted a dead \
         permission, so it is the step the seven have to be refused at",
    );
}

#[test]
fn indirect_records_own_distinct_private_slots() {
    let crate::private::tests::IndirectImage { bytes, callee } =
        crate::private::tests::indirect_image();
    let mut file = vec![0_u64; crate::file::register_file_bytes() / 8];
    let mut linear = [0_u8; 256];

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
    file[crate::NativeMachineOptions::default().indirect_dispatch_slot
        as usize] = (executable.as_ptr() as usize + 0 + callee) as u64;
    let status = entered(file.as_mut_ptr(), linear.as_mut_ptr());
    assert_eq!(
        status,
        crate::NativeMachineOptions::default().status_returned
    );
    assert_eq!(file[usize::from(Guest::R0.number())], 0xfedc_ba98_7654_322a);
    assert_eq!(
        file[usize::from(Guest::R2.number())],
        !0xfedc_ba98_7654_322a
    );
    assert_eq!(file[usize::from(Guest::R5.number())], 0xcdd5);
}

#[test]
fn bswap16_exhaustive_inputs_clear_upper_bits_including_in_place() {
    use polyasm_format::operands::{self, OpCode};
    let returned = crate::NativeMachineOptions::default().status_returned;
    for destination in [Guest::R0, Guest::R1] {
        let bytes = spelled(|emission| {
            emission.emit(&OpCode::Bswap16(operands::Bswap16 {
                into: Banked {
                    register: destination,
                    file: IntegerFile,
                },
                from: Banked {
                    register: Guest::R1,
                    file: IntegerFile,
                },
            }))?;
            emission.emit(&OpCode::Ret(operands::Ret {}))
        })
        .unwrap();
        let mut file = vec![0_u64; crate::file::register_file_bytes() / 8];
        let mut linear = [0_u8; 256];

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

        for upper in [
            0,
            0xffff_ffff_ffff_0000,
            0x8000_0000_0000_0000,
            0x1234_5678_9abc_0000,
        ] {
            for low in u16::MIN..=u16::MAX {
                file.fill(0xa55a_5aa5_dead_beef);
                let original = upper | u64::from(low);
                file[usize::from(Guest::R1.number())] = original;
                let status = entered(file.as_mut_ptr(), linear.as_mut_ptr());
                assert_eq!(status, returned);
                assert_eq!(
                    file[usize::from(destination.number())],
                    u64::from(low.swap_bytes()),
                    "source={original:#018x}, destination={destination:?}"
                );
                for register in Guest::EVERY {
                    if register == destination {
                        continue;
                    }
                    let expected = if register == Guest::R1 {
                        original
                    } else {
                        0xa55a_5aa5_dead_beef
                    };
                    assert_eq!(
                        file[usize::from(register.number())],
                        expected,
                        "untouched {register:?}"
                    );
                }
            }
        }
    }
}

fn floating(register: Guest) -> Banked<FloatFile> {
    Banked {
        register,
        file: FloatFile,
    }
}

fn offer_float_seats(emission: &mut NativeEmitter<'_>) -> Result<()> {
    let seats = [
        Guest::R0,
        Guest::R1,
        Guest::R2,
        Guest::R3,
        Guest::R4,
        Guest::R5,
        Guest::R6,
        Guest::R7,
        Guest::R8,
        Guest::R9,
        Guest::R10,
        Guest::R11,
    ]
    .map(|register| ::polytime_core::machine::Seat {
        register,
        touches: 20,
        writes: 10,
        unwritten: false,
        crosses: true,
    });
    emission.floating_resident(::polytime_core::machine::Residence {
        seats: &seats,
    })
}

#[test]
fn resident_floats_match_memory_forms_for_mixed_widths_and_conditions() {
    let sequence = |emission: &mut NativeEmitter<'_>| -> Result<()> {
        emission.emit_Fadd32(&carried::Fadd32 {
            into: floating(Guest::R2),
            lhs: floating(Guest::R0),
            rhs: floating(Guest::R1),
        })?;
        emission.emit_Fmul32(&carried::Fmul32 {
            into: floating(Guest::R3),
            lhs: floating(Guest::R2),
            rhs: floating(Guest::R1),
        })?;
        emission.emit_Fsub64(&carried::Fsub64 {
            into: floating(Guest::R4),
            lhs: floating(Guest::R0),
            rhs: floating(Guest::R1),
        })?;
        emission.emit_Fdiv64(&carried::Fdiv64 {
            into: floating(Guest::R5),
            lhs: floating(Guest::R0),
            rhs: floating(Guest::R1),
        })?;
        emission.emit_Fmaximum32(&carried::Fmaximum32 {
            into: floating(Guest::R6),
            lhs: floating(Guest::R2),
            rhs: floating(Guest::R3),
        })?;
        emission.emit_Fminimum64(&carried::Fminimum64 {
            into: floating(Guest::R7),
            lhs: floating(Guest::R4),
            rhs: floating(Guest::R5),
        })?;
        emission.emit_Feq32(&carried::Feq32 {
            into: guest(Guest::R0),
            lhs: floating(Guest::R0),
            rhs: floating(Guest::R1),
        })?;
        emission.emit_FSelect32(&carried::FSelect32 {
            into: floating(Guest::R8),
            condition: guest(Guest::R0),
            if_true: floating(Guest::R0),
            if_false: floating(Guest::R1),
        })?;
        emission.emit_FSelect64(&carried::FSelect64 {
            into: floating(Guest::R9),
            condition: guest(Guest::R0),
            if_true: floating(Guest::R0),
            if_false: floating(Guest::R1),
        })?;
        emission.emit_Fsqrt64(&carried::Fsqrt64 {
            into: floating(Guest::R10),
            from: floating(Guest::R0),
        })?;
        emission.emit_Fsqrt32(&carried::Fsqrt32 {
            into: floating(Guest::R11),
            from: floating(Guest::R1),
        })?;
        emission.emit_F32FromF64(&carried::F32FromF64 {
            into: floating(Guest::R4),
            from: floating(Guest::R4),
        })?;
        emission.emit_F64FromF32(&carried::F64FromF32 {
            into: floating(Guest::R5),
            from: floating(Guest::R4),
        })?;
        emission.emit_Ffloor32(&carried::Ffloor32 {
            into: floating(Guest::R6),
            from: floating(Guest::R6),
        })?;
        emission.emit_Fnearest64(&carried::Fnearest64 {
            into: floating(Guest::R7),
            from: floating(Guest::R7),
        })?;
        emission.emit_Fabs32(&carried::Fabs32 {
            into: floating(Guest::R8),
            from: floating(Guest::R8),
        })?;
        emission.emit_Fneg64(&carried::Fneg64 {
            into: floating(Guest::R9),
            from: floating(Guest::R9),
        })?;
        emission.emit_Flt64(&carried::Flt64 {
            into: guest(Guest::R1),
            lhs: floating(Guest::R10),
            rhs: floating(Guest::R11),
        })?;
        emission.emit_Ret(&carried::Ret {})
    };
    let reference = spelled(sequence).expect("mixed floating memory forms");
    let resident = spelled(|emission| {
        offer_float_seats(emission)?;
        sequence(emission)
    })
    .expect("mixed floating resident forms");
    let values = [
        0_u64,
        0x8000_0000_8000_0000,
        1,
        0x0010_0000_0000_0000,
        0x3ff0_0000_3f80_0000,
        0xbff0_0000_bf80_0000,
        0x7ff0_0000_7f80_0000,
        0xfff0_0000_ff80_0000,
        0x7ff8_1234_7fc0_abcd,
        0x7ff0_0000_7f80_0042,
        u64::MAX,
    ];
    let base = crate::file::Region::Floating.slot() as usize;
    for lhs in values {
        for rhs in values {
            let mut initial = vec![
                0xfeed_1234_dead_beef;
                crate::file::register_file_bytes() / 8
            ];
            initial[base] = lhs;
            initial[base + 1] = rhs;
            let mut expected = initial.clone();
            let mut actual = initial;
            let mut linear = [0xa5; 64];
            assert_eq!(ran(&reference, &mut expected, &mut linear), 0);
            assert_eq!(ran(&resident, &mut actual, &mut linear), 0);
            assert_eq!(actual, expected, "lhs={lhs:x}, rhs={rhs:x}");
            assert_eq!(linear, [0xa5; 64]);
        }
    }
}

#[test]
fn resident_float_accumulators_survive_branchbacks_and_clobbering_calls() {
    for returned in [0, 7] {
        let mut callee = emitted(Emitting {
            options: NativeMachineOptions {
                status_returned: returned,
                ..NativeMachineOptions::default()
            },
            row: |emission: &mut NativeEmitter<'_>| {
                emission.emit_Fadd64(&carried::Fadd64 {
                    into: floating(Guest::R1),
                    lhs: floating(Guest::R0),
                    rhs: floating(Guest::R1),
                })?;
                emission.emit_Ret(&carried::Ret {})
            },
        })
        .expect("a callee that consumes the caller's published floating bank");
        assert_eq!(callee.pop(), Some(0xc3));
        // PXOR xmmN,xmmN deliberately destroys every caller-saved seat.
        for vector in 4..16_u8 {
            callee.push(0x66);
            if vector >= 8 {
                callee.push(0x45);
            }
            callee.extend_from_slice(&[
                0x0f,
                0xef,
                0xc0 | ((vector & 7) << 3) | (vector & 7),
            ]);
        }
        callee.push(0xc3);
        let mut mapping =
            VirtualMemory::anonymous(PAGE).expect("callee memory");
        for (cell, byte) in mapping.as_mut_slice().iter_mut().zip(callee) {
            *cell = MaybeUninit::new(byte);
        }
        let executable = mapping.into_executable().expect("executable callee");
        let caller = spelled(|emission| {
            offer_float_seats(emission)?;
            emission.emit_label(Labeled { step: 0 })?;
            emission.emit_Fadd64(&carried::Fadd64 {
                into: floating(Guest::R0),
                lhs: floating(Guest::R0),
                rhs: floating(Guest::R1),
            })?;
            emission.emit_CallIndirect(&carried::CallIndirect {
                target: guest(Guest::R3),
            })?;
            emission.emit_Fadd64(&carried::Fadd64 {
                into: floating(Guest::R2),
                lhs: floating(Guest::R0),
                rhs: floating(Guest::R1),
            })?;
            emission.emit_Xsub64U8(&carried::Xsub64U8 {
                into: guest(Guest::R2),
                from: guest(Guest::R2),
                immediate: 1,
            })?;
            emission.emit_BrIf(&carried::BrIf {
                condition: guest(Guest::R2),
                target: 0,
            })?;
            emission.emit_Ret(&carried::Ret {})
        })
        .expect("resident floating recurrence across calls and a branchback");
        let base = crate::file::Region::Floating.slot() as usize;
        let mut file =
            vec![0xfeed_1234_dead_beef; crate::file::register_file_bytes() / 8];
        file[base] = 1_f64.to_bits();
        file[base + 1] = 2_f64.to_bits();
        file[2] = 4;
        file[NativeMachineOptions::default().indirect_dispatch_slot as usize] =
            executable.as_ptr() as usize as u64;
        let mut expected = file.clone();
        let mut first = 1_f64;
        let mut second = 2_f64;
        for _ in 0..if returned == 0 { 4 } else { 1 } {
            first += second;
            second += first;
            expected[base] = first.to_bits();
            expected[base + 1] = second.to_bits();
            if returned == 0 {
                expected[base + 2] = (first + second).to_bits();
                expected[2] -= 1;
            }
        }
        assert_eq!(ran(&caller, &mut file, &mut [0_u8; 64]), returned);
        assert_eq!(file, expected, "callee status {returned}");
    }
}

#[test]
fn resident_float_memory_fallback_preserves_partial_writes_and_immediates() {
    use super::{
        Address, ArithmeticExtension, Byte, Extended, FloatingSlot,
        ImmediateDoubleword, OperandSize, Primary, Rex, floating_slot,
        register_file,
    };
    for read_before_branch in [false, true] {
        let bytes = spelled(|emission| {
            offer_float_seats(emission)?;
            emission.emit_label(Labeled { step: 0 })?;
            // An intentionally unoptimized ADD imm32,m32 exercises both a
            // partial-cell write and an immediate that follows the address.
            emission.assembler.rex(Rex {
                size: OperandSize::Doubleword,
                register: Extended::Low,
                index: Extended::Low,
                base: register_file().extended(),
            })?;
            emission.assembler.byte(Byte {
                value: Primary::ArithmeticByImmediateDoubleword.byte(),
            })?;
            emission.assembler.address(Address {
                register: ArithmeticExtension::Add.field(),
                memory: floating_slot(FloatingSlot { guest: Guest::R0 })?,
            })?;
            emission
                .assembler
                .immediate_doubleword(ImmediateDoubleword { value: 1 })?;
            if read_before_branch {
                emission.emit_Fmov(&carried::Fmov {
                    into: floating(Guest::R1),
                    from: floating(Guest::R0),
                })?;
            }
            emission.emit_Xsub64U8(&carried::Xsub64U8 {
                into: guest(Guest::R2),
                from: guest(Guest::R2),
                immediate: 1,
            })?;
            emission.emit_BrIf(&carried::BrIf {
                condition: guest(Guest::R2),
                target: 0,
            })?;
            if !read_before_branch {
                emission.emit_Fmov(&carried::Fmov {
                    into: floating(Guest::R1),
                    from: floating(Guest::R0),
                })?;
            }
            emission.emit_Ret(&carried::Ret {})
        })
        .expect(
            "a fallback memory form followed by a resident read and branchback",
        );
        let base = crate::file::Region::Floating.slot() as usize;
        let mut file =
            vec![0x1234_5678_ffff_fffe; crate::file::register_file_bytes() / 8];
        file[2] = 4;
        let mut expected = file.clone();
        expected[base] = 0x1234_5678_0000_0002;
        expected[base + 1] = expected[base];
        expected[2] = 0;
        assert_eq!(ran(&bytes, &mut file, &mut [0; 64]), 0);
        assert_eq!(file, expected);
    }
}

#[test]
fn floating_residence_preserves_all_128_native_register_bits() {
    let bytes = spelled(|emission| {
        offer_float_seats(emission)?;
        emission.emit_Fadd64(&carried::Fadd64 {
            into: floating(Guest::R0),
            lhs: floating(Guest::R0),
            rhs: floating(Guest::R1),
        })?;
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("floating residence with native register preservation");
    let mut mapping = VirtualMemory::anonymous(PAGE).expect("native memory");
    for (cell, byte) in mapping.as_mut_slice().iter_mut().zip(bytes) {
        *cell = MaybeUninit::new(byte);
    }
    let executable = mapping
        .into_executable()
        .expect("executable floating residence");
    let mut file =
        vec![1_f64.to_bits(); crate::file::register_file_bytes() / 8];
    let mut linear = [0_u8; 64];
    let sentinel = [0x0123_4567_89ab_cdef_u64, 0xfedc_ba98_7654_3210];
    let mut observed = [[0_u64; 2]; 13];
    observed[0] = sentinel;
    let status: u32;
    // SAFETY: the code follows this emitter's native entry ABI. R12 keeps
    // the output buffer across the call; all caller-clobbered registers are
    // declared, and every load/store stays within the thirteen vector cells.
    unsafe {
        ::core::arch::asm!(
            "movups xmm4, [r12]", "movups xmm5, [r12]",
            "movups xmm6, [r12]", "movups xmm7, [r12]",
            "movups xmm8, [r12]", "movups xmm9, [r12]",
            "movups xmm10, [r12]", "movups xmm11, [r12]",
            "movups xmm12, [r12]", "movups xmm13, [r12]",
            "movups xmm14, [r12]", "movups xmm15, [r12]",
            "call r11",
            "movups [r12 + 16], xmm4", "movups [r12 + 32], xmm5",
            "movups [r12 + 48], xmm6", "movups [r12 + 64], xmm7",
            "movups [r12 + 80], xmm8", "movups [r12 + 96], xmm9",
            "movups [r12 + 112], xmm10", "movups [r12 + 128], xmm11",
            "movups [r12 + 144], xmm12", "movups [r12 + 160], xmm13",
            "movups [r12 + 176], xmm14", "movups [r12 + 192], xmm15",
            in("r11") executable.as_ptr(), in("r12") observed.as_mut_ptr(),
            in("rdi") file.as_mut_ptr(), in("rsi") linear.as_mut_ptr(),
            lateout("eax") status,
            clobber_abi("C"),
        );
    }
    assert_eq!(status, 0);
    assert_eq!(observed, [sentinel; 13]);
    assert_eq!(
        file[crate::file::Region::Floating.slot() as usize],
        2_f64.to_bits()
    );
}

#[test]
fn resident_float_fallback_does_not_rewind_an_immediate_as_a_cmov_selector() {
    use super::{
        Address, ArithmeticExtension, Byte, Condition, Conditioned, Escaped,
        Extended, FloatingSlot, ImmediateDoubleword, ModRm, Mode, OperandSize,
        Primary, Rex, Slot, floating_slot, register_file, scratch, slot,
    };
    for high in [0x66_u32, 0xf2, 0xf3] {
        let bytes = spelled(|emission| {
            offer_float_seats(emission)?;
            emission.assembler.rex(Rex { size: OperandSize::Doubleword, register: scratch().extended(), index: Extended::Low, base: scratch().extended() })?;
            emission.assembler.byte(Byte { value: Primary::ExclusiveOrIntoRegister.byte() })?;
            emission.assembler.modrm(ModRm { mode: Mode::Direct, register: scratch().field(), memory: scratch().field() })?;
            emission.assembler.rex(Rex { size: OperandSize::Doubleword, register: Extended::Low, index: Extended::Low, base: register_file().extended() })?;
            emission.assembler.byte(Byte { value: Primary::ArithmeticByImmediateDoubleword.byte() })?;
            emission.assembler.address(Address { register: ArithmeticExtension::Add.field(), memory: floating_slot(FloatingSlot { guest: Guest::R0 })? })?;
            emission.assembler.immediate_doubleword(ImmediateDoubleword { value: (high << 24) as i32 })?;
            emission.assembler.rex(Rex { size: OperandSize::Quadword, register: scratch().extended(), index: Extended::Low, base: register_file().extended() })?;
            emission.assembler.escape()?;
            emission.assembler.byte(Byte { value: Escaped::MoveOnCondition.conditioned(Conditioned { condition: Condition::NotEqual }) })?;
            emission.assembler.address(Address { register: scratch().field(), memory: floating_slot(FloatingSlot { guest: Guest::R0 })? })?;
            emission.assembler.rex(Rex { size: OperandSize::Quadword, register: scratch().extended(), index: Extended::Low, base: register_file().extended() })?;
            emission.assembler.byte(Byte { value: Primary::Store.byte() })?;
            emission.assembler.address(Address { register: scratch().field(), memory: slot(Slot { guest: Guest::R0 })? })?;
            emission.emit_Ret(&carried::Ret {})
        }).expect("an immediate ending in a prefix byte followed by a selector-free CMOV");
        let mut file =
            vec![0x1234_5678_0000_0001; crate::file::register_file_bytes() / 8];
        let mut expected = file.clone();
        expected[0] += u64::from(high) << 24;
        expected[crate::file::Region::Floating.slot() as usize] = expected[0];
        assert_eq!(ran(&bytes, &mut file, &mut [0; 64]), 0);
        assert_eq!(file, expected, "immediate high byte={high:x}");
    }
}

#[test]
fn floating_moves_preserve_payloads_across_resident_and_memory_cells() {
    let values = [
        0,
        0x8000_0000_0000_0000,
        1,
        0x7ff8_1234_5678_abcd,
        0x7ff0_0000_0000_0042,
        0xffff_ffff_ffff_ffff,
    ];
    let base = crate::file::Region::Floating.slot() as usize;
    for resident in [false, true] {
        for source in [Guest::R0, Guest::R11, Guest::R31] {
            for destination in [source, Guest::R1, Guest::R10, Guest::R30] {
                let bytes = spelled(|emission| {
                    if resident { offer_float_seats(emission)?; }
                    emission.emit_Fmov(&carried::Fmov { into: floating(destination), from: floating(source) })?;
                    emission.emit_Ret(&carried::Ret {})
                }).expect("a floating move including high resident and unseated cells");
                for value in values {
                    let mut file = vec![
                        0xfeed_1234_dead_beef;
                        crate::file::register_file_bytes() / 8
                    ];
                    file[base + usize::from(source.number())] = value;
                    let mut expected = file.clone();
                    expected[base + usize::from(destination.number())] = value;
                    assert_eq!(ran(&bytes, &mut file, &mut [0; 64]), 0);
                    assert_eq!(
                        file, expected,
                        "resident={resident}, from={source:?}, into={destination:?}, value={value:x}"
                    );
                }
            }
        }
    }
}

#[test]
fn last_integer_seat_survives_calls_with_invocation_private_storage() {
    use ::polyasm_format::spill::Slot as PrivateSlot;
    use ::polytime_core::machine::{Residence, Seat};
    let registers = [
        Guest::R4,
        Guest::R5,
        Guest::R6,
        Guest::R7,
        Guest::R8,
        Guest::R9,
        Guest::R11,
        Guest::R12,
    ];
    let seats = registers.map(|register| Seat {
        register,
        touches: 100,
        writes: 100,
        unwritten: false,
        crosses: true,
    });
    let private = PrivateSlot { index: 0xabcd };
    for explicit_private in [false, true] {
        let callee = spelled(|emission| {
            // Unspecified storage requirements must be as conservative as
            // an explicit declaration that this body contains private slots.
            if explicit_private {
                emission.private_storage(true);
            }
            emission.resident(Residence { seats: &seats })?;
            assert_eq!(emission.assembler.housed.iter().flatten().count(), 7);
            assert!(
                emission
                    .assembler
                    .housed
                    .iter()
                    .flatten()
                    .all(|seat| seat.register != super::Register::R15)
            );
            emission.emit_XSpill64(&carried::XSpill64 {
                slot: private,
                value: guest(Guest::R9),
            })?;
            emission.emit_Xconst64(&carried::Xconst64 {
                into: guest(Guest::R9),
                immediate: -1,
            })?;
            emission.emit_XRestore64(&carried::XRestore64 {
                slot: private,
                answer: guest(Guest::R9),
            })?;
            emission.emit_XRestore64(&carried::XRestore64 {
                slot: private,
                answer: guest(Guest::R10),
            })?;
            emission.emit_Xadd64U8(&carried::Xadd64U8 {
                into: guest(Guest::R9),
                from: guest(Guest::R9),
                immediate: 7,
            })?;
            emission.emit_Ret(&carried::Ret {})
        })
        .expect(
            "a seven-seat callee with invocation-private spill and restore",
        );
        let mut callee_memory =
            VirtualMemory::anonymous(PAGE).expect("callee memory");
        for (cell, byte) in callee_memory.as_mut_slice().iter_mut().zip(callee)
        {
            *cell = MaybeUninit::new(byte);
        }
        let callee_executable = callee_memory
            .into_executable()
            .expect("executable private callee");
        let caller = spelled(|emission| {
            emission.private_storage(false);
            emission.resident(Residence { seats: &seats })?;
            assert_eq!(emission.assembler.housed.iter().flatten().count(), 8);
            assert_eq!(
                emission.assembler.housed[7].unwrap().register,
                super::Register::R15
            );
            // Exercise the extra integer save beside all floating saves,
            // since their native stack extents must unwind in reverse order.
            offer_float_seats(emission)?;
            emission.emit_label(Labeled { step: 0 })?;
            for (index, register) in registers.into_iter().enumerate() {
                emission.emit_Xadd64U8(&carried::Xadd64U8 {
                    into: guest(register),
                    from: guest(register),
                    immediate: index as u8 + 1,
                })?;
            }
            emission.emit_Fadd64(&carried::Fadd64 {
                into: floating(Guest::R0),
                lhs: floating(Guest::R0),
                rhs: floating(Guest::R1),
            })?;
            emission.emit_CallIndirect(&carried::CallIndirect {
                target: guest(Guest::R3),
            })?;
            emission.emit_Xsub64U8(&carried::Xsub64U8 {
                into: guest(Guest::R2),
                from: guest(Guest::R2),
                immediate: 1,
            })?;
            emission.emit_BrIf(&carried::BrIf {
                condition: guest(Guest::R2),
                target: 0,
            })?;
            emission.emit_Ret(&carried::Ret {})
        })
        .expect(
            "an eight-seat loop calling a callee that owns private storage",
        );
        let mut caller_memory =
            VirtualMemory::anonymous(PAGE).expect("caller memory");
        for (cell, byte) in caller_memory.as_mut_slice().iter_mut().zip(caller)
        {
            *cell = MaybeUninit::new(byte);
        }
        let caller_executable =
            caller_memory.into_executable().expect("executable caller");
        let mut file =
            vec![0x89ab_cdef_ffff_fffd; crate::file::register_file_bytes() / 8];
        file[2] = 4;
        file[NativeMachineOptions::default().indirect_dispatch_slot as usize] =
            callee_executable.as_ptr() as usize as u64;
        let float_base = crate::file::Region::Floating.slot() as usize;
        file[float_base] = 1_f64.to_bits();
        file[float_base + 1] = 2_f64.to_bits();
        let mut expected = file.clone();
        for (index, register) in registers.into_iter().enumerate() {
            expected[usize::from(register.number())] += 4 * (index as u64 + 1);
        }
        expected[9] += 4 * 7;
        expected[10] = expected[9] - 7;
        expected[2] = 0;
        expected[float_base] = 9_f64.to_bits();
        let mut linear = [0xa5_u8; 64];
        let native_sentinel = 0x7654_3210_fedc_ba98_u64;
        let observed: u64;
        let status: u32;
        // SAFETY: both mapped records follow the native entry ABI. The
        // explicit R15 operand checks restoration of the external caller's
        // complete native register after nested private and resident use.
        unsafe {
            ::core::arch::asm!(
                "call r11",
                in("r11") caller_executable.as_ptr(),
                in("rdi") file.as_mut_ptr(), in("rsi") linear.as_mut_ptr(),
                inout("r15") native_sentinel => observed,
                lateout("eax") status,
                clobber_abi("C"),
            );
        }
        assert_eq!(status, 0);
        assert_eq!(observed, native_sentinel);
        assert_eq!(
            file, expected,
            "explicit private requirement={explicit_private}"
        );
        assert_eq!(linear, [0xa5; 64]);
    }
}

#[test]
fn counted_copies_preserve_twelve_floating_seats_across_calls_and_tails() {
    let registers = [
        Guest::R0,
        Guest::R1,
        Guest::R2,
        Guest::R3,
        Guest::R4,
        Guest::R5,
        Guest::R6,
        Guest::R7,
        Guest::R8,
        Guest::R9,
        Guest::R10,
        Guest::R11,
    ];
    let snapshots = [
        Guest::R16,
        Guest::R17,
        Guest::R18,
        Guest::R19,
        Guest::R20,
        Guest::R21,
        Guest::R22,
        Guest::R23,
        Guest::R24,
        Guest::R25,
        Guest::R26,
        Guest::R27,
    ];
    let values = [
        0_u64,
        0x8000_0000_0000_0000,
        1,
        0x0010_0000_0000_0000,
        0x3ff0_0000_0000_0000,
        0xbff0_0000_0000_0000,
        0x7ff0_0000_0000_0000,
        0xfff0_0000_0000_0000,
        0x7ff8_1234_5678_abcd,
        0x7ff0_0000_0000_0042,
        0xffff_ffff_ffff_ffff,
        0x0123_4567_89ab_cdef,
    ];
    let mut callee = spelled(|emission| {
        for register in registers {
            emission.emit_Fneg64(&carried::Fneg64 {
                into: floating(register),
                from: floating(register),
            })?;
        }
        emission.emit_Ret(&carried::Ret {})
    })
    .expect("a callee that consumes and changes the published floating bank");
    assert_eq!(callee.pop(), Some(0xc3));
    for vector in 4..16_u8 {
        // A native callee may clobber every floating seat; the caller must
        // reload its newly published values before its second counted copy.
        callee.push(0x66);
        if vector >= 8 {
            callee.push(0x45);
        }
        callee.extend_from_slice(&[
            0x0f,
            0xef,
            0xc0 | ((vector & 7) << 3) | (vector & 7),
        ]);
    }
    callee.push(0xc3);
    let mut callee_memory =
        VirtualMemory::anonymous(PAGE).expect("callee mapping");
    for (cell, byte) in callee_memory.as_mut_slice().iter_mut().zip(callee) {
        *cell = MaybeUninit::new(byte);
    }
    let callee_executable = callee_memory
        .into_executable()
        .expect("executable floating callee");
    let caller = spelled(|emission| {
        offer_float_seats(emission)?;
        for (register, immediate) in registers.into_iter().zip(values) {
            // Dirty every resident cell before the copy. Returning only
            // unchanged input cells could conceal a stale canonical bank.
            emission.emit_FConst64(&carried::FConst64 { into: floating(register), immediate: immediate as i64 })?;
        }
        emission.emit_MemoryCopy(&carried::MemoryCopy { destination: guest(Guest::R1), source: guest(Guest::R2), count: guest(Guest::R3) })?;
        for (source, destination) in registers.into_iter().zip(snapshots) {
            emission.emit_Fmov(&carried::Fmov { into: floating(destination), from: floating(source) })?;
        }
        emission.emit_CallIndirect(&carried::CallIndirect { target: guest(Guest::R4) })?;
        emission.emit_MemoryCopy(&carried::MemoryCopy { destination: guest(Guest::R1), source: guest(Guest::R2), count: guest(Guest::R3) })?;
        emission.emit_Ret(&carried::Ret {})
    }).expect("two counted copies around a floating callee with twelve resident cells");
    let base = crate::file::Region::Floating.slot() as usize;
    for length in [
        0, 127, 128, 129, 255, 256, 257, 383, 384, 385, 4095, 4096, 4097, 4223,
        4224, 4225, 8191, 8192, 8193,
    ] {
        for (source, destination) in [(17, 32771), (32771, 17), (4096, 32832)] {
            let mut linear: Vec<u8> =
                (0..65536).map(|n| (n * 37 + n / 251) as u8).collect();
            let mut expected_linear = linear.clone();
            expected_linear[destination..destination + length]
                .copy_from_slice(&linear[source..source + length]);
            let mut file = vec![
                0xa537_91cd_8123_5678_u64;
                crate::file::register_file_bytes() / 8
            ];
            file[1] = destination as u64;
            file[2] = source as u64;
            file[3] = length as u64;
            file[NativeMachineOptions::default().indirect_dispatch_slot
                as usize] = callee_executable.as_ptr() as usize as u64;
            let mut expected_file = file.clone();
            for (index, value) in values.into_iter().enumerate() {
                expected_file[base + index] = value ^ 0x8000_0000_0000_0000;
                expected_file[base + 16 + index] = value;
            }
            assert_eq!(ran(&caller, &mut file, &mut linear), 0);
            assert_eq!(
                file, expected_file,
                "length={length}, source={source}, destination={destination}"
            );
            assert_eq!(
                linear, expected_linear,
                "length={length}, source={source}, destination={destination}"
            );
        }
    }
}

#[path = "eight_seats_tests.rs"]
mod eight_seats_tests;

#[path = "compare_tests.rs"]
mod compare_tests;
