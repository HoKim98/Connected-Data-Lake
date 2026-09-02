//! Every constant this crate defines.
//!
//! Most of what is here is one register assignment: which host register the
//! guest register file is entered through, which one carries linear memory,
//! which ones a guest register may be held in, and which ones the body
//! shapes use for their cursors and counters. That assignment is a
//! property of the host ABI this crate emits against, not a tuning choice,
//! and it is gathered here so the whole allocation can be read at once rather
//! than reconstructed from the emitter. Each name is re-exported from the
//! module that owns its subject, so the public paths are unchanged.

use ::polyasm_format::syscall;

use crate::scenario::{Named, Scenario};

/// How many numbers one body descriptor carries.
///
/// Three: the byte the record's frames start at, how many bytes they take,
/// and the virtual size its program counters advance over. A caller hands
/// this machine a table of them, so the arity is part of the boundary rather
/// than an implementation detail.
pub const BODY_WORDS: usize = 3;

/// The host register the guest register file is entered through.
///
/// Seven is `rdi`, the first integer argument in the host calling
/// convention, so a compiled body receives the pointer to the guest register
/// file already in place and spends no instruction moving it. Pairing it
/// with [`MEMORY`] in the second argument register is what lets a body be
/// entered by an ordinary host call with no shim in between.
pub const FILE: u8 = 7;

/// The host register a kept frame stands in.
///
/// Five is `rbp`, the frame pointer the host ABI already reserves for this,
/// so a body that keeps a frame is walkable by an ordinary host unwinder and
/// a profiler can attribute its samples. It is callee-saved, which is why it
/// is not in [`HELD`]: a body that keeps a frame pays a prologue for it, and
/// a body that keeps none pays nothing.
pub const FRAME: u8 = 5;

/// The host registers a guest register may be held in.
///
/// Every one is caller-saved, so a body that enters nothing owes its caller
/// nothing and can be emitted with no prologue at all. That is the whole
/// reason the set is this one and not a wider one.
pub const HELD: [u8; 6] = [1, 2, 8, 9, 10, 11];

/// The widest argument or answer list any registered host call names.
///
/// Read from the closed syscall table rather than named again here, so a
/// call the table grows a longer signature for is still served by a fixed
/// array.
pub const HOST_CALL_WIDTH: usize = {
    let mut widest = 0;
    let mut index = 0;
    while index < syscall::DESCRIPTORS.len() {
        let descriptor = syscall::DESCRIPTORS[index];
        if descriptor.params().len() > widest {
            widest = descriptor.params().len();
        }
        if descriptor.returns().len() > widest {
            widest = descriptor.returns().len();
        }
        index += 1;
    }
    widest
};

/// The host register the guest linear memory is entered through.
///
/// Six is `rsi`, the second integer argument in the host calling convention,
/// so the base of guest linear memory arrives alongside [`FILE`] with no
/// setup. Every guest load and store is emitted relative to this register,
/// which is what keeps guest addressing a base-plus-offset form rather than
/// an absolute one.
pub const MEMORY: u8 = 6;

/// Every body this crate writes, in record order.
///
/// The order is the one the executable format requires of a name table:
/// strictly ascending by name, so a record number is the position of its
/// name in that order. Each body is named for the shape it exercises -- a
/// copy of one word, an allocation of one page, a call that yields -- rather
/// than for anything a separate harness measures, because what this crate
/// writes is machine code for a shape and nothing here depends on what is
/// timed elsewhere.
pub const SCENARIOS: &[Named] = &[
    Named {
        name: "allocate-one-cache-line-uninitialized",
        scenario: Scenario::Malloc {
            bytes: 64,
            repeats: 1,
            zeroed: false,
        },
    },
    Named {
        name: "allocate-one-cache-line-uninitialized-in-loop",
        scenario: Scenario::Malloc {
            bytes: 64,
            repeats: 1000,
            zeroed: false,
        },
    },
    Named {
        name: "allocate-one-cache-line-zeroed",
        scenario: Scenario::Malloc {
            bytes: 64,
            repeats: 1,
            zeroed: true,
        },
    },
    Named {
        name: "allocate-one-cache-line-zeroed-in-loop",
        scenario: Scenario::Malloc {
            bytes: 64,
            repeats: 1000,
            zeroed: true,
        },
    },
    Named {
        name: "allocate-one-page-uninitialized",
        scenario: Scenario::Malloc {
            bytes: 4096,
            repeats: 1,
            zeroed: false,
        },
    },
    Named {
        name: "allocate-one-page-uninitialized-in-loop",
        scenario: Scenario::Malloc {
            bytes: 4096,
            repeats: 1000,
            zeroed: false,
        },
    },
    Named {
        name: "allocate-one-page-zeroed",
        scenario: Scenario::Malloc {
            bytes: 4096,
            repeats: 1,
            zeroed: true,
        },
    },
    Named {
        name: "allocate-one-page-zeroed-in-loop",
        scenario: Scenario::Malloc {
            bytes: 4096,
            repeats: 1000,
            zeroed: true,
        },
    },
    Named {
        name: "allocate-one-word-uninitialized",
        scenario: Scenario::Malloc {
            bytes: 8,
            repeats: 1,
            zeroed: false,
        },
    },
    Named {
        name: "allocate-one-word-uninitialized-in-loop",
        scenario: Scenario::Malloc {
            bytes: 8,
            repeats: 1000,
            zeroed: false,
        },
    },
    Named {
        name: "allocate-one-word-zeroed",
        scenario: Scenario::Malloc {
            bytes: 8,
            repeats: 1,
            zeroed: true,
        },
    },
    Named {
        name: "allocate-one-word-zeroed-in-loop",
        scenario: Scenario::Malloc {
            bytes: 8,
            repeats: 1000,
            zeroed: true,
        },
    },
    Named {
        name: "allocate-zero-bytes-uninitialized",
        scenario: Scenario::Malloc {
            bytes: 0,
            repeats: 1,
            zeroed: false,
        },
    },
    Named {
        name: "allocate-zero-bytes-uninitialized-in-loop",
        scenario: Scenario::Malloc {
            bytes: 0,
            repeats: 1000,
            zeroed: false,
        },
    },
    Named {
        name: "allocate-zero-bytes-zeroed",
        scenario: Scenario::Malloc {
            bytes: 0,
            repeats: 1,
            zeroed: true,
        },
    },
    Named {
        name: "allocate-zero-bytes-zeroed-in-loop",
        scenario: Scenario::Malloc {
            bytes: 0,
            repeats: 1000,
            zeroed: true,
        },
    },
    Named {
        name: "constant-return",
        scenario: Scenario::Noop,
    },
    Named {
        name: "copy-one-cache-line",
        scenario: Scenario::Copy {
            bytes: 64,
            repeats: 1,
        },
    },
    Named {
        name: "copy-one-cache-line-in-loop",
        scenario: Scenario::Copy {
            bytes: 64,
            repeats: 1000,
        },
    },
    Named {
        name: "copy-one-page",
        scenario: Scenario::Copy {
            bytes: 4096,
            repeats: 1,
        },
    },
    Named {
        name: "copy-one-page-in-loop",
        scenario: Scenario::Copy {
            bytes: 4096,
            repeats: 1000,
        },
    },
    Named {
        name: "copy-one-word",
        scenario: Scenario::Copy {
            bytes: 8,
            repeats: 1,
        },
    },
    Named {
        name: "copy-one-word-in-loop",
        scenario: Scenario::Copy {
            bytes: 8,
            repeats: 1000,
        },
    },
    Named {
        name: "host-timed-op-call",
        scenario: Scenario::YieldNowByHost,
    },
];

/// The host register a status is answered in, and the only scratch.
///
/// Zero is `rax`, which the host calling convention already designates as
/// the return register, so a body's status needs no move to reach its
/// caller. It doubles as the emitter's one scratch register: reserving
/// exactly one, and the one that is already clobbered by every call, is what
/// leaves [`HELD`] as wide as it is.
pub const SCRATCH: u8 = 0;

/// The host register that is the stack pointer.
///
/// Four is `rsp`. It is named here rather than left implicit because the
/// emitter writes push and pop forms by register number like any other
/// instruction, and a mistaken number here would silently corrupt the host
/// stack instead of failing.
pub const STACK: u8 = 4;

/// The bytes one entry of the flat step table occupies.
///
/// Sixteen is what the entry's fields sum to -- kind, auxiliary opcode, the
/// register operands and one immediate -- and it is a power of two, so the
/// address of step `n` is an index shifted rather than multiplied and no
/// entry straddles a cache line boundary it need not. The table is written
/// into a slice the caller lends, so the writer and every reader have to
/// agree on this stride exactly; naming it once is what makes that
/// agreement structural.
pub const STEP_BYTES: usize = 16;

/// The guest register a counted loop keeps its trip count in.
///
/// It is guest register zero because that is also the register a record
/// answers in: a scenario that counts down to zero leaves its answer where
/// the ABI already expects to find it, so the loop needs no closing move.
pub(crate) const COUNTER: u8 = 0;

/// The guest register a scenario's writing cursor lives in.
///
/// The last of the seven registers the body shapes claim, paired with
/// [`SOURCE`] one below it so a copy reads its two cursors from adjacent
/// numbers. The scenarios take registers 0 through 6 and no more, which
/// keeps every body inside the smallest register file any machine here
/// declares.
pub(crate) const DESTINATION: u8 = 6;

/// The guest register an inner loop compares its byte offset against.
///
/// The byte length of the region being walked, held opposite [`OFFSET`]
/// exactly as [`LIMIT`] is held opposite [`COUNTER`]. Keeping the bound in a
/// register rather than re-materialising it each turn is what makes the
/// inner loop a compare and a branch and nothing else.
pub(crate) const EXTENT: u8 = 3;

/// How a comparison answers when it does not hold.
///
/// Zero. Every comparison this machine executes answers into a guest
/// register, and a branch reads the same register back, so the two ends of
/// that agreement are spelled once here rather than at each end.
pub(crate) const FALSE: u64 = 0;

/// The fewest registers a cache can hold and still spell every step.
///
/// A step that reads two registers and writes a third needs three at once:
/// evicting either operand to make room for the destination would spill the
/// value the step was about to read. A machine that answers fewer than this
/// in its capabilities is held to three anyway, because the alternative is
/// refusing every three-operand step -- which is to say almost every step.
/// This is a consequence of what a step is, not a limit chosen here.
pub(crate) const FLOOR: usize = 3;

/// The guest register a counted loop compares its trip count against.
///
/// The repeat count the scenario was built with, held next to [`COUNTER`] so
/// the loop's compare reads two adjacent registers. It is a register rather
/// than an immediate because the same emitted body serves every repeat count
/// the scenario table names.
pub(crate) const LIMIT: u8 = 1;

/// The bytes one byte-wide guest access touches.
///
/// One. PolyASM spells a byte load and a byte store as their own opcodes, so
/// the width is fixed by the instruction rather than read off an operand.
pub(crate) const NARROW_ACCESS_BYTES: usize = 1;

/// The guest register an inner loop keeps its byte offset in.
///
/// The distance walked into the region so far, in bytes rather than in
/// elements, so the cursor arithmetic is an addition and the bound check
/// against [`EXTENT`] is a comparison of two byte counts with no scaling in
/// between.
pub(crate) const OFFSET: u8 = 2;

/// The guest register a record answers through.
///
/// Zero, the first of the calling convention's registers: a record that
/// returns leaves its answer there and this machine reads it from there, so a
/// return is a read of one named register rather than of an arbitrary one.
pub(crate) const RETURNED: u8 = 0;

/// The guest register a scenario's reading cursor lives in.
///
/// Held one below [`DESTINATION`] so a copy's two cursors are adjacent
/// register numbers, which keeps the emitted body's register operands
/// readable when the encoding is being checked by hand.
pub(crate) const SOURCE: u8 = 5;

/// The widest register list one decoded instruction names.
///
/// Three, which is the widest operand layout PolyASM spells: a destination
/// and two sources. Every instruction this machine executes is read into a
/// list of this width, so a layout naming a fourth register fails to decode
/// rather than being silently truncated.
pub(crate) const STEP_REGISTERS: usize = 3;

/// How a comparison answers when it holds.
///
/// One, and not "any nonzero": a comparison this machine executes writes
/// exactly this value, so a guest reading the register back sees one of two
/// values rather than one of `2^64`.
pub(crate) const TRUE: u64 = 1;

/// The guest register one copied or stored word passes through.
///
/// A copy loads into this register and stores out of it, so it is the single
/// point where the moved bytes are live. Naming it once keeps the load and
/// the store of a copy from having to agree by coincidence.
pub(crate) const VALUE: u8 = 4;
