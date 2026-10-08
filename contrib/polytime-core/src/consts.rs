//! Every constant this crate defines.
//!
//! Isolated here so that a value the whole pipeline agrees on has one
//! declaration and one place to read why it holds. Each is re-exported from
//! the module that owns its subject, so no public path changes by living
//! here.

//! The constants below `DEFAULT_MACHINE` came from `polytime-portable`'s own
//! `consts.rs` with the linker and the decoder they serve. They are the wire
//! format's numbers and the guest address space's, so they keep the values
//! and the reasons they are given there.

use ::polyasm_format::syscall::PointerWidth;

/// How many bucket entries the index carries past the highest counter's own.
///
/// Two: one for the bucket the last instruction sits in, and one past it so a
/// lookup for a counter above every instruction finds an end rather than
/// running off the table.
pub const BUCKETS_PAST_THE_LAST: usize = 2;

/// Program counter bits one bucket of [`Program::buckets`] covers.
///
/// A PolyASM instruction occupies a handful of bytes, so a bucket this wide
/// holds a few instructions: the index answers where to start reading and the
/// flat vector answers the rest by walking forward over adjacent memory.
pub const BUCKET_SHIFT: u32 = 6;

/// The machine index every caller offers first, and the one a placement
/// answers when it declines to move a record.
///
/// Zero, because the machine set is a slice and the first element is the one a
/// caller can always supply: the target it is going to build for anyway. A
/// caller must make that machine accept every record, which is what lets
/// [`crate::placement::Placement::machine_for`] be total, a record no
/// accelerator will take is not a failed compilation, only one that stayed
/// home.
pub const DEFAULT_MACHINE: u16 = 0;

/// Fields the guest-work layout descriptor block carries.
///
/// Six: three layouts (the future, its parameters and its result), a size and
/// an alignment each. The count belongs to the descriptor and never to a
/// target, so it stands alone while the field width follows the guest.
pub const GUEST_LAYOUT_FIELDS: usize = 6;

/// The bytes one field of the guest-work layout descriptor block occupies.
///
/// One guest pointer, whichever width the guest addresses memory at. A block
/// written at one width and read at another hands the host every second half
/// of the guest's words, which passes the size of one field off as the
/// alignment of the next and leaves an alignment of zero where the guest
/// wrote a whole number.
///
/// How wide a guest address is, is the format's fact and not this crate's, so
/// [`PointerWidth::bytes`] answers it and this names what the block does with
/// the answer. It matched the two variants itself until that call existed,
/// and so did the x86-64 host stub a few lines from where it calls this.
pub const fn guest_layout_field_bytes(width: PointerWidth) -> usize {
    width.bytes()
}

/// The alignment the guest-work layout descriptor block is allocated at.
///
/// One field, because the block is a run of them. It is named apart from
/// [`guest_layout_bytes`] because the two are handed to the guest's own
/// allocator as separate arguments (`heap_alloc` takes a size and an
/// alignment), and the ABI that pairing has to match is verified in
/// [`crate::portable::link`].
pub const fn guest_layout_align(width: PointerWidth) -> usize {
    self::guest_layout_field_bytes(width)
}

/// The bytes the guest-work layout descriptor block occupies.
///
/// A guest reports three `Layout`s (its future, its parameters and its return)
/// as [`GUEST_LAYOUT_FIELDS`] words, a size and an alignment each. It is a
/// product of the count and the width so the block stays sized by the fields
/// it holds, and never by a number a reader has to trust.
///
/// Both the compiled lane and the switch loop allocate this block through the
/// guest's own `heap_alloc` and read it back, so the two have to agree on its
/// size exactly; that is why it lives in the crate they both depend on rather
/// than in either of them.
pub const fn guest_layout_bytes(width: PointerWidth) -> usize {
    self::GUEST_LAYOUT_FIELDS * self::guest_layout_field_bytes(width)
}

/// The byte a linked image's data region begins every object with.
///
/// Zero, because a `.bss`-like object holds zero before anything writes it
/// and a placed object is copied over this. It is the value the region
/// truthfully holds and not a stand-in for one that is unknown.
pub const NULL_BYTE: u8 = 0;

/// The bytes reserved at guest address zero so that no object can be placed
/// there.
///
/// Placement starts one byte in, above zero, which is what keeps a null
/// guest pointer distinguishable from a pointer to the first data object. One
/// byte is enough because the next object's own alignment moves it further
/// anyway; reserving more would only waste address space.
pub const NULL_DATA_BYTES: u32 = 1;

pub(crate) mod elementary {
    use ::polyasm_format::executable::Opcode;

    /// Every elementary row, in registry order.
    pub const ROWS: [Opcode; 23] = [
        Opcode::Fexp64,
        Opcode::Flog32,
        Opcode::Flog64,
        Opcode::Fsin32,
        Opcode::Fsin64,
        Opcode::Fcos32,
        Opcode::Fcos64,
        Opcode::Ftanh32,
        Opcode::Ftanh64,
        Opcode::Ferf32,
        Opcode::Ferf64,
        Opcode::Fround32,
        Opcode::Fround64,
        Opcode::Fpow32,
        Opcode::Fpow64,
        Opcode::F32FromF16,
        Opcode::F16FromF32,
        Opcode::F32FromBf16,
        Opcode::Bf16FromF32,
        Opcode::F32FromF8E4m3,
        Opcode::F8E4m3FromF32,
        Opcode::F32FromF8E5m2,
        Opcode::F8E5m2FromF32,
    ];
}
