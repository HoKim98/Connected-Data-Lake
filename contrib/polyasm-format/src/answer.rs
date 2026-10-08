//! How many registers one record's answer occupies.
//!
//! `Ret` names no register. [`crate::executable::Opcode::Ret`] carries the
//! `None` operand schema and an empty bank list, so a machine reading
//! the step alone learns that the body ends and nothing else. The `Call1`
//! through `Call4` rows beside it name their operands, one register each, so
//! the silence at `Ret` is not the registry's way of saying "no register
//! matters here" — it is the one end of a call the registry never wrote down.
//!
//! # What the silence cost
//!
//! A machine reaching a return has to decide which of the guest's registers
//! still have to reach the file the caller reads. Knowing nothing, it writes
//! back everything it holds. `polytime-machine-host` surrenders and spills
//! every held register at a return, and its own header says every host
//! register a guest register is held in is caller-saved, so those stores buy
//! nothing that the caller's own convention did not already promise — except
//! for the registers the answer actually lives in, which are the ones nothing
//! could name. A `drop_glue` that answers nothing at all pays for three
//! scratch slots on the way out.
//!
//! The count exists in the image already. Every
//! [`crate::executable::Function`] carries its declared
//! [`crate::executable::Function::returns`], the encoder writes them and the
//! decoder reads them back; what no part of this format did was say how many
//! *registers* those declarations occupy, so the number stopped at the image
//! boundary and never reached a machine.
//!
//! # Why this and not a `Ret1`
//!
//! A `Ret1` naming the answer register would be a second statement of what
//! `returns` already says, and the two would be free to disagree: an image
//! whose function declares one return and whose body ends in a bare `Ret`
//! would be well formed under both readings and mean two things. The
//! declaration is the one place the answer is written, and this says what it
//! is worth in registers.
//!
//! # What is absent and what is zero
//!
//! [`answered`] answers `Some(0)` for a record that returns nothing, which is
//! a count and not an absence: a machine reading it knows no register carries
//! an answer out of that body. It answers `None` where a declaration names
//! something this format states no register count for, which is an absence: a
//! machine reading it keeps every register it holds.

use crate::{
    executable::{AbiParam, Purpose},
    width::Width,
};

/// How many bytes one whole register of either scalar bank holds.
///
/// Read off [`Width::Whole`], which is the format's own statement that a
/// whole row is the whole register, rather than written here as a number. A
/// register file that changed width would change that one and this with it.
#[inline]
pub const fn register_bytes() -> u32 {
    Width::Whole.bits() / u8::BITS
}

/// How many registers one declared value occupies, absent where this format
/// states no count for it.
///
/// Only [`Purpose::Normal`] answers. The other three purposes are the ones a
/// *parameter* carries — a struct passed or returned through memory the
/// caller named, and the machine context a convention hands along — and a
/// return list naming one of them is a declaration this format leaves
/// uncounted, so it answers absent and a machine reading it keeps every
/// register.
#[inline]
pub fn declared(param: AbiParam) -> Option<u32> {
    let Purpose::Normal = param.purpose else {
        return None;
    };
    self::occupied(param.ty.bytes())
}

/// How many whole registers a value of `bytes` bytes occupies, absent where
/// the count does not fit the numbering.
///
/// The rounding is the one every calling convention uses: a value narrower
/// than a register occupies the whole of one, and a value wider occupies as
/// many as it spans.
///
/// Written apart from [`declared`] because a declaration is not the only
/// thing that asks. A frontend holding its own type shapes rather than an
/// [`AbiParam`] — a C lowering that knows a `short` from a `struct` and has
/// never built an ABI list — answers the same question about the same
/// register file, and two roundings that could disagree would be two
/// statements of one width.
#[inline]
pub fn occupied(bytes: u32) -> Option<u32> {
    let word = self::register_bytes();
    let taken = bytes.checked_add(word.checked_sub(1)?)?;
    taken.checked_div(word)
}

/// How many registers one record's whole declared answer occupies, absent
/// where any part of it is a declaration this format states no count for.
///
/// A record that returns nothing answers `Some(0)`, and that is the case this
/// exists for: a body whose answer occupies no register writes nothing back
/// on its way out, and a machine reads here which bodies those are.
pub fn answered(returns: &[AbiParam]) -> Option<u32> {
    let mut total = 0_u32;
    for param in returns {
        total = total.checked_add(self::declared(*param)?)?;
    }
    Some(total)
}
