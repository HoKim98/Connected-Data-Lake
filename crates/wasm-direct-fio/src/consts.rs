//! Every constant this crate defines.

use core::mem;

use crate::WasmDirectOptions;

/// The deepest queue a job may ask for.
pub(crate) const MAX_IODEPTH: u16 = (u16::MAX >> 1).next_power_of_two();

/// Where the namespace field stands inside the option block `fio` fills.
///
/// `fio` reads an option's destination as a displacement from the block's own
/// start and carries it in four bytes, while the language answers a
/// displacement as a `usize`. The narrowing answers rather than truncating,
/// and it answers here, in a constant, so an option block past four bytes
/// stops this crate from building and `fio` reads every option where it
/// stands.
pub(crate) const NSID_DISPLACEMENT: u32 =
    match u32::try_from(mem::offset_of!(WasmDirectOptions, nsid)) {
        Ok(displacement) => displacement,
        Err(_) => panic!(
            "the option block outgrew the displacement `fio` reads it by"
        ),
    };
