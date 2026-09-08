//! The address declared by one offset access, before a memory window is lent.

use ::polyasm_format::access::{Access, AddressFamily};
use ::polytime_core::Result;
use ::wasm_direct_core::error::{bail, error};

pub(crate) struct Offset {
    pub(crate) access: Access,
    pub(crate) base: u64,
    pub(crate) displacement: i64,
}

pub(crate) struct Resolved {
    pub(crate) base: u64,
    pub(crate) address: u64,
}

impl Offset {
    /// Narrow the base before adding the signed displacement. The addition
    /// stays wide, as the native addressing mode does; it must not wrap into
    /// an unrelated low allocation. The environment owns the final window.
    #[inline]
    pub(crate) fn resolve(self) -> Result<Resolved> {
        let base = match self.access.address_bytes {
            4 => self.base & u64::from(u32::MAX),
            8 => self.base,
            _ => bail!(
                InvalidData,
                "an access declares an invalid address width"
            ),
        };
        match self.access.family {
            AddressFamily::Offset => {}
            AddressFamily::Zero => {
                if base == 0 {
                    bail!(InvalidInput, "a null-checked access has a null base")
                }
            }
            AddressFamily::Guarded | AddressFamily::Indexed => {
                bail!(
                    InvalidData,
                    "an offset address lacks the declared operands"
                )
            }
        }
        let address =
            base.checked_add_signed(self.displacement).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "a memory address overflows its address space"
                )
            })?;
        address
            .checked_add(u64::from(self.access.width.bytes()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "a memory extent overflows its address space"
                )
            })?;
        Ok(Resolved { base, address })
    }
}
