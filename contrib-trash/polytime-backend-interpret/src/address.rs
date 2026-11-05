//! Effective addresses resolved before a memory window is lent.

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

pub(crate) struct Indexed {
    pub(crate) access: Access,
    pub(crate) base: u64,
    pub(crate) index: u64,
    pub(crate) scale: u32,
    pub(crate) displacement: i64,
}

impl Indexed {
    /// Indexed rows narrow both operands before scaling, then form the
    /// effective address at host width. An overflow lands outside every low
    /// window.
    pub(crate) fn resolve(self) -> Result<Resolved> {
        let mask = match self.access.address_bytes {
            4 => u64::from(u32::MAX),
            8 => u64::MAX,
            _ => bail!(
                InvalidData,
                "an indexed access declares an invalid address width"
            ),
        };
        let base = self.base & mask;
        let index = self.index & mask;
        let address = 1_u64
            .checked_shl(self.scale)
            .and_then(|scale| index.checked_mul(scale))
            .and_then(|offset| base.checked_add(offset))
            .and_then(|address| address.checked_add_signed(self.displacement))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "an indexed memory address overflows its address space"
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

impl Offset {
    /// Narrow the base before adding the signed displacement. The addition
    /// stays wide, as the native addressing mode does, so it stays clear of
    /// every unrelated low allocation. The environment owns the final window.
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
