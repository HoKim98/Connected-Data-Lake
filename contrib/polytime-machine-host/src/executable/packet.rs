//! A standalone process owns packet storage separately from linear memory.

use alloc::vec::Vec;
use polyasm_format::register::Register;
use polytime_core::{Result, packet::Context};
use wasm_direct_core::error::{bail, error};

/// Packet context and scalar arguments bound into one standalone executable.
pub struct Input<'a> {
    /// The independently borrowed packet and its typed origins.
    pub context: Context<'a>,
    /// Initial scalar arguments; R0 is reserved for the context token.
    pub registers: &'a [(Register, u64)],
}

/// A distinct read-only segment, outside the process's guest linear memory.
pub(crate) const ADDRESS: u64 = 0x0000_0002_0000_0000;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Bound {
    pub(crate) token: u64,
    pub(crate) data_start: u64,
    pub(crate) length: u64,
}

pub(crate) struct Owned {
    pub(crate) bound: Bound,
    pub(crate) bytes: Vec<u8>,
    pub(crate) registers: Vec<(Register, u64)>,
}

impl Owned {
    pub(crate) fn new(input: Input<'_>) -> Result<Self> {
        let Input { context, registers } = input;
        if !context.fragments.is_empty() {
            bail!(
                Unsupported,
                "standalone packet fragments need a fragment ABI"
            )
        }
        let length =
            u64::try_from(context.storage.bytes.len()).map_err(|_| {
                error!(
                    InvalidInput,
                    "packet allocation exceeds its address space"
                )
            })?;
        if context.storage.address.value.checked_add(length).is_none()
            || ADDRESS.checked_add(length).is_none()
        {
            bail!(InvalidInput, "packet allocation address overflows")
        }
        for origin in [
            Some(context.data_start),
            Some(context.network_start),
            context.mac_start,
        ]
        .into_iter()
        .flatten()
        {
            if origin.bytes > length {
                bail!(InvalidInput, "packet origin exceeds its storage")
            }
        }
        for (index, (register, _)) in registers.iter().enumerate() {
            if matches!(register, Register::R0 | Register::R30) {
                bail!(
                    InvalidInput,
                    "packet arguments cannot replace context or stack"
                )
            }
            if registers[..index]
                .iter()
                .any(|(prior, _)| prior == register)
            {
                bail!(
                    InvalidInput,
                    "a packet argument register is specified twice"
                )
            }
        }
        Ok(Self {
            bound: Bound {
                token: context.address.value,
                data_start: context.data_start.bytes,
                length,
            },
            bytes: context.storage.bytes.to_vec(),
            registers: registers.to_vec(),
        })
    }
}
