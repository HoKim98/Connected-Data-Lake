//! Validation of the packet storage lent by an execution environment.
//!
//! This checks the context contract independently of any instruction. Packet
//! instructions choose their own origin, signed offset, width and byte order
//! in the execution loop; this module performs no packet read.

use ::polytime_core::{Result, packet::Context};
use ::wasm_direct_core::error::{bail, error};

pub(crate) mod provenance;

/// Refuses inconsistent storage before an instruction uses its addresses.
pub(crate) fn validate(context: Context<'_>) -> Result<()> {
    let initial_end =
        u64::try_from(context.storage.bytes.len()).map_err(|_| {
            error!(
                InvalidInput,
                "a packet allocation exceeds its address space"
            )
        })?;
    if context
        .storage
        .address
        .value
        .checked_add(initial_end)
        .is_none()
    {
        bail!(InvalidInput, "the packet allocation address overflows")
    }
    if context.data_start.bytes > initial_end {
        bail!(
            InvalidInput,
            "the packet data origin exceeds its contiguous window"
        )
    }
    for (index, fragment) in context.fragments.iter().enumerate() {
        let length =
            u64::try_from(fragment.storage.bytes.len()).map_err(|_| {
                error!(
                    InvalidInput,
                    "a packet fragment exceeds its address space"
                )
            })?;
        let end =
            fragment.offset.bytes.checked_add(length).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "a packet fragment logical range overflows"
                )
            })?;
        if fragment.storage.address.value.checked_add(length).is_none() {
            bail!(
                InvalidInput,
                "a packet fragment allocation address overflows"
            )
        }
        if length != 0 && fragment.offset.bytes < initial_end {
            bail!(
                InvalidInput,
                "a packet fragment overlaps the initial allocation"
            )
        }
        for preceding in &context.fragments[..index] {
            let preceding_length = u64::try_from(preceding.storage.bytes.len())
                .map_err(|_| {
                    error!(
                        InvalidInput,
                        "a packet fragment exceeds its address space"
                    )
                })?;
            let preceding_end = preceding
                .offset
                .bytes
                .checked_add(preceding_length)
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "a packet fragment logical range overflows"
                    )
                })?;
            if length != 0
                && preceding_length != 0
                && fragment.offset.bytes < preceding_end
                && preceding.offset.bytes < end
            {
                bail!(InvalidInput, "packet fragments overlap")
            }
        }
    }
    for origin in [Some(context.network_start), context.mac_start]
        .into_iter()
        .flatten()
    {
        if origin.bytes <= initial_end {
            continue;
        }
        if !context.fragments.iter().any(|fragment| {
            origin
                .bytes
                .checked_sub(fragment.offset.bytes)
                .and_then(|offset| usize::try_from(offset).ok())
                .is_some_and(|offset| offset <= fragment.storage.bytes.len())
        }) {
            bail!(
                InvalidInput,
                "a packet header origin is outside its storage"
            )
        }
    }
    Ok(())
}
