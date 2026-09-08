//! Packet storage supplied independently of the userspace BPF linear memory.
//!
//! This checks the context contract independently of any instruction. Packet
//! instructions choose their own origin, signed offset, width and byte order
//! in the execution loop; this module performs no packet read.

use ::polytime_core::{Result, packet::Context};
use ::wasm_direct_core::error::{bail, error};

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

/// The borrowed packet contexts available for one or more invocations.
pub struct Packets<'a> {
    /// Context tokens and their separately allocated packet storage.
    pub contexts: &'a [Context<'a>],
}

/// An instruction envelope for the existing twenty PolyASM packet tags.
///
/// The offset halfword contains the exact PolyASM opcode tag. The register
/// byte contains answer and context; the immediate contains an absolute
/// displacement or an indirect register name. This userspace encoding is
/// intentionally outside the Linux eBPF vocabulary and is never a helper.
pub(crate) const NATIVE_PACKET: u8 = 0xf8;

/// Dedicated userspace `PacketDataRange` word, outside Linux's LD vocabulary.
/// The register byte names answer/start; the offset is `0x1500 | end` and the
/// immediate contains the exact unsigned u32 prefix. The marker rejects raw
/// Linux opcode sweeps and malformed words instead of inferring an extension.
pub(crate) const NATIVE_PACKET_RANGE: u8 = 0xe8;
pub(crate) const PACKET_RANGE_MARKER: i16 = 0x1500;

/// Raw Linux offset normalization occurs at the adopted instruction boundary.
pub(crate) struct LinuxPosition<'a> {
    pub context: Context<'a>,
    pub offset: i32,
}

/// Resolves Linux's signed 32-bit skb-relative operand into packet storage.
///
/// The native PolyASM instructions already name their origin individually;
/// this conversion applies exclusively to raw Linux ABS/IND instruction words.
pub(crate) fn linux_position(position: LinuxPosition<'_>) -> Option<u64> {
    let LinuxPosition { context, offset } = position;
    match offset {
        0.. => context.data_start.bytes.checked_add(offset as u64),
        -0x10_0000..=-1 => context
            .network_start
            .bytes
            .checked_add((offset + 0x10_0000) as u64),
        -0x20_0000..=-0x10_0001 => context.mac_start.and_then(|origin| {
            origin.bytes.checked_add((offset + 0x20_0000) as u64)
        }),
        _ => None,
    }
}
