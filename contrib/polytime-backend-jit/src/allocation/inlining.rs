//! Bounded expansion of integer callees whose results exceed the Linux ABI.

use super::*;
use ::polyasm_format::access::{AddressFamily, Value, access};

pub(super) struct Appending<'a> {
    pub output: &'a mut Rewritten,
    pub placement: &'a mut Placement,
    pub expanded: Rewritten,
}

/// Each invocation gets distinct private identities and local branch targets.
pub(super) fn append(named: Appending<'_>) -> Result<()> {
    let Appending {
        output,
        placement,
        expanded,
    } = named;
    let offset = u32::try_from(output.steps.len())
        .map_err(|_| error!(OutOfMemory, "expanded call exceeds its index"))?;
    let mut slots = alloc::collections::BTreeMap::new();
    for call in expanded.calls {
        output.calls.push(LocalCall {
            position: usize::try_from(offset).map_err(|_| {
                error!(OutOfMemory, "expanded call exceeds the host")
            })? + call.position,
            record: call.record,
        });
    }
    for mut step in expanded.steps {
        if matches!(step.opcode, Opcode::XSpill64 | Opcode::XRestore64) {
            let original = u16::try_from(step.aux).map_err(|_| {
                error!(
                    InvalidData,
                    "expanded private slot exceeds its identity"
                )
            })?;
            let slot = if let Some(slot) = slots.get(&original) {
                *slot
            } else {
                let slot = take_slot(&mut placement.occupied_slots)?;
                slots.insert(original, slot);
                slot
            };
            step.aux = u32::from(slot.index);
        }
        if step.opcode == Opcode::Jump
            || polyasm_format::transfer::branches(step.opcode)
        {
            step.target = Some(
                step.target
                    .ok_or_else(|| {
                        error!(
                            InvalidData,
                            "expanded branch has no destination"
                        )
                    })?
                    .checked_add(offset)
                    .ok_or_else(|| {
                        error!(OutOfMemory, "expanded branch exceeds its index")
                    })?,
            );
        }
        super::append(super::Appending {
            output,
            step,
            table: &[],
            mask: 0,
        });
    }
    Ok(())
}

pub(super) fn rewrite(named: Rewriting<'_>) -> Result<Rewritten> {
    let steps = named.source.window(named.body);
    if named.inline_depth > 8 || steps.len() > 128 {
        bail!(
            Unsupported,
            "multi-result call expansion exceeds its depth or body limit"
        )
    }
    let mut frames = 0_u32;
    for step in steps {
        if step.regs.contains(&Some(STACK_POINTER)) {
            bail!(
                Unsupported,
                "an expanded callee cannot observe its native frame"
            )
        }
        match step.opcode {
            Opcode::PushFrame => frames += 1,
            Opcode::PopFrame => {
                frames = frames.checked_sub(1).ok_or_else(|| {
                    error!(
                        InvalidData,
                        "an expanded callee pops an absent frame"
                    )
                })?;
            }
            Opcode::Nop
            | Opcode::Ret
            | Opcode::Xmov
            | Opcode::Xzero
            | Opcode::Xone
            | Opcode::Xconst32
            | Opcode::Xconst64
            | Opcode::Xadd64
            | Opcode::Xsub64
            | Opcode::Xmadd64
            | Opcode::Xult64
            | Opcode::XSelect32
            | Opcode::XSelect64
            | Opcode::PacketDataStart
            | Opcode::PacketDataEnd
            | Opcode::DataAddress
            | Opcode::Xpcadd
            | Opcode::Jump
            | Opcode::BrIfXeq64I8
            | Opcode::BrIfXult64
            | Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4
            | ::polyasm_format::operator_rows!() => {}
            // These rows observe only the supplied guest address. Expansion
            // preserves the opcode, address width, byte order and operands;
            // native address-domain admission still belongs to the emitter.
            opcode
                if access(opcode).is_some_and(|access| {
                    matches!(access.family, AddressFamily::Offset)
                        && matches!(access.value, Value::Integer { .. })
                }) => {}
            opcode => bail!(
                Unsupported,
                "multi-result record {} requires a memory return ABI for {opcode:?}",
                named.body.record
            ),
        }
    }
    if frames != 0 || steps.last().is_none_or(|step| step.opcode != Opcode::Ret)
    {
        bail!(
            InvalidData,
            "an expanded callee has no balanced returning body"
        )
    }
    let mut rewritten = super::rewrite(named)?;
    if rewritten.steps.len() > 1024 {
        bail!(
            Unsupported,
            "multi-result call expansion exceeds its instruction limit"
        )
    }
    let end = u32::try_from(rewritten.steps.len()).map_err(|_| {
        error!(OutOfMemory, "expanded return target exceeds its index")
    })?;
    for step in &mut rewritten.steps {
        match step.opcode {
            Opcode::Ret => {
                step.opcode = Opcode::Jump;
                step.target = Some(end);
            }
            Opcode::PushFrame | Opcode::PopFrame => {
                step.opcode = Opcode::Nop;
                step.target = None;
            }
            _ => {}
        }
    }
    Ok(rewritten)
}
