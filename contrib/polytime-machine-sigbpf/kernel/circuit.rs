// SPDX-License-Identifier: GPL-2.0-or-later
//! Signal circuit admission against a retained Linux program descriptor.

use crate::{program_outcome, types, Program};
use kernel::{
    alloc::{flags::GFP_KERNEL_ACCOUNT, KVVec},
    bindings,
    prelude::*,
    uaccess::{UserPtr, UserSlice},
};

fn word(bytes: &[u8]) -> Result<u32> {
    Ok(u32::from_ne_bytes(bytes.try_into().map_err(|_| EINVAL)?))
}

fn address(bytes: &[u8]) -> Result<usize> {
    usize::try_from(u64::from_ne_bytes(bytes.try_into().map_err(|_| EINVAL)?))
        .map_err(|_| EINVAL)
}

fn copy(address: usize, length: usize) -> Result<KVVec<u8>> {
    let mut bytes = KVVec::new();
    bytes.resize(length, 0, GFP_KERNEL_ACCOUNT)?;
    if length != 0 {
        address.checked_add(length - 1).ok_or(EFAULT)?;
        UserSlice::new(UserPtr::from_addr(address), length)
            .reader()
            .read_slice(&mut bytes)?;
    }
    Ok(bytes)
}

pub(crate) fn admit(argument: usize) -> Result<isize> {
    let (mut reader, mut writer) = UserSlice::new(
        UserPtr::from_addr(argument),
        types::CIRCUIT_REQUEST_BYTES,
    )
    .reader_writer();
    let mut request = [0u8; types::CIRCUIT_REQUEST_BYTES];
    reader.read_slice(&mut request)?;
    let descriptor = word(&request[..4])?;
    let gate_count = word(&request[4..8])? as usize;
    let rule_count = word(&request[8..12])? as usize;
    if word(&request[12..16])? != 0
        || gate_count > types::MAX_CIRCUIT_GATES
        || !(1..=types::MAX_RULES).contains(&rule_count)
    {
        return Err(EINVAL);
    }
    // SAFETY: The BPF API acquires a reference from this task's fd table.
    // Program releases that reference after admission and the result copy.
    let program = Program(kernel::error::from_err_ptr(unsafe {
        bindings::bpf_prog_get_type_dev(
            descriptor,
            bindings::bpf_prog_type_BPF_PROG_TYPE_STRUCT_OPS,
            false,
        )
    })?);
    // Each user extent is copied exactly once. All decisions below consume
    // these owned snapshots, including the output wires in the request.
    let gate_bytes = copy(address(&request[16..24])?, gate_count * 12)?;
    let rule_bytes = copy(
        address(&request[24..32])?,
        rule_count * types::Rule::ENCODED_BYTES,
    )?;
    let mut gates = KVVec::with_capacity(gate_count, GFP_KERNEL_ACCOUNT)?;
    for bytes in gate_bytes.chunks_exact(12) {
        gates.push(
            types::Gate {
                condition: u32::from_le_bytes(
                    bytes[..4].try_into().map_err(|_| EINVAL)?,
                ),
                when_clear: u32::from_le_bytes(
                    bytes[4..8].try_into().map_err(|_| EINVAL)?,
                ),
                when_set: u32::from_le_bytes(
                    bytes[8..12].try_into().map_err(|_| EINVAL)?,
                ),
            },
            GFP_KERNEL_ACCOUNT,
        )?;
    }
    drop(gate_bytes);
    let mut rules = KVVec::with_capacity(rule_count, GFP_KERNEL_ACCOUNT)?;
    for bytes in rule_bytes.chunks_exact(types::Rule::ENCODED_BYTES) {
        rules.push(
            types::Rule::from_le_bytes(bytes).ok_or(EINVAL)?,
            GFP_KERNEL_ACCOUNT,
        )?;
    }
    drop(rule_bytes);
    let mut outputs = [0u32; 64];
    for (wire, bytes) in
        outputs.iter_mut().zip(request[32..288].chunks_exact(4))
    {
        *wire = word(bytes)?;
    }
    // SAFETY: Program owns the immutable image and its finalized callees;
    // the circuit and rules are exclusively owned kernel copies.
    let outcome = unsafe {
        program_outcome(program.0, &rules, Some((&gates, &outputs)))?
    };
    for (value, bytes) in [
        outcome.status,
        outcome.instruction,
        outcome.rule,
        outcome.nodes,
        outcome.paths,
        outcome.steps,
    ]
    .into_iter()
    .zip(request[288..312].chunks_exact_mut(4))
    {
        bytes.copy_from_slice(&value.to_ne_bytes());
    }
    for (value, bytes) in outcome
        .arguments
        .iter()
        .copied()
        .zip(request[312..352].chunks_exact_mut(8))
    {
        bytes.copy_from_slice(&value.to_ne_bytes());
    }
    request[352..360].copy_from_slice(&outcome.output.to_ne_bytes());
    writer.write_slice(&request)?;
    Ok(0)
}
