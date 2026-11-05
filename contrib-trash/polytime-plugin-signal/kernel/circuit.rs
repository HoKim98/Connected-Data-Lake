// SPDX-License-Identifier: GPL-2.0-or-later
//! Signal circuit admission against a retained Linux program descriptor.

use super::{program_comparison, program_encoded, program_outcome, signal, types, Program};
use kernel::{
    alloc::{flags::GFP_KERNEL_ACCOUNT, KVVec},
    bindings,
    prelude::*,
    uaccess::{UserPtr, UserSlice},
};

pub(crate) const GENERATE_IOCTL: u32 = 0xc0605304;
pub(crate) const RESTRICT_IOCTL: u32 = 0xc0605305;

pub(crate) fn restrict(argument: usize) -> Result<isize> {
    let (mut reader, mut writer) =
        UserSlice::new(UserPtr::from_addr(argument), 96).reader_writer();
    let mut request = [0u8; 96];
    reader.read_slice(&mut request)?;
    if request[8..16].iter().any(|&byte| byte != 0) { return Err(EINVAL); }
    let acquire = |fd| -> Result<Program> {
        // SAFETY: Each lookup acquires its own immutable loaded-program owner.
        Ok(Program(kernel::error::from_err_ptr(unsafe {
            bindings::bpf_prog_get_type_dev(fd,
                bindings::bpf_prog_type_BPF_PROG_TYPE_STRUCT_OPS, false)
        })?))
    };
    let old = acquire(word(&request[..4])?)?;
    let new = acquire(word(&request[4..8])?)?;
    let rules = [types::Rule { projection_count: 1, ..types::Rule::default() }];
    // SAFETY: Both program references live until the response is copied.
    let (mut outcome, encoded) = unsafe { program_encoded(old.0, &rules)? };
    if outcome.status == 0 {
        let bytes = encoded.ok_or(EINVAL)?;
        let mut outputs = [0u32; 64];
        for (output, bytes) in outputs.iter_mut().zip(bytes[4..260].chunks_exact(4)) {
            *output = u32::from_le_bytes(bytes.try_into().map_err(|_| EINVAL)?);
        }
        let mut gates = KVVec::with_capacity((bytes.len() - 260) / 12, GFP_KERNEL_ACCOUNT)?;
        for bytes in bytes[260..].chunks_exact(12) {
            gates.push(types::Gate {
                condition: u32::from_le_bytes(bytes[..4].try_into().map_err(|_| EINVAL)?),
                when_clear: u32::from_le_bytes(bytes[4..8].try_into().map_err(|_| EINVAL)?),
                when_set: u32::from_le_bytes(bytes[8..12].try_into().map_err(|_| EINVAL)?),
            }, GFP_KERNEL_ACCOUNT)?;
        }
        // SAFETY: The candidate image and internally derived preceding graph
        // have independent owners throughout complete-input comparison.
        outcome = unsafe { program_comparison(new.0, &rules, Some((&gates, &outputs)), true)? };
    }
    for (value, bytes) in [outcome.status, outcome.instruction, outcome.rule,
        outcome.nodes, outcome.paths, outcome.steps].into_iter()
        .zip(request[16..40].chunks_exact_mut(4)) {
        bytes.copy_from_slice(&value.to_ne_bytes());
    }
    for (value, bytes) in outcome.arguments.into_iter().zip(request[40..80].chunks_exact_mut(8)) {
        bytes.copy_from_slice(&value.to_ne_bytes());
    }
    request[80..88].copy_from_slice(&outcome.output.to_ne_bytes());
    // SAFETY: The references keep both identifiers unique through the reply.
    request[88..92].copy_from_slice(&unsafe { (*(*old.0).aux).id }.to_ne_bytes());
    request[92..96].copy_from_slice(&unsafe { (*(*new.0).aux).id }.to_ne_bytes());
    writer.write_slice(&request)?;
    Ok(0)
}

pub(crate) fn encode(graph: signal::Circuit<'_>) -> Result<KVVec<u8>> {
    let mut live = KVVec::new();
    live.resize(graph.node_count(), 0u8, GFP_KERNEL_ACCOUNT)?;
    for &node in graph.outputs() {
        *live.get_mut(node as usize).ok_or(EINVAL)? = 1;
    }
    for node in (2..live.len()).rev() {
        if live[node] != 0 {
            let (_, low, high) = graph.gate(node).ok_or(EINVAL)?;
            *live.get_mut(low as usize).ok_or(EINVAL)? = 1;
            *live.get_mut(high as usize).ok_or(EINVAL)? = 1;
        }
    }
    let mut mapped = KVVec::new();
    mapped.resize(graph.node_count(), 0u32, GFP_KERNEL_ACCOUNT)?;
    *mapped.get_mut(1).ok_or(EINVAL)? = 1;
    let mut output = KVVec::new();
    output.resize(260, 0u8, GFP_KERNEL_ACCOUNT)?;
    let mut gates = 0u32;
    for node in 2..live.len() {
        if live[node] == 0 {
            continue;
        }
        let (variable, low, high) = graph.gate(node).ok_or(EINVAL)?;
        let condition = 2 + (variable % 5) * 64 + variable / 5;
        let clear = *mapped.get(low as usize).ok_or(EINVAL)?;
        let set = *mapped.get(high as usize).ok_or(EINVAL)?;
        if clear == 0 && set == 1 {
            mapped[node] = condition;
            continue;
        }
        mapped[node] = types::CIRCUIT_INPUT_WIRES as u32 + gates;
        gates += 1;
        for value in [condition, clear, set] {
            output.extend_from_slice(&value.to_le_bytes(), GFP_KERNEL_ACCOUNT)?;
        }
    }
    output[..4].copy_from_slice(&gates.to_le_bytes());
    for (bit, &node) in graph.outputs().iter().enumerate() {
        let at = 4 + bit * 4;
        output[at..at + 4].copy_from_slice(&mapped[node as usize].to_le_bytes());
    }
    Ok(output)
}

pub(crate) fn generate(argument: usize) -> Result<isize> {
    let (mut reader, mut writer) =
        UserSlice::new(UserPtr::from_addr(argument), 96).reader_writer();
    let mut request = [0u8; 96];
    reader.read_slice(&mut request)?;
    let descriptor = word(&request[..4])?;
    let rule_count = word(&request[8..12])? as usize;
    let capacity = word(&request[12..16])? as usize;
    if word(&request[4..8])? != 0
        || !(1..=types::MAX_RULES).contains(&rule_count)
        || capacity > 260 + 12 * types::MAX_CIRCUIT_GATES
    {
        return Err(EINVAL);
    }
    let target = address(&request[24..32])?;
    if capacity != 0 {
        target.checked_add(capacity - 1).ok_or(EFAULT)?;
    }
    // SAFETY: The fd lookup takes an independent reference to one immutable
    // loaded image. The callback and output copy finish before its release.
    let program = Program(kernel::error::from_err_ptr(unsafe {
        bindings::bpf_prog_get_type_dev(
            descriptor,
            bindings::bpf_prog_type_BPF_PROG_TYPE_STRUCT_OPS,
            false,
        )
    })?);
    let bytes = copy(address(&request[16..24])?, rule_count * types::Rule::ENCODED_BYTES)?;
    let mut rules = KVVec::with_capacity(rule_count, GFP_KERNEL_ACCOUNT)?;
    for bytes in bytes.chunks_exact(types::Rule::ENCODED_BYTES) {
        rules.push(types::Rule::from_le_bytes(bytes).ok_or(EINVAL)?, GFP_KERNEL_ACCOUNT)?;
    }
    drop(bytes);
    // SAFETY: Program and the owned rule snapshot outlive the analysis.
    // The owned encoding comes from successful analysis of these exact inputs.
    let (mut outcome, encoded) = unsafe { program_encoded(program.0, &rules)? };
    let mut required = 0u32;
    if let Some(bytes) = encoded {
        required = u32::try_from(bytes.len()).map_err(|_| E2BIG)?;
        if outcome.status == 0 {
            if bytes.len() > capacity {
                outcome.status = 3;
            } else {
                UserSlice::new(UserPtr::from_addr(target), bytes.len())
                    .writer().write_slice(&bytes)?;
            }
        }
    }
    for (value, bytes) in [required, outcome.status, outcome.instruction, outcome.rule]
        .into_iter().zip(request[32..48].chunks_exact_mut(4))
    {
        bytes.copy_from_slice(&value.to_ne_bytes());
    }
    for (value, bytes) in outcome.arguments.into_iter().zip(request[48..88].chunks_exact_mut(8)) {
        bytes.copy_from_slice(&value.to_ne_bytes());
    }
    request[88..96].copy_from_slice(&outcome.output.to_ne_bytes());
    // SAFETY: Program retains the same immutable image through this reply.
    let id = unsafe { (*(*program.0).aux).id };
    request[4..8].copy_from_slice(&id.to_ne_bytes());
    writer.write_slice(&request)?;
    Ok(0)
}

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
