//! Freestanding position-independent entry and body linking.

use alloc::vec::Vec;
use polyasm_format::{ir::{Program as _, Site}, operands::OpCode};
use polytime_core::{Result, capability::{Arch, Capabilities, Instructions}};
use wasm_direct_core::error::{bail, error};

use super::{Condition, GuestStore, Immediate, Register, Width};
use crate::{
    executable::{self, Lowering, Plan, Storage, STARTUP_BYTES},
    native::Entered,
    raw::{Aarch64Image, Aarch64Replacement, Aarch64Services, BULK_COPY_RECORD, Raw},
    record::Resolved,
};

impl super::Machine<'_> {
    pub(crate) fn raw_image(plan: &Plan, replacements: &[Aarch64Replacement<'_>],
        caller_guest_stack: bool, services: Aarch64Services<'_>, incoming: Option<&[u32]>,
        page_log: bool) -> Result<Raw> {
        let caller_guest_bytes = if caller_guest_stack {
            plan.stack_top - plan.stack_bottom
        } else { 0 };
        let mut storage = Storage::create(plan)?;
        let appended = replacements.iter().map(|replacement|
            replacement.text.len() + replacement.alignment).sum::<usize>()
            + services.bulk_copy.map_or(0, |copy| copy.text.len() + copy.alignment)
            + services.shared.iter().map(|body| body.text.len() + body.alignment).sum::<usize>();
        storage.code.resize(storage.code.len() + appended, 0);
        let functions: Vec<_> = plan.function_entries.iter().map(|function| (function.record, function.address)).collect();
        let mut machine = super::Machine::create(storage.input(Capabilities {
            arch: Arch::Aarch64,
            instructions: Instructions::FOLD_IMMEDIATE,
            ..Default::default()
        }))?;
        machine.bind_data(crate::NativeDataBindings { placements: &plan.data_placements });
        machine.bind_functions(&functions);
        machine.freestanding = true;
        machine.bulk_copy = services.bulk_copy.map(|copy| copy.threshold);
        machine.assembler.written = STARTUP_BYTES;
        machine.assembler.page_log = page_log;
        let mut records = Vec::new();
        let mut native_frames = Vec::new();
        for &record in &plan.records {
            if let Some(replacement) = replacements.iter()
                .find(|replacement| replacement.record == record)
            {
                while machine.assembler.written % replacement.alignment != 0 {
                    machine.assembler.nop()?;
                }
                let start = machine.assembler.written;
                let end = start + replacement.text.len();
                machine.assembler.into[start..end].copy_from_slice(replacement.text);
                machine.assembler.written = end;
                records.push((record, start));
                native_frames.push((record, replacement.native_stack_bytes, Vec::new()));
                continue;
            }
            executable::lower(Lowering { machine: &mut machine, plan, record })?;
            let offset = machine.output().record_offset
                .ok_or_else(|| error!(InvalidData, "device callable requires an emitted entry"))?;
            records.push((record, offset));
            let mut frame = Some(machine.private.bytes() + super::private::FREESTANDING_SAVED_BYTES);
            let mut callees = Vec::new();
            // `Bodies` answers rows by body position.
            let position = plan.bodies.bodies().iter().position(|body| body.record == record)
                .and_then(|position| u32::try_from(position).ok())
                .ok_or_else(|| error!(InvalidData, "device callable {record} requires a definition"))?;
            for index in 0..plan.bodies.length(position) {
                let site = Site { record: position, index };
                match plan.bodies.at(site) {
                    Some(OpCode::PushFrame(_)) | Some(OpCode::PushFrameSave(_)) => {
                        frame = frame.and_then(|bytes| bytes.checked_add(16));
                    }
                    Some(OpCode::CallIndirect(_)) => frame = None,
                    _ => {}
                }
                if let Some(callee) = plan.bodies.callee(site) {
                    if !callees.contains(&callee) { callees.push(callee); }
                }
            }
            native_frames.push((record, frame, callees));
        }
        machine.assembler.page_log = false;
        // Shared bodies follow the replacements that enter them; the `B`
        // word ending each entering text lands on the body.
        for body in services.shared {
            let entering = records.iter().filter(|(record, _)| body.records.contains(record))
                .map(|&(record, start)| (record, start)).collect::<Vec<_>>();
            if entering.is_empty() { continue; }
            while machine.assembler.written % body.alignment.max(4) != 0 {
                machine.assembler.nop()?;
            }
            let start = machine.assembler.written;
            let end = start + body.text.len();
            machine.assembler.into[start..end].copy_from_slice(body.text);
            machine.assembler.written = end;
            for (record, entry) in entering {
                let length = replacements.iter().find(|replacement| replacement.record == record)
                    .map(|replacement| replacement.text.len())
                    .ok_or_else(|| error!(InvalidData, "shared body entry {record} requires a replacement"))?;
                let branch = entry + length - 4;
                let word = u32::from_le_bytes(machine.assembler.into[branch..branch + 4]
                    .try_into().map_err(|_| error!(InvalidData, "shared body entry word"))?);
                if word != 0x1400_0000 || length < 4 {
                    bail!(InvalidData, "shared body entry {record} must end with B 0");
                }
                let offset = ((start as i64 - branch as i64) / 4) as u32 & 0x03ff_ffff;
                machine.assembler.into[branch..branch + 4]
                    .copy_from_slice(&(0x1400_0000 | offset).to_le_bytes());
            }
        }
        // Leaves establish their extents first. Each caller adds its own
        // invocation storage and the live LR save around its deepest call.
        let mut native_extents = alloc::vec![None; native_frames.len()];
        for _ in 0..native_frames.len() {
            let mut progressed = false;
            for (index, (_, frame, callees)) in native_frames.iter().enumerate() {
                if native_extents[index].is_some() { continue; }
                let Some(frame) = *frame else { continue; };
                let mut children = Some(0_usize);
                for callee in callees {
                    let extent = native_frames.iter().position(|(record, _, _)| record == callee)
                        .and_then(|callee| native_extents[callee]);
                    children = children.zip(extent).map(|(largest, extent)| largest.max(extent));
                }
                if let Some(children) = children {
                    native_extents[index] = frame.checked_add(children)
                        .and_then(|bytes| bytes.checked_add(if callees.is_empty() { 0 } else { 16 }));
                    progressed |= native_extents[index].is_some();
                }
            }
            if !progressed { break; }
        }
        // The bulk-copy routine runs below the deepest frame that copies.
        let service_bytes = services.bulk_copy.map_or(0, |copy| copy.native_stack_bytes + 16);
        let roots = incoming.unwrap_or(core::slice::from_ref(&plan.entry));
        let native_stack_bytes = roots.iter().try_fold(0_usize, |widest, root|
            native_frames.iter().position(|(record, _, _)| record == root)
                .and_then(|entry| native_extents[entry]).map(|bytes| widest.max(bytes)))
            .and_then(|bytes| bytes.checked_add(48 + service_bytes))
            .and_then(|bytes| usize::try_from(caller_guest_bytes).ok()
                .and_then(|guest| bytes.checked_add(guest)));
        let service = match services.bulk_copy {
            Some(copy) => {
                while machine.assembler.written % copy.alignment.max(4) != 0 {
                    machine.assembler.nop()?;
                }
                let start = machine.assembler.written;
                let end = start + copy.text.len();
                machine.assembler.into[start..end].copy_from_slice(copy.text);
                machine.assembler.written = end;
                Some(start)
            }
            None => None,
        };
        let pending: Vec<_> = machine.output().pending_relocations.iter().flatten().copied().collect();
        let mut entered = Vec::new();
        for relocation in &pending {
            let record = match relocation.entered {
                Entered::Record(record) => record,
                other => bail!(Unsupported, "device source requires target service {other:?}"),
            };
            if record == BULK_COPY_RECORD { continue; }
            if !records.iter().any(|(id, _)| *id == record) && !entered.contains(&record) {
                entered.push(record);
            }
        }
        if !entered.is_empty() {
            return Ok(Raw::Entered(entered));
        }
        for relocation in pending {
            let Entered::Record(record) = relocation.entered else { continue };
            let landing = if record == BULK_COPY_RECORD { service } else {
                records.iter().find(|(id, _)| *id == record).map(|(_, offset)| *offset)
            }.ok_or_else(|| error!(InvalidData, "device callee {record} requires emission"))?;
            machine.assembler.resolve(Resolved { transfer: relocation.transfer, landing })?;
        }
        let dispatcher = machine.assembler.written;
        let index_address = machine.assembler.written;
        machine.assembler.immediate_fixed(Immediate { destination: Register::X9, value: 0 })?;
        machine.assembler.word(0x8b09_02c9)?; // add x9, x22, x9
        machine.assembler.immediate(Immediate { destination: Register::X10, value: records.len() as u64 })?;
        machine.assembler.immediate(Immediate { destination: Register::X11, value: 0 })?;
        let search = machine.assembler.written;
        machine.assembler.word(0xeb0a_017f)?; // cmp x11, x10
        let missing = machine.assembler.pending_conditional(Condition::CarrySet)?;
        machine.assembler.word(0xcb0b_014c)?; // sub x12, x10, x11
        machine.assembler.word(0xd341_fd8c)?; // lsr x12, x12, #1
        machine.assembler.word(0x8b0b_018c)?; // add x12, x12, x11
        machine.assembler.word(0xd37c_ed8d)?; // lsl x13, x12, #4
        machine.assembler.word(0x8b0d_012d)?; // add x13, x9, x13
        machine.assembler.word(0xf940_01ae)?; // ldr x14, [x13]
        machine.assembler.word(0xeb00_01df)?; // cmp x14, x0
        let found = machine.assembler.pending_conditional(Condition::Equal)?;
        let lower = machine.assembler.pending_conditional(Condition::CarryClear)?;
        machine.assembler.word(0xaa0c_03ea)?; // mov x10, x12
        let repeat_lower = machine.assembler.pending_jump()?;
        let lower_entry = machine.assembler.written;
        machine.assembler.resolve(Resolved { transfer: lower, landing: lower_entry })?;
        machine.assembler.word(0x9100_058b)?; // add x11, x12, #1
        let repeat_upper = machine.assembler.pending_jump()?;
        let found_entry = machine.assembler.written;
        machine.assembler.resolve(Resolved { transfer: found, landing: found_entry })?;
        machine.assembler.word(0xf940_05b0)?; // ldr x16, [x13, #8]
        machine.assembler.word(0x8b10_02d0)?; // add x16, x22, x16
        machine.assembler.word(0xd61f_0200)?; // br x16
        let missing_entry = machine.assembler.written;
        machine.assembler.resolve(Resolved { transfer: missing, landing: missing_entry })?;
        machine.assembler.word(0xf900_027f)?; // str xzr, [x19]
        machine.assembler.immediate(Immediate { destination: Register::X0, value: u64::from(machine.options.status_trapped) })?;
        machine.assembler.returns()?;
        machine.assembler.resolve(Resolved { transfer: repeat_lower, landing: search })?;
        machine.assembler.resolve(Resolved { transfer: repeat_upper, landing: search })?;
        let index = machine.assembler.written.next_multiple_of(16);
        let end = index.checked_add(records.len() * 16)
            .filter(|end| *end <= machine.assembler.into.len())
            .ok_or_else(|| error!(OutOfMemory, "device indirect table storage exhausted"))?;
        machine.assembler.written = index_address;
        machine.assembler.immediate_fixed(Immediate { destination: Register::X9, value: index as u64 })?;
        let mut indirect_entries = records.iter().map(|(record, offset)| {
            let function = plan.function_entries.iter().find(|function| function.record == *record)
                .ok_or_else(|| error!(InvalidData, "device callable {record} requires a linked PC"))?;
            Ok((u64::from(function.address), *offset))
        }).collect::<Result<Vec<_>>>()?;
        indirect_entries.sort_unstable_by_key(|(pc, _)| *pc);
        for (ordinal, &(pc, offset)) in indirect_entries.iter().enumerate() {
            let row = index + ordinal * 16;
            machine.assembler.into[row..row + 8].copy_from_slice(&pc.to_le_bytes());
            machine.assembler.into[row + 8..row + 16].copy_from_slice(&(offset as u64).to_le_bytes());
        }
        let entry = records.iter().find(|(record, _)| *record == plan.entry).map(|(_, offset)| *offset)
            .ok_or_else(|| error!(InvalidData, "device entry requires emission"))?;
        machine.assembler.written = 0;
        machine.assembler.word(0xa9bf_53f3)?; // stp x19, x20, [sp, #-16]!
        machine.assembler.word(0xa9bf_5bf5)?; // stp x21, x22, [sp, #-16]!
        machine.assembler.word(0xf81f_0ffe)?; // str x30, [sp, #-16]!
        machine.assembler.word(0xaa00_03f3)?; // mov x19, x0
        machine.assembler.word(0xaa01_03f4)?; // mov x20, x1
        let pc = machine.assembler.written as u32;
        let displacement = 0_u32.wrapping_sub(pc);
        machine.assembler.word(0x1000_0016 | ((displacement & 3) << 29)
            | (((displacement >> 2) & 0x7ffff) << 5))?; // adr x22, image base
        machine.assembler.immediate(Immediate { destination: Register::X9, value: dispatcher as u64 })?;
        machine.assembler.word(0x8b09_02c9)?; // add x9, x22, x9
        machine.assembler.immediate(Immediate {
            destination: Register::X10,
            value: u64::from(machine.options.indirect_dispatch_slot) * 8,
        })?;
        machine.assembler.word(0x8b0a_026a)?; // add x10, x19, x10
        machine.assembler.word(0xf900_0149)?; // str x9, [x10]
        if incoming.is_some() {
            // The caller's R30 stays; X2 names the record to enter.
            machine.assembler.word(0x8b02_02d0)?; // add x16, x22, x2
            machine.assembler.word(0xd63f_0200)?; // blr x16
        } else {
            if caller_guest_stack {
                machine.assembler.word(0x9100_03e9)?; // mov x9, sp
                machine.assembler.immediate(Immediate {
                    destination: Register::X10, value: caller_guest_bytes,
                })?;
                machine.assembler.word(0xcb0a_012a)?; // sub x10, x9, x10
                machine.assembler.word(0x9100_015f)?; // mov sp, x10
                machine.assembler.word(0xcb14_0129)?; // sub x9, x9, x20
            } else {
                machine.assembler.immediate(Immediate { destination: Register::X9, value: plan.stack_top })?;
            }
            machine.assembler.store_guest(GuestStore {
                destination: polyasm_format::register::Register::R30,
                source: Register::X9, width: Width::Doubleword,
            })?;
            let call = machine.assembler.pending_call()?;
            machine.assembler.resolve(Resolved { transfer: call, landing: entry })?;
        }
        if caller_guest_stack {
            machine.assembler.immediate(Immediate {
                destination: Register::X9, value: caller_guest_bytes,
            })?;
            machine.assembler.word(0x9100_03ea)?; // mov x10, sp
            machine.assembler.word(0x8b09_014a)?; // add x10, x10, x9
            machine.assembler.word(0x9100_015f)?; // mov sp, x10
        }
        machine.assembler.word(0xf841_07fe)?; // ldr x30, [sp], #16
        machine.assembler.word(0xa8c1_5bf5)?; // ldp x21, x22, [sp], #16
        machine.assembler.word(0xa8c1_53f3)?;
        machine.assembler.returns()?;
        machine.assembler.written = end;
        Ok(Raw::Image(Aarch64Image {
            text: machine.output().code.to_vec(), data: plan.data.clone(),
            entry_offset: 0, records, relocations: Vec::new(),
            indirect_index_offset: index, indirect_entries,
            register_file_bytes: machine.output().stub_abi.register_file_bytes,
            native_stack_bytes,
            linear_memory_bytes: plan.stack_top,
            guest_stack_top: plan.stack_top,
            guest_frame_bytes: plan.stack_top - plan.stack_bottom,
        }))
    }

}
