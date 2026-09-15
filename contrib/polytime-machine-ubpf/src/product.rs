//! High products reuse the kernel assembler's partial-product lowering.

use polyasm_format::{executable::Opcode, register::Register};
use polytime_core::Result;
use polytime_machine_ebpf::{
    BpfMachineOptions, Insn,
    consts::*,
    select::{Assembler, Slots},
};
use wasm_direct_core::error::{bail, error};

use crate::consts::PRODUCT_CAPACITY;
pub(crate) use crate::consts::PRODUCT_SCRATCH_BYTES as SCRATCH_BYTES;

pub(crate) fn words(
    inputs: [Register; 3],
    frame: u32,
    registers: usize,
    signed: bool,
) -> Result<([Insn; PRODUCT_CAPACITY], usize)> {
    if registers < usize::from(FRAME_POINTER)
        || inputs
            .iter()
            .any(|register| register.number() >= FRAME_POINTER)
    {
        bail!(
            Unsupported,
            "a high product requires the BPF working register file"
        )
    }
    let offset = |slot: i64| {
        i16::try_from(-i64::from(frame) - slot * 8).map_err(|_| {
            error!(InvalidInput, "product scratch exceeds BPF displacement")
        })
    };
    let mut words = [Insn::EMPTY; PRODUCT_CAPACITY];
    let options = BpfMachineOptions::default();
    let mut assembler = Assembler::new(&options, 2, Slots::new(&mut words), 0);
    let saved = [0, 1, 6, 7, 8, 9];
    for (index, source) in [inputs[1].number(), inputs[2].number()]
        .into_iter()
        .chain(saved)
        .enumerate()
    {
        assembler.put(Insn::new(
            STX | MODE_MEM | SIZE_DW,
            FRAME_POINTER,
            source,
            offset(index as i64 + 1)?,
            0,
        ))?;
    }
    for destination in [0, 1] {
        assembler.put(Insn::new(
            LDX | MODE_MEM | SIZE_DW,
            destination,
            FRAME_POINTER,
            offset(i64::from(destination) + 1)?,
            0,
        ))?;
    }
    assembler.multiply_wide(
        if signed {
            Opcode::Xwidemul64S
        } else {
            Opcode::Xwidemul64U
        }
        .tag()
        .into(),
        0,
        1,
        0,
        1,
    )?;
    assembler.put(Insn::new(
        STX | MODE_MEM | SIZE_DW,
        FRAME_POINTER,
        1,
        offset(9)?,
        0,
    ))?;
    for (index, destination) in saved.into_iter().enumerate() {
        assembler.put(Insn::new(
            LDX | MODE_MEM | SIZE_DW,
            destination,
            FRAME_POINTER,
            offset(index as i64 + 3)?,
            0,
        ))?;
    }
    assembler.put(Insn::new(
        LDX | MODE_MEM | SIZE_DW,
        inputs[0].number(),
        FRAME_POINTER,
        offset(9)?,
        0,
    ))?;
    let length = assembler.written() as usize;
    Ok((words, length))
}
