//! One ordinary-BPF copy loop shared by directive and selected emission.

use polyasm_format::register::Register;
use polytime_core::Result;
use polytime_machine_ebpf::{Insn, consts::*};
use wasm_direct_core::error::{bail, error};

pub(crate) use crate::consts::{
    COPY_SCRATCH_BYTES as SCRATCH_BYTES, COPY_WORDS as WORDS,
};

pub(crate) fn words(
    inputs: [Register; 3],
    frame: u32,
    registers: usize,
) -> Result<[Insn; WORDS]> {
    if registers < usize::from(FRAME_POINTER)
        || inputs
            .iter()
            .any(|register| register.number() >= FRAME_POINTER)
    {
        bail!(
            Unsupported,
            "a counted copy requires the complete BPF working register file"
        )
    }
    let scratch = [Register::R6, Register::R7, Register::R8, Register::R9];
    let offset = |index: usize| {
        let index = i64::try_from(index)
            .map_err(|_| error!(InvalidInput, "temporary slot exceeds BPF"))?;
        i16::try_from(-i64::from(frame) - index * 8).map_err(|_| {
            error!(InvalidInput, "temporary storage exceeds a BPF displacement")
        })
    };
    let mut words = [Insn::EMPTY; WORDS];
    for (index, source) in inputs.into_iter().chain(scratch).enumerate() {
        words[index] = Insn::new(
            STX | MODE_MEM | SIZE_DW,
            FRAME_POINTER,
            source.number(),
            offset(index + 1)?,
            0,
        );
    }
    for (index, destination) in scratch[..3].iter().enumerate() {
        words[7 + index] = Insn::new(
            LDX | MODE_MEM | SIZE_DW,
            destination.number(),
            FRAME_POINTER,
            offset(index + 1)?,
            0,
        );
    }
    words[10] = Insn::new(
        JMP | OP_JEQ | SOURCE_IMMEDIATE,
        Register::R8.number(),
        0,
        6,
        0,
    );
    words[11] = Insn::new(
        LDX | MODE_MEM | SIZE_B,
        Register::R9.number(),
        Register::R7.number(),
        0,
        0,
    );
    words[12] = Insn::new(
        STX | MODE_MEM | SIZE_B,
        Register::R6.number(),
        Register::R9.number(),
        0,
        0,
    );
    for (index, (destination, operation)) in [
        (Register::R6, OP_ADD),
        (Register::R7, OP_ADD),
        (Register::R8, OP_SUB),
    ]
    .into_iter()
    .enumerate()
    {
        words[13 + index] = Insn::new(
            ALU64 | operation | SOURCE_IMMEDIATE,
            destination.number(),
            0,
            0,
            1,
        );
    }
    words[16] = Insn::new(JMP | OP_JA, 0, 0, -7, 0);
    for (index, destination) in scratch.into_iter().enumerate() {
        words[17 + index] = Insn::new(
            LDX | MODE_MEM | SIZE_DW,
            destination.number(),
            FRAME_POINTER,
            offset(index + 4)?,
            0,
        );
    }
    Ok(words)
}
