//! BF16 value and first-position reduction in the RNGD integer vector path.

use crate::compiler::{
    device_reduce,
    isa::{DirectDmaDescriptor, MainSfrImage},
};
pub(crate) use crate::consts::compiler::device_argmax::{
    CANDIDATES, INPUT_BYTES, OUTPUT_BYTES,
};

pub(crate) struct NativeArgmaxConfiguration {
    pub(crate) main_sfr: [MainSfrImage; 2],
    pub(crate) dma: [DirectDmaDescriptor; 3],
}

/// Pack each candidate as its original BF16 bits above a descending position
/// tag. Branch and Logic turn the word into a signed integer ordering key;
/// IntMax then selects both the value and its earliest position.
pub(crate) fn configuration(
    input: u64,
    output: u64,
) -> Result<NativeArgmaxConfiguration, String> {
    let base = device_reduce::configuration(
        device_reduce::ReduceOperation::Max,
        input,
        output,
    )?;
    let mut main = base.main_sfr;
    // Keep all four candidate keys from every packet in SRAM for the final
    // first-element NaN selection and integer reduction.
    main.set_u16(0x110, device_reduce::PACKETS as u16)?;
    main.set_u32(0x3b0, 0)?;
    // BranchUnitMode: ConditionEnable, Int, four unsigned comparisons.
    // Tags: positive finite=8, negative finite=3, negative zero=11,
    // positive NaN=10, negative NaN=7. The low half carries position only.
    main.set_u32(0x230, 1 | (5 << 8) | (5 << 12) | (5 << 16) | (4 << 20))?;
    for (offset, boundary) in [
        (0x238, 0x7fff_ffff),
        (0x23c, 0x7f80_ffff),
        (0x240, 0xff80_ffff),
        (0x244, 0x8001_0000),
    ] {
        main.set_u32(offset, boundary)?;
    }
    // AND receives the stream, XOR receives AND, and Logic IO receives XOR.
    main.set_u32(0x250, 0x300106)?;
    conditional_immediates(
        &mut main,
        0x258,
        [10, 7],
        15,
        [0x0000_ffff, 0x0000_ffff, u32::MAX],
    )?;
    conditional_immediates(
        &mut main,
        0x288,
        [8, 3],
        15,
        [0, 0x7fff_0000, 0x8000_0000],
    )?;
    let mut reduce = device_reduce::configuration(
        device_reduce::ReduceOperation::Max,
        input,
        output,
    )?
    .main_sfr;
    reduce.set_u32(0x18, 0x1000)?;
    reduce.set_i32(0x30, 32)?;
    reduce.set_u32(0x108, 0x2000)?;
    // Position 0xffff identifies the retained first candidate. A NaN in
    // that position dominates the call, matching strict comparisons seeded
    // with the first source element. Later NaNs retain their low ordering.
    reduce.set_u32(0x230, 1 | (1 << 8))?;
    reduce.set_u32(0x238, 0x8000_ffff)?;
    reduce.set_u32(0x250, 0x300600)?;
    conditional_immediates(
        &mut reduce,
        0x288,
        [1, 1],
        1,
        [0xffff_0000, 0xffff_0000, 0],
    )?;
    reduce.set_u32(
        0x3b0,
        0x125 | (1 << 16) | (1 << 20) | ((device_reduce::PACKETS as u32) << 24),
    )?;
    reduce.set_u32(0x3b8, 0x8000_0000)?;
    reduce.set_u32(0x3bc, 0x8000_0000)?;
    let mut dma = base.dma;
    dma[1].destination_base = 0x1000_2000;
    dma[2].source_base = 0x1000_2000;
    Ok(NativeArgmaxConfiguration {
        main_sfr: [main, reduce],
        dma,
    })
}

fn conditional_immediates(
    main: &mut MainSfrImage,
    offset: usize,
    tags: [u64; 2],
    care_mask: u64,
    values: [u32; 3],
) -> Result<(), String> {
    // Each set mask bit selects a Branch identifier bit for comparison.
    // Immediate two supplies the remaining identifiers in slot priority.
    let mode = 1
        | (2 << 8)
        | (2 << 10)
        | (1 << 12)
        | (tags[0] << 24)
        | (care_mask << 28)
        | (tags[1] << 32)
        | (care_mask << 36)
        | (15 << 44);
    main.set_u32(offset, mode as u32)?;
    main.set_u32(offset + 4, (mode >> 32) as u32)?;
    for (index, value) in values.into_iter().enumerate() {
        main.set_u32(offset + 8 + index * 4, value)?;
    }
    Ok(())
}
