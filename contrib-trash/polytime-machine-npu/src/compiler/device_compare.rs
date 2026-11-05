//! Ordered FP32 comparisons in the RNGD Branch and Logic units.

use crate::compiler::{
    device_vector::{self, NativeFp32UnaryConfiguration, UnaryOperation},
    isa::MainSfrImage,
};
pub(crate) use crate::consts::compiler::device_compare::THRESHOLD_OFFSET;

pub(crate) fn scalar_configuration(
    input: u64,
    output: u64,
) -> Result<NativeFp32UnaryConfiguration, String> {
    let mut configuration =
        device_vector::configuration(UnaryOperation::Sqrt, input, output)?;
    greater(&mut configuration.main_sfr)?;
    Ok(configuration)
}

pub(crate) fn array_configuration(
    input: u64,
    output: u64,
) -> Result<NativeFp32UnaryConfiguration, String> {
    let mut configuration = device_vector::array_configuration(
        UnaryOperation::Sqrt,
        input,
        output,
    )?;
    greater(&mut configuration.main_sfr)?;
    Ok(configuration)
}

fn greater(main: &mut MainSfrImage) -> Result<(), String> {
    main.set_u32(0x360, 0)?;
    main.set_u32(0x338, 0x600000)?;
    // ConditionEnable, Float, Greater. The first comparator supplies tag
    // bit zero; ordered comparison assigns false to either NaN operand.
    main.set_u32(0x230, 1 | (1 << 4) | (3 << 8))?;
    main.set_u32(THRESHOLD_OFFSET as usize, 0)?;
    // AND replaces the stream bits with zero. OR selects immediate one
    // for tag one and immediate zero for the remaining tag values.
    main.set_u32(0x250, 0x200016)?;
    main.set_u32(0x258, 0xf0000101)?;
    main.set_u32(0x25c, 0)?;
    main.set_u32(0x260, 0)?;
    // Select comparator zero while preserving the other identifier bits.
    let mode =
        1_u64 | (2 << 8) | (1 << 10) | (1 << 24) | (1 << 28) | (15 << 36);
    main.set_u32(0x270, mode as u32)?;
    main.set_u32(0x274, (mode >> 32) as u32)?;
    main.set_u32(0x278, 1)?;
    main.set_u32(0x27c, 0)?;
    Ok(())
}
