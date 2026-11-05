//! FP32 packets for the RNGD vector arithmetic engine.

use crate::compiler::isa::{
    DirectDmaDescriptor, FpClusterSource, MainSfrImage,
};
pub(crate) use crate::consts::compiler::device_vector::{
    FP32_LANES_PER_PACKET, PACKET_BYTES, PHYSICAL_SLICES,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum UnaryOperation {
    Sqrt,
    Exp,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum BinaryOperation {
    Add,
    Mul,
    Sub,
    Div,
    /// Apply sigmoid to the left input, then multiply by the right input.
    SigmoidMul,
}

impl BinaryOperation {
    pub(crate) const fn mode_offset(self) -> usize {
        match self {
            Self::Add | Self::Sub => 0x340,
            Self::Mul | Self::SigmoidMul => 0x380,
            Self::Div => 0x360,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum BinaryFormat {
    F32,
    Bf16,
    F32ToBf16,
    F32Bf16ToBf16,
    /// FP32 left through the SiLU and FP32 right, each rounded to BF16, then
    /// their BF16 product.
    SiluRoundedF32ToBf16,
    /// FP32 left through the SiLU rounded to BF16, BF16 right, BF16 product.
    SiluBf16ToBf16,
}

pub(crate) struct NativeBinaryConfiguration {
    pub(crate) main_sfr: MainSfrImage,
    /// Left stream, VRF operand, result initialization, and result readback.
    pub(crate) dma: [DirectDmaDescriptor; 4],
    pub(crate) vrf_load: [u64; 4],
}

/// One four-lane FP32 packet, staged through two 32-byte HBM windows.
pub(crate) struct NativeFp32UnaryConfiguration {
    pub(crate) main_sfr: MainSfrImage,
    /// Input, output initialization, and output readback.
    pub(crate) dma: [DirectDmaDescriptor; 3],
}

pub(crate) fn configuration(
    operation: UnaryOperation,
    input: u64,
    output: u64,
) -> Result<NativeFp32UnaryConfiguration, String> {
    let mut main = MainSfrImage::zeroed();
    main.set_u32(0x0c, 0x80)?;
    for offset in 0x10..0x18 {
        main.set_u8(offset, 0xff)?;
    }
    main.set_u8(0x1c, 8)?;
    for axis in 0..8 {
        main.set_u16(0x20 + axis * 2, if axis == 0 { 4 } else { 1 })?;
    }
    main.set_i32(0x30, 8)?;
    main.set_u32(0x50, 1)?;
    main.set_u16(0x54, 4)?;
    main.set_u8(0x59, 6)?;
    main.set_u8(0x5c, 1)?;
    main.set_u8(0x80, 10)?;
    main.set_u32(0x108, 0x1000)?;
    main.set_u16(0x10c, 0x2020)?;
    for axis in 0..8 {
        main.set_u16(0x110 + axis * 2, 1)?;
    }
    main.set_i32(0x120, 32)?;
    for offset in 0x140..0x160 {
        main.set_u8(offset, 0xff)?;
    }
    main.set_u16(0x160, 0x1005)?;
    main.set_u8(0x164, 0xff)?;
    main.set_u32(0x1c8, 0x50000)?;
    for (offset, route) in [
        (0x20, 0x600000),
        (0xa0, 0x50000),
        (0x108, 0x600000),
        (0x1c8, 0x4000),
    ] {
        main.set_u32(0x230 + offset, route)?;
    }
    use FpClusterSource::{Hang, ToClusterIo, ToExp, ToFpu};
    let (sources, mode_offset, mode) = match operation {
        UnaryOperation::Sqrt => {
            ([Hang, ToClusterIo, Hang, Hang, Hang, ToFpu], 0x360, 2)
        }
        UnaryOperation::Exp => {
            ([Hang, Hang, ToClusterIo, Hang, Hang, ToExp], 0x378, 1)
        }
    };
    main.set_fp_sources(sources)?;
    main.set_u32(mode_offset, 0xf0000100 | mode)?;
    let dma = [
        (input, 0x10000000),
        (output, 0x10001000),
        (0x10001000, output),
    ]
    .map(|(source_base, destination_base)| DirectDmaDescriptor {
        source_base,
        destination_base,
        source_limits: [1; 8],
        destination_limits: [1; 8],
        source_strides: [32, 0, 0, 0, 0, 0, 0, 0],
        destination_strides: [32, 0, 0, 0, 0, 0, 0, 0],
    });
    Ok(NativeFp32UnaryConfiguration {
        main_sfr: main,
        dma,
    })
}

/// Distribute one four-lane packet to each physical slice and gather results.
pub(crate) fn array_configuration(
    operation: UnaryOperation,
    input: u64,
    output: u64,
) -> Result<NativeFp32UnaryConfiguration, String> {
    let mut configuration = configuration(operation, input, output)?;
    for (index, dma) in configuration.dma.iter_mut().enumerate() {
        dma.source_limits[1] = PHYSICAL_SLICES as u16;
        dma.destination_limits[1] = PHYSICAL_SLICES as u16;
        let (source_stride, destination_stride) = if index == 2 {
            (0x40_0000, PACKET_BYTES as i32)
        } else {
            (PACKET_BYTES as i32, 0x40_0000)
        };
        dma.source_strides[1] = source_stride;
        dma.destination_strides[1] = destination_stride;
    }
    Ok(configuration)
}

/// Combine the stream with row zero of each slice's vector register file.
pub(crate) fn binary_configuration(
    operation: BinaryOperation,
    format: BinaryFormat,
    lhs: u64,
    rhs: u64,
    output: u64,
) -> Result<NativeBinaryConfiguration, String> {
    let base = array_configuration(UnaryOperation::Sqrt, lhs, output)?;
    let mut main = base.main_sfr;
    main.set_u32(0x360, 0)?;
    use FpClusterSource::{Hang, ToClusterIo, ToFma, ToFpu, ToMul0};
    let (sources, mode_offset, mode) = match operation {
        BinaryOperation::Add => {
            ([ToClusterIo, Hang, Hang, Hang, Hang, ToFma], 0x340, 1)
        }
        BinaryOperation::Mul => {
            ([Hang, Hang, Hang, ToClusterIo, Hang, ToMul0], 0x380, 1)
        }
        BinaryOperation::Sub => {
            ([ToClusterIo, Hang, Hang, Hang, Hang, ToFma], 0x340, 2)
        }
        BinaryOperation::Div => {
            ([Hang, ToClusterIo, Hang, Hang, Hang, ToFpu], 0x360, 1)
        }
        BinaryOperation::SigmoidMul => {
            ([Hang, ToClusterIo, Hang, ToFpu, Hang, ToMul0], 0x380, 1)
        }
    };
    main.set_fp_sources(sources)?;
    // The VRF supplies the right operand through rhs_or_rf. Scalar register
    // predicates remain closed, as in the direct VRF FMA/FPU/Mul pipeline.
    main.set_u32(mode_offset, 0x00010000 | mode)?;
    main.set_u32(mode_offset + 4, 0x00f00000)?;
    // Reader zero feeds the selected arithmetic unit from four consecutive
    // FP32 rows. The remaining readers keep their Nop operation.
    let module = match operation {
        BinaryOperation::Add | BinaryOperation::Sub => 0x0a,
        BinaryOperation::Div => 0x0b,
        BinaryOperation::Mul | BinaryOperation::SigmoidMul => 0x0d,
    };
    main.set_u8(0x448, module)?;
    // ContiguousRead (2), Always (bit 2), ToDirty (0), B32 (2 << 4).
    main.set_u8(0x450, 0x26)?;
    main.set_u16(0x458, 0)?;
    for axis in 0..8 {
        main.set_u16(0x468 + axis * 2, 1)?;
        main.set_u16(0x478 + axis * 2, 0)?;
    }
    if operation == BinaryOperation::SigmoidMul {
        // FPU receives the stream, Mul0 receives FPU, and cluster IO receives
        // Mul0. Only Mul0 reads the VRF right operand; sigmoid is unary.
        main.set_u32(0x360, 0xf0000106)?;
        main.set_u32(0x364, 0)?;
    }
    if matches!(
        format,
        BinaryFormat::Bf16
            | BinaryFormat::F32ToBf16
            | BinaryFormat::F32Bf16ToBf16
    ) {
        if matches!(operation, BinaryOperation::Mul | BinaryOperation::Div) {
            main.set_u16(0x1c2, 0x16)?;
            main.set_u8(0x100, 0)?;
            main.set_u16(0x10c, 0x1010)?;
        } else {
            main.set_u8(0x100, 1)?;
            main.set_u8(0x10d, 16)?;
        }
    }

    // StoVRF uses the eight-flit / sixty-four-row window carried by the
    // shipped PE. Repeating the packet fills that window while row zero
    // supplies the four FP32 lanes consumed by this arithmetic pass.
    let mut rhs_dma = DirectDmaDescriptor {
        source_base: rhs,
        destination_base: 0x10000200,
        source_limits: [1; 8],
        destination_limits: [1; 8],
        source_strides: [32, 0, 32, 0, 0, 0, 0, 0],
        destination_strides: [32, 32, 0x40_0000, 0, 0, 0, 0, 0],
    };
    for limits in [&mut rhs_dma.source_limits, &mut rhs_dma.destination_limits]
    {
        limits[1] = 8;
        limits[2] = PHYSICAL_SLICES as u16;
    }
    let [lhs_dma, seed_dma, result_dma] = base.dma;
    let vrf_load = [
        0x0000_0008_0000_0200,
        (FP32_LANES_PER_PACKET << 32)
            | (u64::from(PHYSICAL_SLICES.ilog2()) << 8),
        64 << 16,
        0,
    ];
    Ok(NativeBinaryConfiguration {
        main_sfr: main,
        dma: [lhs_dma, rhs_dma, seed_dma, result_dma],
        vrf_load,
    })
}

/// The arithmetic unit takes its right operand from its scalar SRAM word.
/// The caller supplies that word immediately before publishing the SFR image.
pub(crate) fn scalar_configuration(
    operation: BinaryOperation,
    format: BinaryFormat,
    input: u64,
    output: u64,
) -> Result<NativeBinaryConfiguration, String> {
    let mut configuration =
        binary_configuration(operation, format, input, 0, output)?;
    let mode = match operation {
        BinaryOperation::Sub => 2,
        _ => 1,
    };
    configuration
        .main_sfr
        .set_u32(operation.mode_offset(), 0xf0000100 | mode)?;
    configuration
        .main_sfr
        .set_u32(operation.mode_offset() + 4, 0)?;
    // Immediate operands use scalar SRAM with every VRF reader set to Nop.
    for offset in 0x448..0x528 {
        configuration.main_sfr.set_u8(offset, 0)?;
    }
    Ok(configuration)
}

/// Read four live FP32 values from each contiguous sixteen-byte source window.
/// Each DMA packet also reads the following sixteen bytes; the caller supplies
/// a complete trailing source window. Result packets retain their staged
/// layout.
pub(crate) fn contiguous_f32_input_configuration(
    operation: BinaryOperation,
    format: BinaryFormat,
    scalar: bool,
    lhs: u64,
    rhs: u64,
    output: u64,
) -> Result<NativeBinaryConfiguration, String> {
    let mut configuration = if scalar {
        scalar_configuration(operation, format, lhs, output)?
    } else {
        binary_configuration(operation, format, lhs, rhs, output)?
    };
    configuration.dma[0].source_strides[1] = (FP32_LANES_PER_PACKET * 4) as i32;
    configuration.dma[1].source_strides[2] = (FP32_LANES_PER_PACKET * 4) as i32;
    Ok(configuration)
}
