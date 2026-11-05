//! MXFP4 dequantization images of the static schedule: the FP4 pair table,
//! the exponent and dequantization Main images of the vector unit, and the
//! fused grouped GEMV block.
//!
//! Source: Furiosa NPU-patched core/quantization/ops/mxfp4.py:717,753-760.
//! The shipped mid_tokenwise_moe_tw1.edf PE payload uses Main 0x173c0
//! (signed exponent), 0x178e8 (exponent shift), and 0x18130 (integer
//! dequantization). These arithmetic fields follow that sequence; SRAM
//! addresses, broadcast spans, and BF16 packet packing follow each stage.
//! The PE program also writes branch words after LOADSFR: 0x201 for
//! signed exponent bytes and 0x2111 for FP32 zero/sign tags. The schedule
//! repeats these SETSFR writes before each EXEC; the static image alone
//! omits this part of the shipped accelerator operation.
//!
//! Scale bytes first become signed e-127 words, then shift left by 23.
//! Table fetch widens each E2M1 code through E4M3. Logic AND removes its
//! sign, FXP adds the exponent field and retains zero, Clip bounds the
//! magnitude and restores the sign, and VRU packs BF16 rows. DPE consumes
//! those rows through the existing grouped GEMV schedule.
//! Full projection equality also depends on DPE accumulation and bias;
//! the serving benchmark records that comparison.

use crate::compiler::{device::NativeGroupedBf16Gemv, isa::MainSfrImage};
pub(crate) use crate::consts::compiler::native_mxfp4::{
    CODE_BYTES, CODE_SRAM, FRAGMENT_BYTES, ROW_BYTES, ROW_SRAM, SCALE_BYTES,
    SCALE_SRAM, TABLE_OPERANDS, TABLE_SRAM, VRF_WORDS, WORD_SRAM,
};
use crate::consts::compiler::native_mxfp4::{
    E2M1_MAGNITUDE, G_BLOCK_BYTES, G_BLOCK_TRF, G_COMMIT_SRAM, TABLE_FETCH_MODE,
};

/// E4M3 byte of one E2M1 code: magnitudes 0, 0.5, 1, 1.5, 2, 3, 4, 6.
pub(crate) fn e4m3(code: u8) -> u8 {
    E2M1_MAGNITUDE[usize::from(code & 7)] | ((code & 8) << 4)
}

/// The FP4 pair table: entry `b` holds the E4M3 bytes of the low and the
/// high code of packed byte `b`, in that byte order; the table fetch emits
/// the entry's bytes in order, so the low code comes first as in the source.
pub(crate) fn pair_table() -> [u8; 512] {
    let mut table = [0_u8; 512];
    for byte in 0..256_usize {
        table[2 * byte] = e4m3((byte & 15) as u8);
        table[2 * byte + 1] = e4m3((byte >> 4) as u8);
    }
    table
}

fn vector_main() -> Result<MainSfrImage, String> {
    let mut m = MainSfrImage::zeroed();
    for offset in 0x10..0x18 {
        m.set_u8(offset, 0xff)?;
    }
    for axis in 0..8 {
        m.set_u16(0x20 + axis * 2, 1)?;
        m.set_u16(0x110 + axis * 2, 1)?;
    }
    m.set_u8(0x59, 8)?;
    m.set_u8(0x5c, 1)?;
    m.set_u8(0x80, 10)?;
    // IO ← VAU, Arithmetic ← DataPath; every VAU stage passes through.
    m.set_u16(0x160, 0x1005)?;
    m.set_u8(0x164, 0xff)?;
    m.set_u32(0x1c8, 0x0005_0000)?;
    m.set_u32(0x250, 0x0060_0000)?;
    m.set_u32(0x2d0, 0x0005_0000)?;
    m.set_u32(0x338, 0x0060_0000)?;
    m.set_u32(0x3f8, 0x4000)?;
    Ok(m)
}

/// Signed e-127 words from exponent bytes. Furiosa EDF Main 0x173c0:
/// FXP subtract 127 / Clip add 129 select the two signed-Int8 ranges.
pub(crate) fn scale_main() -> Result<MainSfrImage, String> {
    let mut m = vector_main()?;
    m.set_u32(0x0c, 0x0004_0080)?; // Int8ToInt32
    m.set_u32(0x18, SCALE_SRAM as u32)?;
    m.set_u8(0x1c, 8)?;
    m.set_i32(0x30, 8)?;
    m.set_u16(0x54, 4)?;
    m.set_u32(0x108, WORD_SRAM as u32)?;
    m.set_u8(0x10c, 32)?;
    m.set_u8(0x10d, 32)?;
    m.set_i32(0x120, 32)?;
    for offset in 0x140..0x160 {
        m.set_u8(offset, 0xff)?;
    }
    m.set_u32(0x230, 0x201)?; // signed byte < 0; also set after LOADSFR
    m.set_u32(0x2d0, 0x0001_0005)?;
    m.set_u32(0x2d8, 0x1000_0204)?;
    m.set_u32(0x2e0, 127)?;
    m.set_u32(0x3f8, 0x1004)?;
    m.set_u32(0x400, 0x1100_0202)?;
    m.set_u32(0x408, 129)?;
    Ok(m)
}

/// Move the signed exponent delta into FP32 exponent-bit position.
/// Furiosa EDF Main 0x178e8: Logic Lshift 23, retaining Int32 bit patterns.
pub(crate) fn scale_shift_main() -> Result<MainSfrImage, String> {
    let mut m = vector_main()?;
    m.set_u32(0x0c, 0x80)?;
    m.set_u32(0x18, WORD_SRAM as u32)?;
    m.set_u8(0x1c, 32)?;
    m.set_i32(0x30, 32)?;
    m.set_u16(0x54, 4)?;
    m.set_u32(0x108, WORD_SRAM as u32)?;
    m.set_u8(0x10c, 32)?;
    m.set_u8(0x10d, 32)?;
    m.set_i32(0x120, 32)?;
    for offset in 0x140..0x160 {
        m.set_u8(offset, 0xff)?;
    }
    m.set_u32(0x250, 0x0040_6000)?;
    m.set_u32(0x2a0, 0xf000_0101)?;
    m.set_u32(0x2a8, 23)?;
    Ok(m)
}

/// Dequantization Main: code flits at `CODE_SRAM` to BF16 rows at
/// `ROW_SRAM`. A pass patches the flit and packet counts and the scale
/// indexer (`+0x20`, `+0x50`, `+0x110`, `+0x46c..+0x47f`).
pub(crate) fn dequant_main() -> Result<MainSfrImage, String> {
    let mut m = vector_main()?;
    m.set_u32(0x00, TABLE_FETCH_MODE as u32)?;
    m.set_u32(0x04, (TABLE_FETCH_MODE >> 32) as u32)?;
    m.set_u32(0x0c, 0x0006_0080)?; // Float8e4m3ToFloat32
    m.set_u32(0x18, CODE_SRAM as u32)?;
    m.set_u8(0x1c, 32)?;
    m.set_i32(0x30, 32)?;
    m.set_u16(0x54, 4)?;
    m.set_u32(0x108, ROW_SRAM as u32)?;
    // The VRU casts two FP32 flits into one 32-byte BF16 packet (cast
    // `0x26`), as the supplied dequantization Main 0x22598 commits.
    m.set_u8(0x10c, 32)?;
    m.set_u8(0x10d, 32)?;
    m.set_i32(0x120, 32)?;
    for offset in 0x140..0x160 {
        m.set_u8(offset, 0xff)?;
    }
    m.set_u16(0x1c2, 0x0026)?;
    m.set_u32(0x230, 0x2111)?; // zero/sign tags; also set after LOADSFR
    // Furiosa EDF Main 0x18130: magnitude bits + exponent delta,
    // zero preservation, unsigned clipping, then sign restoration.
    m.set_u32(0x250, 0x0010_0006)?;
    m.set_u32(0x258, 0xf000_0101)?;
    m.set_u32(0x260, 0x7fff_ffff)?;
    m.set_u32(0x2d0, 0x0003_0105)?;
    m.set_u32(0x2d8, 0x0001_0002)?;
    m.set_u32(0x2dc, 0x00f0_0000)?;
    m.set_u32(0x308, 0x1100_0202)?;
    m.set_u32(0x3f8, 0x1432)?;
    m.set_u32(0x400, 0x2200_0201)?;
    m.set_u32(0x408, 0x8000_0000)?;
    m.set_u32(0x418, 0xf000_0101)?;
    m.set_u32(0x430, 0xf000_0101)?;
    m.set_u32(0x438, 0x7f7f_0000)?;
    m.set_u8(0x448, 0x06)?; // reader 0: FxpAdd
    m.set_u8(0x450, 0x25)?; // broadcast read, access unit 2
    for axis in 0..8 {
        m.set_u16(0x468 + axis * 2, 1)?;
    }
    // FXP reads eight lanes: four reads reuse each 32-value block exponent.
    m.set_u16(0x468, 4)?;
    m.set_u16(0x46a, 1)?;
    m.set_u16(0x47c, 4)?;
    Ok(m)
}

/// The GEMV Main and TRF images of K = `columns`: two weight rows a EXEC
/// from `ROW_SRAM` (row pitch 2K), one eight-byte cell (the FP32 sum twice)
/// a row at `G_COMMIT_SRAM`, the input row from `G_INPUT_SRAM`; the TRF
/// image sits `G_BLOCK_TRF` bytes into the block.
pub(crate) fn gemv_block(columns: u64) -> Result<Vec<u8>, String> {
    let gemv = NativeGroupedBf16Gemv::new(columns)?;
    if gemv.padded_columns != columns {
        return Err(String::from("fused GEMV K off the BF16 packets"));
    }
    let configuration =
        gemv.configuration(0x1000, 0x1_0000_0000, 0x3_0000_0000)?;
    let mut main = configuration.main_sfr.clone();
    main.set_u32(0x18, ROW_SRAM as u32)?;
    main.set_u32(0x108, G_COMMIT_SRAM as u32)?;
    main.set_i32(0x120, 8)?;
    let mut trf = configuration.trf_sfr;
    let flits = u64::from(gemv.reduction_flits);
    let put16 =
        |bytes: &mut [u8; 256], at: usize, value: u64| -> Result<(), String> {
            let value = u16::try_from(value)
                .map_err(|_| "fused GEMV TRF field exceeds u16")?;
            bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
            Ok(())
        };
    put16(&mut trf, 0x10, 4 * flits)?;
    put16(&mut trf, 0x40, flits)?;
    put16(&mut trf, 0x44, 4 * flits)?;
    let geometry = 0x0010_0100_0000_0004_u64 | (flits << 28);
    trf[0x80..0x88].copy_from_slice(&geometry.to_le_bytes());
    let mut data = vec![0_u8; G_BLOCK_BYTES];
    data[..1320].copy_from_slice(main.bytes());
    data[G_BLOCK_TRF as usize..][..256].copy_from_slice(&trf);
    Ok(data)
}
