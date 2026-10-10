//! MXFP4 dequantization images of the static schedule: the FP4 pair table,
//! the exponent and dequantization Main images of the vector unit, and the
//! fused grouped GEMV block.
//!
//! An MXFP4 value is an E2M1 code times `2^(e-127)`. The schedule's
//! dequantization pass (`native_matmul::schedule`) moves code rows and
//! exponent spans into slice SRAM and loads the pair table (opcode 11):
//!
//! 1. The exponent Main ([`scale_main`]) fetches the exponent bytes as
//!    Int8→Int32 lanes, keeps the low byte (Logic AND 0xff) and shifts it into
//!    the FP32 exponent field (Logic Lshift 23): each lane holds the FP32 bits
//!    of `2^(e-127)`, committed in order to slice SRAM and loaded into vector
//!    register file rows (opcode 13).
//! 2. The dequantization Main ([`dequant_main`]) fetches 32-byte code flits in
//!    the table fetch mode; each byte becomes an E4M3 pair ([`pair_table`]),
//!    the fetch widens E4M3 to FP32, FMA MulF multiplies every value by its
//!    block exponent word (register-file broadcast read) and Commit rounds to
//!    BF16.
//! 3. The fused GEMV block ([`gemv_block`]) multiplies the BF16 rows left in
//!    slice SRAM with the input row the TRF holds, two weight rows an EXEC.
//!
//! For exponents 1..=254 the BF16 rows hold the source table values exactly,
//! and the products differ from the source only in the order of the FP32 sum.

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
    m.set_u8(0x3f2, 1)?;
    m.set_u8(0x3f3, 1)?;
    Ok(m)
}

/// Exponent Main: u8 exponents at `SCALE_SRAM` to FP32 `2^(e-127)` words,
/// committed in order to `WORD_SRAM`. A pass patches the fetch flit and
/// commit packet counts (`+0x20`, `+0x50`, `+0x110`).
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
    // Logic route nibble i names the source of unit i (value u + 1 for unit
    // u, 6 for ClusterIo): AND (unit 0) ← ClusterIo, Lshift (unit 3) ← AND,
    // ClusterIo ← Lshift.
    m.set_u32(0x250, 0x0040_1006)?;
    m.set_u32(0x258, 0xf000_0101)?;
    m.set_u32(0x260, 0xff)?;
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
    m.set_u8(0x10c, 16)?;
    m.set_u8(0x10d, 16)?;
    m.set_i32(0x120, 16)?;
    for offset in 0x140..0x160 {
        m.set_u8(offset, 0xff)?;
    }
    m.set_u16(0x1c2, 0x0016)?;
    // FP: ClusterIo → FMA → ClusterIo; MulF by the register-file operand.
    m.set_u32(0x338, 0x0010_0006)?;
    m.set_u32(0x340, 0x0001_0003)?;
    m.set_u32(0x344, 0x00f0_0000)?;
    m.set_u8(0x448, 0x0a)?; // reader 0: FpFma
    m.set_u8(0x450, 0x25)?; // broadcast read, access unit 2
    for axis in 0..8 {
        m.set_u16(0x468 + axis * 2, 1)?;
    }
    m.set_u16(0x468, 2)?;
    m.set_u16(0x46a, 4)?;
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
