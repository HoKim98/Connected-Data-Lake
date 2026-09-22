//! Task coroutine ABI for the pinned FOPT v0.8.1 firmware (SHA256
//! f3220fc409407cc197cda14d0f77f30e38cfc8ef6c42e1f93d3df4b771dc4486).
//! ARM control code submits DMA, fetch/commit and activation operations.
//! The switch at 0x110c0 saves
//! x19–x30, switches SPSel, restores the other stack and returns. A fresh
//! task's ordinary `ret` returns to its own entry, not to the firmware.

/// Emit terminal task exit for the identified firmware without a compiler.
/// The low byte of x0 becomes the launch status; zero means success.
/// This entry address is specific to the pinned firmware and is not a stable
/// ABI across firmware releases. The caller must verify firmware identity.
pub fn exit(status: u8) -> [u8; 16] {
    let words = [
        0xd280_0000 | (u32::from(status) << 5), // mov x0, #status
        0x5282_1809,                            // mov w9, #0x10c0
        0x72a0_0029,                            // movk w9, #1, lsl #16
        0xd61f_0120,                            // br x9
    ];
    let mut bytes = [0; 16];
    for (output, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        output.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

/// Emit a diagnostic, single 32-byte Tensor DMA transfer on PE0.
///
/// Requires an idle TUC queue, exclusive ownership of registers 0–3, and a
/// task load address aligned to 256 bytes. Source and destination are device
/// addresses in the caller's authorized DMA window. The task returns status
/// 1 if the queue is busy, 2 if polling expires, and 0 after DMA_W and WAIT
/// leave the queue. This is a transport diagnostic, not tensor inference.
pub fn dma_copy_32(source: u64, destination: u64) -> crate::Result<[u8; 512]> {
    dma_copy_rows(source, destination, 1)
}

/// Emit a Tensor DMA transfer of `rows` contiguous 32-byte rows on PE0.
///
/// Requires an idle TUC queue, exclusive ownership of registers 0-3, and a
/// task load address aligned to 256 bytes. Source and destination are device
/// addresses in the caller's authorized DMA window, and both walk the first
/// axis with the 32-byte stride the SRAM path requires even at limit 1. The
/// task returns status 1 if the queue is busy, 2 if polling expires, and 0
/// after DMA_W and WAIT leave the queue. Queue retirement carries
/// `rows * 32` bytes from source to destination.
pub fn dma_copy_rows(
    source: u64,
    destination: u64,
    rows: u16,
) -> crate::Result<[u8; 512]> {
    // The SRAM path requires a 32-byte first-axis stride even at limit 1.
    // Zero stride works for DRAM copies but timed out for DRAM-to-SRAM.
    let limits = [rows, 1, 1, 1, 1, 1, 1, 1];
    let descriptor = super::tuc::TensorDma {
        source,
        destination,
        source_limits: limits,
        source_strides: [32, 0, 0, 0, 0, 0, 0, 0],
        destination_limits: limits,
        destination_strides: [32, 0, 0, 0, 0, 0, 0, 0],
    }
    .encode()?;
    dma_descriptor_task(&descriptor)
}

/// Emit a single Tensor DMA task around any 256-byte `dma_desc_t`, including
/// the indirect source and destination descriptor opcodes.
///
/// Requires an idle TUC queue, exclusive ownership of registers 0-3, and a
/// task load address aligned to 256 bytes. The task returns status 1 if the
/// queue is busy, 2 if polling expires, and 0 after DMA_W and WAIT leave the
/// queue. Queue retirement carries the transfer the descriptor requests.
pub fn dma_descriptor_task(
    descriptor: &[u8; 256],
) -> crate::Result<[u8; 512]> {
    // AArch64 control instructions, emitted directly. ADR locates the
    // appended descriptor; no host/compiler relocation is required.
    let dma = u32::from_le_bytes(super::tuc::dma_write([0, 1, 2, 3])?);
    let wait = u32::from_le_bytes(super::tuc::wait_dma_zero());
    let mov_low_x1 = |word: u32| 0xd280_0001 | ((word & 0xffff) << 5);
    let mov_high_x1 = |word: u32| 0xf2a0_0001 | ((word >> 16) << 5);
    let words: [u32; 48] = [
        // 0x00: x10 = TUC base; read head/tail and reject a nonempty queue.
        0xd280000a,
        0xf2a1800a,
        0xf940114b,
        0xf940154c,
        0xeb0c017f,
        0x54000441,
        // 0x18: ADR descriptor; registers 0–3 = pointer and three sentinels.
        0x10000741,
        0xf9010141,
        0xd29fffe1,
        0xf2bfffe1,
        0xf9010541,
        0xf9010941,
        0xf9010d41,
        0x9104014d,
        // 0x38: write DMA_W at tail, then increment tail modulo 64.
        mov_low_x1(dma),
        mov_high_x1(dma),
        0x8b0c09ae,
        0xb90001c1,
        0x9100058c,
        0xd340158c,
        // 0x50: write WAIT; increment tail modulo 64.
        mov_low_x1(wait),
        mov_high_x1(wait),
        0x8b0c09ae,
        0xb90001c1,
        0x9100058c,
        0xd340158c,
        // 0x68: DSB SY; publish tail; x15 = bounded poll count 0x100000.
        0xd5033f9f,
        0xf900154c,
        0xd280000f,
        0xf2a0020f,
        // 0x78: compare head with tail; branch to success or count down.
        0xf940114b,
        0xeb0c017f,
        0x54000160,
        0xf10005ef,
        0x54ffff81,
        // 0x8c: timeout => exit(2). 0x9c: busy => exit(1).
        0xd2800040,
        0xd2821809,
        0xf2a00029,
        0xd61f0120,
        0xd2800020,
        0xd2821809,
        0xf2a00029,
        0xd61f0120,
        // 0xac: DSB SY; exit(0) through the pinned firmware coroutine.
        0xd5033f9f,
        0xd2800000,
        0xd2821809,
        0xf2a00029,
        0xd61f0120,
    ];
    let mut bytes = [0; 512];
    for (output, word) in
        bytes[..192].as_chunks_mut::<4>().0.iter_mut().zip(words)
    {
        output.copy_from_slice(&word.to_le_bytes());
    }
    bytes[256..].copy_from_slice(descriptor);
    Ok(bytes)
}

/// Diagnostic: load one fetch mode word (3) through TUC LOAD_SFR_FROM_MEMORY.
///
/// Requires exclusive PE0/TUC register 0 ownership and the pinned firmware.
/// Uses a 16-byte stack reservation, rejects source addresses outside 24 bits,
/// cleans the source cache line, and restores SP before returning. Status 0
/// means the queue consumed the command, not that tensor inference ran or an
/// SFR readback matched. Status 1 is busy, 2 timeout, and 3 an unsuitable
/// stack.
pub fn load_fetch_mode_probe() -> [u8; 176] {
    let words: [u32; 44] = [
        0xd2a1800a, 0xf940114b, 0xf940154c, 0xeb0c017f, 0x54000481, 0xd10043ff,
        0x910003e3, 0xd358fc64, 0xb5000344, 0xd2800061, 0xf90003e1, 0xd50b7a23,
        0xd5033f9f, 0xd2a02001, 0xf2c20001, 0xf2e01fe1, 0xaa030021, 0xf9010141,
        0x9104014d, 0x8b0c09ae, 0x52a10001, 0xb90001c1, 0x9100058c, 0x9240158c,
        0xd5033f9f, 0xf900154c, 0xd2a0020f, 0xf940114b, 0xeb0c017f, 0x540000e0,
        0xf10005ef, 0x54ffff81, 0xd2800040, 0x14000005, 0xd2800060, 0x14000003,
        0xd5033f9f, 0xd2800000, 0x910043ff, 0x14000002, 0xd2800020, 0xd2821809,
        0xf2a00029, 0xd61f0120,
    ];
    let mut bytes = [0; 176];
    for (out, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        out.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

/// Load a fetch mode and compare its low byte through the PE's slice-0 SFR
/// view. Uses the same ownership/firmware requirements as
/// `load_fetch_mode_probe`. Status 4 indicates readback mismatch; other
/// statuses have the same meaning. This checks one mode byte, not the entire
/// tensor configuration or inference.
pub fn load_fetch_mode_readback_probe(mode: super::fetch::Mode) -> [u8; 196] {
    let mode = u32::from(mode.code());
    let words: [u32; 49] = [
        0xd2a1800a,
        0xf940114b,
        0xf940154c,
        0xeb0c017f,
        0x54000521,
        0xd10043ff,
        0x910003e3,
        0xd358fc64,
        0xb5000344,
        0xd2800001 | (mode << 5),
        0xf90003e1,
        0xd50b7a23,
        0xd5033f9f,
        0xd2a02001,
        0xf2c20001,
        0xf2e01fe1,
        0xaa030021,
        0xf9010141,
        0x9104014d,
        0x8b0c09ae,
        0x52a10001,
        0xb90001c1,
        0x9100058c,
        0x9240158c,
        0xd5033f9f,
        0xf900154c,
        0xd2a0020f,
        0xf940114b,
        0xeb0c017f,
        0x540000e0,
        0xf10005ef,
        0x54ffff81,
        0xd2800040,
        0x1400000a,
        0xd2800060,
        0x14000008,
        // DSB; read one byte at TUC_SFR_BASE + slice 0 + fetch offset 0x1000.
        0xd5033f9f,
        0xd2a1c011,
        0x91400631,
        0x39400220,
        0x7100001f | (mode << 10),
        0x9a9f07e0,
        0xd37ef400,
        0x910043ff,
        0x14000002,
        0xd2800020,
        0xd2821809,
        0xf2a00029,
        0xd61f0120,
    ];
    let mut bytes = [0; 196];
    for (out, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        out.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

/// Copy 32 bytes through an intermediate device address using two ordered
/// Tensor DMA transfers. Requires exclusive registers 0–7 and an idle TUC.
/// Each transfer has its own descriptor/register bank and is followed by
/// WAIT for DMA tag zero. Status 0 is completion, 1 busy, 2 bounded timeout.
/// The task load address must be aligned to 256 bytes. No tensor arithmetic
/// is performed; all three addresses must belong to the caller.
pub fn dma_copy_32_via(
    source: u64,
    intermediate: u64,
    destination: u64,
) -> crate::Result<[u8; 1024]> {
    let descriptor = |source, destination| {
        super::tuc::TensorDma {
            source,
            destination,
            source_limits: [1; 8],
            source_strides: [32, 0, 0, 0, 0, 0, 0, 0],
            destination_limits: [1; 8],
            destination_strides: [32, 0, 0, 0, 0, 0, 0, 0],
        }
        .encode()
    };
    let first = descriptor(source, intermediate)?;
    let second = descriptor(intermediate, destination)?;
    // Code ends at 0xec; ADR operands point to descriptors at 0x200/0x300.
    let words: [u32; 59] = [
        0xd2a1800a, 0xf940114b, 0xf940154c, 0xeb0c017f, 0x54000601, 0x10000f61,
        0xf9010141, 0xb2407fe1, 0xf9010541, 0xf9010941, 0xf9010d41, 0x100016a1,
        0xf9011141, 0xb2407fe1, 0xf9011541, 0xf9011941, 0xf9011d41, 0x9104014d,
        0x528420c1, 0x72a58001, 0x8b0c09ae, 0xb90001c1, 0x9100058c, 0x9240158c,
        0x52800001, 0x72a44021, 0x8b0c09ae, 0xb90001c1, 0x9100058c, 0x9240158c,
        0x529461c1, 0x72a58401, 0x8b0c09ae, 0xb90001c1, 0x9100058c, 0x9240158c,
        0x52800001, 0x72a44021, 0x8b0c09ae, 0xb90001c1, 0x9100058c, 0x9240158c,
        0xd5033f9f, 0xf900154c, 0xd2a0020f, 0xf940114b, 0xeb0c017f, 0x540000e0,
        0xf10005ef, 0x54ffff81, 0xd2800040, 0x14000005, 0xd2800020, 0x14000003,
        0xd5033f9f, 0xd2800000, 0xd2821809, 0xf2a00029, 0xd61f0120,
    ];
    let mut bytes = [0; 1024];
    for (out, word) in
        bytes[..0xec].as_chunks_mut::<4>().0.iter_mut().zip(words)
    {
        out.copy_from_slice(&word.to_le_bytes());
    }
    bytes[512..768].copy_from_slice(&first);
    bytes[768..].copy_from_slice(&second);
    Ok(bytes)
}

/// Read-only diagnostic for the 65 physical slice-ID SFR bytes.
/// Success requires each logical ID 0..63 exactly once and one excluded
/// physical slice (ID 0x40). Returns 1 for duplicate logical IDs, 2 for an
/// out-of-range ID, 3 for an invalid excluded-slice count, or 4 for missing
/// logical IDs. Reads at most 65 bytes and performs no MMIO writes.
/// Requires the pinned firmware ABI and exclusive PE0 ownership.
pub fn slice_map_probe() -> [u8; 136] {
    let words: [u32; 34] = [
        0xd2a1c001, 0xd2800822, 0xd2800003, 0xd2800004, 0x39400025, 0x710100bf,
        0x54000100, 0x54000228, 0xd2800026, 0x9ac520c6, 0xea06007f, 0x540001e1,
        0xaa060063, 0x14000002, 0x91000484, 0x91404021, 0xf1000442, 0x54fffe61,
        0xf100049f, 0x54000121, 0xb100047f, 0x54000121, 0xd2800000, 0x14000008,
        0xd2800040, 0x14000006, 0xd2800020, 0x14000004, 0xd2800060, 0x14000002,
        0xd2800080, 0xd2821809, 0xf2a00029, 0xd61f0120,
    ];
    let mut bytes = [0; 136];
    for (out, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        out.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

/// Emit a native 32-byte fetch/commit copy using the pinned firmware ABI.
///
/// Requires an idle TUC, exclusive registers 0–8 and 12–15, a 256-byte
/// aligned task load address, and ownership of local SRAM [0,32) and
/// [0x1000,0x1020) on every active slice. Device DRAM windows must be valid
/// and 32-byte aligned. The task initializes output SRAM from destination
/// DRAM, loads source SRAM, executes mask 0x23, waits for TU completion,
/// then transfers output to destination DRAM. Status 1 is busy, 2 timeout,
/// 3 an unsuitable stack address; success is 0. No tensor payload is copied
/// with ARM loads/stores. Arithmetic and inference are separate operations.
pub fn tensor_copy_32(
    source: u64,
    destination: u64,
) -> crate::Result<[u8; 1792]> {
    if !source.is_multiple_of(32) || !destination.is_multiple_of(32) {
        return Err(crate::Error::Invalid(
            "copy DRAM windows must be 32-byte aligned",
        ));
    }
    let mut bytes = [0; 1792];
    for (offset, src, dst) in [
        (512, source, 0x10000000),
        (768, 0x10001000, destination),
        (1536, destination, 0x10001000),
    ] {
        let descriptor = super::tuc::TensorDma {
            source: src,
            destination: dst,
            source_limits: [1; 8],
            destination_limits: [1; 8],
            source_strides: [32, 0, 0, 0, 0, 0, 0, 0],
            destination_strides: [32, 0, 0, 0, 0, 0, 0, 0],
        }
        .encode()?;
        bytes[offset..offset + 256].copy_from_slice(&descriptor);
    }
    bytes[1024..1376]
        .copy_from_slice(&super::copy::configuration_32(0, 0x1000)?);
    // Direct AArch64 encoding. PC-relative ADR references the three fixed
    // descriptor offsets and config above. No assembler runs at runtime.
    for range in [484..512, 1376..1536] {
        for word in bytes[range].as_chunks_mut::<4>().0.iter_mut() {
            word.copy_from_slice(&0xd503201f_u32.to_le_bytes());
        }
    }
    let words: [u32; 121] = [
        0xd2a1800a, // 000: mov x10, #0xc000000
        0xf940114b, // 004: ldr x11, [x10, #0x20]
        0xf940154c, // 008: ldr x12, [x10, #0x28]
        0xeb0c017f, // 00c: cmp x11, x12
        0x54000e21, // 010: b.ne #0x1d4
        0xd10583ff, // 014: sub sp, sp, #0x160
        0x910003e3, // 018: mov x3, sp
        0xd358fc64, // 01c: lsr x4, x3, #0x18
        0xb5000ce4, // 020: cbnz x4, #0x1bc
        0x10001ee5, // 024: adr x5, #0x400
        0xd2800586, // 028: mov x6, #0x2c
        0xf84084a7, // 02c: ldr x7, [x5], #8
        0xf8008467, // 030: str x7, [x3], #8
        0xd10004c6, // 034: sub x6, x6, #1
        0xb5ffffa6, // 038: cbnz x6, #0x2c
        0x910003e3, // 03c: mov x3, sp
        0xd28000e6, // 040: mov x6, #7
        0xd50b7a23, // 044: dc cvac, x3
        0x91010063, // 048: add x3, x3, #0x40
        0xf10004c6, // 04c: subs x6, x6, #1
        0x54ffffa1, // 050: b.ne #0x44
        0xd5033f9f, // 054: dsb sy
        0x910003e3, // 058: mov x3, sp
        0xd2a58001, // 05c: mov x1, #0x2c000000
        0xf2c20001, // 060: movk x1, #0x1000, lsl #32
        0xf2e01fe1, // 064: movk x1, #0xff, lsl #48
        0xaa030021, // 068: orr x1, x1, x3
        0xf9012141, // 06c: str x1, [x10, #0x240]
        0x10000c81, // 070: adr x1, #0x200
        0xf9010141, // 074: str x1, [x10, #0x200]
        0xb2407fe1, // 078: mov x1, #0xffffffff
        0xf9010541, // 07c: str x1, [x10, #0x208]
        0xf9010941, // 080: str x1, [x10, #0x210]
        0xf9010d41, // 084: str x1, [x10, #0x218]
        0x100013c1, // 088: adr x1, #0x300
        0xf9011141, // 08c: str x1, [x10, #0x220]
        0xb2407fe1, // 090: mov x1, #0xffffffff
        0xf9011541, // 094: str x1, [x10, #0x228]
        0xf9011941, // 098: str x1, [x10, #0x230]
        0xf9011d41, // 09c: str x1, [x10, #0x238]
        0x10002b01, // 0a0: adr x1, #0x600
        0xf9013141, // 0a4: str x1, [x10, #0x260]
        0xb2407fe1, // 0a8: mov x1, #0xffffffff
        0xf9013541, // 0ac: str x1, [x10, #0x268]
        0xf9013941, // 0b0: str x1, [x10, #0x270]
        0xf9013d41, // 0b4: str x1, [x10, #0x278]
        0x9104014d, // 0b8: add x13, x10, #0x100
        0x5294e3c1, // 0bc: mov w1, #0xa71e
        0x72a58c21, // 0c0: movk w1, #0x2c61, lsl #16
        0x8b0c09ae, // 0c4: add x14, x13, x12, lsl #2
        0xb90001c1, // 0c8: str w1, [x14]
        0x9100058c, // 0cc: add x12, x12, #1
        0x9240158c, // 0d0: and x12, x12, #0x3f
        0x52800001, // 0d4: mov w1, #0
        0x72a44021, // 0d8: movk w1, #0x2201, lsl #16
        0x8b0c09ae, // 0dc: add x14, x13, x12, lsl #2
        0xb90001c1, // 0e0: str w1, [x14]
        0x9100058c, // 0e4: add x12, x12, #1
        0x9240158c, // 0e8: and x12, x12, #0x3f
        0x528420c1, // 0ec: mov w1, #0x2106
        0x72a58001, // 0f0: movk w1, #0x2c00, lsl #16
        0x8b0c09ae, // 0f4: add x14, x13, x12, lsl #2
        0xb90001c1, // 0f8: str w1, [x14]
        0x9100058c, // 0fc: add x12, x12, #1
        0x9240158c, // 100: and x12, x12, #0x3f
        0x52800001, // 104: mov w1, #0
        0x72a44021, // 108: movk w1, #0x2201, lsl #16
        0x8b0c09ae, // 10c: add x14, x13, x12, lsl #2
        0xb90001c1, // 110: str w1, [x14]
        0x9100058c, // 114: add x12, x12, #1
        0x9240158c, // 118: and x12, x12, #0x3f
        0x52800001, // 11c: mov w1, #0
        0x72a10801, // 120: movk w1, #0x840, lsl #16
        0x8b0c09ae, // 124: add x14, x13, x12, lsl #2
        0xb90001c1, // 128: str w1, [x14]
        0x9100058c, // 12c: add x12, x12, #1
        0x9240158c, // 130: and x12, x12, #0x3f
        0x52800461, // 134: mov w1, #0x23
        0x72a40001, // 138: movk w1, #0x2000, lsl #16
        0x8b0c09ae, // 13c: add x14, x13, x12, lsl #2
        0xb90001c1, // 140: str w1, [x14]
        0x9100058c, // 144: add x12, x12, #1
        0x9240158c, // 148: and x12, x12, #0x3f
        0x52800001, // 14c: mov w1, #0
        0x72a44001, // 150: movk w1, #0x2200, lsl #16
        0x8b0c09ae, // 154: add x14, x13, x12, lsl #2
        0xb90001c1, // 158: str w1, [x14]
        0x9100058c, // 15c: add x12, x12, #1
        0x9240158c, // 160: and x12, x12, #0x3f
        0x529461c1, // 164: mov w1, #0xa30e
        0x72a58401, // 168: movk w1, #0x2c20, lsl #16
        0x8b0c09ae, // 16c: add x14, x13, x12, lsl #2
        0xb90001c1, // 170: str w1, [x14]
        0x9100058c, // 174: add x12, x12, #1
        0x9240158c, // 178: and x12, x12, #0x3f
        0x52800001, // 17c: mov w1, #0
        0x72a44021, // 180: movk w1, #0x2201, lsl #16
        0x8b0c09ae, // 184: add x14, x13, x12, lsl #2
        0xb90001c1, // 188: str w1, [x14]
        0x9100058c, // 18c: add x12, x12, #1
        0x9240158c, // 190: and x12, x12, #0x3f
        0xd5033f9f, // 194: dsb sy
        0xf900154c, // 198: str x12, [x10, #0x28]
        0xd2a0020f, // 19c: mov x15, #0x100000
        0xf940114b, // 1a0: ldr x11, [x10, #0x20]
        0xeb0c017f, // 1a4: cmp x11, x12
        0x540000e0, // 1a8: b.eq #0x1c4
        0xf10005ef, // 1ac: subs x15, x15, #1
        0x54ffff81, // 1b0: b.ne #0x1a0
        0xd2800040, // 1b4: mov x0, #2
        0x14000005, // 1b8: b #0x1cc
        0xd2800060, // 1bc: mov x0, #3
        0x14000003, // 1c0: b #0x1cc
        0xd5033f9f, // 1c4: dsb sy
        0xd2800000, // 1c8: mov x0, #0
        0x910583ff, // 1cc: add sp, sp, #0x160
        0x14000002, // 1d0: b #0x1d8
        0xd2800020, // 1d4: mov x0, #1
        0xd2821809, // 1d8: mov x9, #0x10c0
        0xf2a00029, // 1dc: movk x9, #1, lsl #16
        0xd61f0120, // 1e0: br x9
    ];
    for (out, word) in bytes[..484].as_chunks_mut::<4>().0.iter_mut().zip(words)
    {
        out.copy_from_slice(&word.to_le_bytes());
    }
    Ok(bytes)
}

/// Emit eight-element FP32 ReLU with BF16 output using the commit engine.
///
/// Shares `tensor_copy_32`'s firmware, queue, SRAM and address requirements.
/// Reads 32 source bytes; the first 16 destination bytes hold eight BF16
/// results. The remaining 16 destination bytes are preserved by initialization
/// from the original destination before the 32-byte output DMA. Both DRAM
/// windows therefore require 32 accessible bytes. Special-value and rounding
/// behavior beyond the native finite-value fixture remains unverified.
pub fn relu_bf16_8(source: u64, destination: u64) -> crate::Result<[u8; 1792]> {
    let mut bytes = tensor_copy_32(source, destination)?;
    bytes[1024..1376].copy_from_slice(
        &super::activation::relu_bf16_8_configuration(0, 0x1000)?,
    );
    Ok(bytes)
}

/// Emit an eight-element i32 add, multiply or fused affine operation.
/// Shares `tensor_copy_32`'s firmware, memory, register ownership and status
/// contract, and additionally configures the full main arithmetic map.
pub fn integer_scalar_8(
    source: u64,
    destination: u64,
    operation: super::arithmetic::IntegerScalar,
) -> crate::Result<[u8; 2816]> {
    let base = tensor_copy_32(source, destination)?;
    let mut bytes = [0; 2816];
    bytes[..1024].copy_from_slice(&base[..1024]);
    bytes[1024..2344].copy_from_slice(&super::arithmetic::configuration_8(
        0, 0x1000, operation,
    )?);
    bytes[2560..].copy_from_slice(&base[1536..]);
    for word in bytes[2344..2560].as_chunks_mut::<4>().0.iter_mut() {
        word.copy_from_slice(&0xd503201f_u32.to_le_bytes());
    }
    // Expand the copied/cleaned SFR source, relocate the third descriptor,
    // and enable vector execution. Independently compared with GNU assembly.
    for (offset, word) in [
        (0x14, 0xd114c3ff_u32), // sub sp, sp, #1328
        (0x28, 0xd28014a6),     // mov x6, #165 qwords
        (0x40, 0xd28002c6),     // mov x6, #22 cache lines
        (0x5c, 0xd2b4a001),     // mov x1, #165 << 24
        (0xa0, 0x10004b01),     // adr x1, descriptor at 2560
        (0x134, 0x52800561),    // mov w1, #0x2b (EXEC subunits)
        (0x1cc, 0x9114c3ff),    // add sp, sp, #1328
    ] {
        bytes[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
    }
    Ok(bytes)
}
