//! Task coroutine ABI for the pinned FOPT v0.8.1 firmware (SHA256
//! f3220fc409407cc197cda14d0f77f30e38cfc8ef6c42e1f93d3df4b771dc4486).
//! This is control code, not tensor arithmetic. The switch at 0x110c0 saves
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
    for (output, word) in bytes.chunks_exact_mut(4).zip(words) {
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
    let descriptor = super::tuc::TensorDma {
        source,
        destination,
        source_limits: [1; 8],
        source_strides: [0; 8],
        destination_limits: [1; 8],
        destination_strides: [0; 8],
    }
    .encode()?;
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
    for (output, word) in bytes[..192].chunks_exact_mut(4).zip(words) {
        output.copy_from_slice(&word.to_le_bytes());
    }
    bytes[256..].copy_from_slice(&descriptor);
    Ok(bytes)
}
