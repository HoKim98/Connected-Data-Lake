//! One bounded BF16 matrix window entered through the PolyASM64 Work lane.

#![feature(type_alias_impl_trait)]
#![no_std]

use polyasm::property::{Accelerator, arch, marker};
use wasm_direct_core::{
    error::{Error, ErrorKind},
    export,
    result::Result,
};

/// Direct row-major BF16 contraction with the same bounded five-register ABI
/// as the GPT and Qwen production marker.
#[inline(never)]
pub unsafe fn bf16_matvec_window(
    input: *const u16,
    output: *mut f32,
    weights: *const u16,
    rows: u32,
    columns: u32,
) {
    if rows == 0 || rows > 128 || columns == 0 || columns > 4096 {
        return;
    }
    for row in 0..rows as usize {
        let mut sum = 0.0_f32;
        for column in 0..columns as usize {
            let offset = row * columns as usize + column;
            let weight = u16::from_le(unsafe {
                core::ptr::read_unaligned(weights.add(offset))
            });
            let activation = u16::from_le(unsafe {
                core::ptr::read_unaligned(input.add(column))
            });
            sum += f32::from_bits(u32::from(weight) << 16)
                * f32::from_bits(u32::from(activation) << 16);
        }
        unsafe { *output.add(row) = sum };
    }
}

#[inline(never)]
pub unsafe fn bf16_matvec_wide(
    input: *const u16,
    output: *mut f32,
    weights: *const u16,
    rows: u32,
    columns: u32,
) {
    if rows == 0 || rows > 512 || columns == 0 || columns > 4096 {
        return;
    }
    for row in 0..rows as usize {
        let mut sum = 0.0_f32;
        for column in 0..columns as usize {
            let offset = row * columns as usize + column;
            let weight = u16::from_le(unsafe {
                core::ptr::read_unaligned(weights.add(offset))
            });
            let activation = u16::from_le(unsafe {
                core::ptr::read_unaligned(input.add(column))
            });
            sum += f32::from_bits(u32::from(weight) << 16)
                * f32::from_bits(u32::from(activation) << 16);
        }
        unsafe { *output.add(row) = sum };
    }
}

fn run_window<const ROWS: usize, const COLUMNS: usize, const WIDE: bool>() -> Result<()> {
    let input: [u16; COLUMNS] =
        core::array::from_fn(|column| 0x3f80 + ((column * 7) % 32) as u16);
    let weights: [[u16; COLUMNS]; ROWS] = core::array::from_fn(|row| {
        core::array::from_fn(|column| {
            let bits = 0x3d80 + ((row * 73 + column * 19) % 256) as u16;
            if (row + column) % 3 == 0 {
                bits | 0x8000
            } else {
                bits
            }
        })
    });
    let mut output = [0.0_f32; ROWS];
    if WIDE {
        let matvec = marker::<Accelerator, arch::Npu, _>(bf16_matvec_wide);
        unsafe {
            matvec(
                input.as_ptr(), output.as_mut_ptr(), weights.as_ptr().cast(),
                ROWS as u32, COLUMNS as u32,
            )
        };
    } else {
        let matvec = marker::<Accelerator, arch::Npu, _>(bf16_matvec_window);
        unsafe {
            matvec(
                input.as_ptr(), output.as_mut_ptr(), weights.as_ptr().cast(),
                ROWS as u32, COLUMNS as u32,
            )
        };
    }
    #[cfg(feature = "diagnostic-compare")]
    for row in 0..ROWS {
        let mut expected = 0.0_f32;
        for column in 0..COLUMNS {
            let weight =
                f32::from_bits(u32::from(weights[row][column]) << 16);
            let activation = f32::from_bits(u32::from(input[column]) << 16);
            expected += weight * activation;
        }
        if output[row].to_bits() != expected.to_bits() {
            return Err(Error::from_kind(ErrorKind::InvalidData));
        }
    }
    Ok(())
}

#[export(namespace = "rngd", name = "pe-loop-16x32")]
pub async fn pe_loop_16x32() -> Result<()> {
    let _ = wasm_direct_core::builtins::clock::wall_clock_now().await?;
    run_window::<16, 32, false>()
}

#[export(namespace = "rngd", name = "pe-loop-128x32")]
pub async fn pe_loop_128x32() -> Result<()> {
    let _ = wasm_direct_core::builtins::clock::wall_clock_now().await?;
    run_window::<128, 32, false>()
}

#[export(namespace = "rngd", name = "pe-loop-128-x-256")]
pub async fn pe_loop_128x256() -> Result<()> {
    let _ = wasm_direct_core::builtins::clock::wall_clock_now().await?;
    run_window::<128, 256, false>()
}

#[export(namespace = "rngd", name = "pe-loop-128-x-4096")]
pub async fn pe_loop_128x4096() -> Result<()> {
    let _ = wasm_direct_core::builtins::clock::wall_clock_now().await?;
    run_window::<128, 4096, false>()
}

#[export(namespace = "rngd", name = "pe-loop-512-x-32")]
pub async fn pe_loop_512x32() -> Result<()> {
    let _ = wasm_direct_core::builtins::clock::wall_clock_now().await?;
    run_window::<512, 32, true>()
}

#[export(namespace = "rngd", name = "pe-loop-512-x-896")]
pub async fn pe_loop_512x896() -> Result<()> {
    let _ = wasm_direct_core::builtins::clock::wall_clock_now().await?;
    run_window::<512, 896, true>()?;
    run_window::<512, 896, true>()
}

#[export(namespace = "rngd", name = "pe-loop-reduction-16-x-16")]
pub async fn pe_loop_reduction_16x16() -> Result<()> {
    let _ = wasm_direct_core::builtins::clock::wall_clock_now().await?;
    let input = [0x3f80_u16; 16];
    let placements: [[usize; 4]; 16] = [
        [0, 1, 2, 3], [0, 2, 1, 3], [0, 1, 8, 9], [0, 8, 1, 9],
        [0, 4, 8, 12], [0, 8, 4, 12], [7, 8, 14, 15], [7, 14, 8, 15],
        [0, 1, 14, 15], [0, 14, 1, 15], [1, 2, 3, 4], [1, 3, 2, 4],
        [3, 4, 11, 12], [3, 11, 4, 12], [4, 5, 6, 7], [4, 6, 5, 7],
    ];
    let weights: [[u16; 16]; 16] = core::array::from_fn(|row| {
        let mut values = [0_u16; 16];
        let [big, one, negative_big, other_one] = placements[row];
        values[big] = 0x4b80;
        values[one] = 0x3f80;
        values[negative_big] = 0xcb80;
        values[other_one] = 0x3f80;
        values
    });
    let mut output = [0.0_f32; 16];
    let matvec = marker::<Accelerator, arch::Npu, _>(bf16_matvec_window);
    unsafe {
        matvec(input.as_ptr(), output.as_mut_ptr(), weights.as_ptr().cast(), 16, 16)
    };
    Ok(())
}

#[export(namespace = "rngd", name = "pe-loop-reduction-mirror-16-x-16")]
pub async fn pe_loop_reduction_mirror_16x16() -> Result<()> {
    let _ = wasm_direct_core::builtins::clock::wall_clock_now().await?;
    let input = [0x3f80_u16; 16];
    let placements: [[usize; 4]; 16] = [
        [0, 1, 2, 3], [0, 2, 1, 3], [0, 1, 8, 9], [0, 8, 1, 9],
        [0, 4, 8, 12], [0, 8, 4, 12], [7, 8, 14, 15], [7, 14, 8, 15],
        [0, 1, 14, 15], [0, 14, 1, 15], [1, 2, 3, 4], [1, 3, 2, 4],
        [3, 4, 11, 12], [3, 11, 4, 12], [4, 5, 6, 7], [4, 6, 5, 7],
    ];
    let weights: [[u16; 16]; 16] = core::array::from_fn(|row| {
        let mut values = [0_u16; 16];
        let [negative_big, one, big, other_one] = placements[row];
        values[negative_big] = 0xcb80;
        values[one] = 0x3f80;
        values[big] = 0x4b80;
        values[other_one] = 0x3f80;
        values
    });
    let mut output = [0.0_f32; 16];
    let matvec = marker::<Accelerator, arch::Npu, _>(bf16_matvec_window);
    unsafe {
        matvec(input.as_ptr(), output.as_mut_ptr(), weights.as_ptr().cast(), 16, 16)
    };
    Ok(())
}

#[export(namespace = "rngd", name = "pe-loop-reduction-16-x-32")]
pub async fn pe_loop_reduction_16x32() -> Result<()> {
    let _ = wasm_direct_core::builtins::clock::wall_clock_now().await?;
    let input = [0x3f80_u16; 32];
    let placements: [[usize; 4]; 16] = [
        [0, 1, 2, 3], [0, 2, 1, 3], [0, 1, 8, 9], [0, 8, 1, 9],
        [0, 4, 8, 12], [0, 8, 4, 12], [7, 8, 14, 15], [7, 14, 8, 15],
        [0, 1, 14, 15], [0, 14, 1, 15], [1, 2, 3, 4], [1, 3, 2, 4],
        [3, 4, 11, 12], [3, 11, 4, 12], [4, 5, 6, 7], [4, 6, 5, 7],
    ];
    let weights: [[u16; 32]; 16] = core::array::from_fn(|row| {
        let mut values = [0_u16; 32];
        values[0] = 0x4b80;
        let [big, one, negative_big, other_one] = placements[row];
        values[16 + big] = 0x4b80;
        values[16 + one] = 0x3f80;
        values[16 + negative_big] = 0xcb80;
        values[16 + other_one] = 0x3f80;
        values
    });
    let mut output = [0.0_f32; 16];
    let matvec = marker::<Accelerator, arch::Npu, _>(bf16_matvec_window);
    unsafe {
        matvec(input.as_ptr(), output.as_mut_ptr(), weights.as_ptr().cast(), 16, 32)
    };
    Ok(())
}
