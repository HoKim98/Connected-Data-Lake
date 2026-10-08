//! One bounded BF16 matrix window entered through the PolyASM64 Work lane.

#![feature(type_alias_impl_trait)]
#![no_std]

use polyasm::property::{Accelerator, arch, marker};
use wasm_direct_core::{export, result::Result};

use self::consts::REDUCTION_PLACEMENTS;

mod consts;

/// Direct row-major BF16 contraction with the same bounded five-register ABI
/// as the GPT and Qwen production marker.
///
/// # Safety
///
/// `input` holds `columns` values, `weights` holds `rows * columns` values and
/// `output` holds `rows` values, each readable or writable for the call.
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

/// Direct row-major BF16 contraction of up to 512 rows: the five-register ABI
/// of [`bf16_matvec_window`] with a wider row bound, a leaf of its own.
///
/// # Safety
///
/// `input` holds `columns` values, `weights` holds `rows * columns` values and
/// `output` holds `rows` values, each readable or writable for the call.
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

/// Runs one generated `ROWS` x `COLUMNS` window through the marked NPU leaf,
/// the wide one when `WIDE` holds.
fn run_window<const ROWS: usize, const COLUMNS: usize, const WIDE: bool>()
-> Result<()> {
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
                input.as_ptr(),
                output.as_mut_ptr(),
                weights.as_ptr().cast(),
                ROWS as u32,
                COLUMNS as u32,
            )
        };
    } else {
        let matvec = marker::<Accelerator, arch::Npu, _>(bf16_matvec_window);
        unsafe {
            matvec(
                input.as_ptr(),
                output.as_mut_ptr(),
                weights.as_ptr().cast(),
                ROWS as u32,
                COLUMNS as u32,
            )
        };
    }
    Ok(())
}

/// Runs one 16 x 32 window.
#[export(namespace = "rngd", name = "pe-loop-16x32")]
pub async fn pe_loop_16x32() -> Result<()> {
    let _ = wasm_direct_core::builtins::clock::wall_clock_now().await?;
    run_window::<16, 32, false>()
}

/// Runs one 128 x 32 window.
#[export(namespace = "rngd", name = "pe-loop-128x32")]
pub async fn pe_loop_128x32() -> Result<()> {
    let _ = wasm_direct_core::builtins::clock::wall_clock_now().await?;
    run_window::<128, 32, false>()
}

/// Runs one 128 x 256 window.
#[export(namespace = "rngd", name = "pe-loop-128-x-256")]
pub async fn pe_loop_128x256() -> Result<()> {
    let _ = wasm_direct_core::builtins::clock::wall_clock_now().await?;
    run_window::<128, 256, false>()
}

/// Runs one 128 x 4096 window.
#[export(namespace = "rngd", name = "pe-loop-128-x-4096")]
pub async fn pe_loop_128x4096() -> Result<()> {
    let _ = wasm_direct_core::builtins::clock::wall_clock_now().await?;
    run_window::<128, 4096, false>()
}

/// Runs one 512 x 32 window through the wide leaf.
#[export(namespace = "rngd", name = "pe-loop-512-x-32")]
pub async fn pe_loop_512x32() -> Result<()> {
    let _ = wasm_direct_core::builtins::clock::wall_clock_now().await?;
    run_window::<512, 32, true>()
}

/// Runs two 512 x 896 windows through the wide leaf.
#[export(namespace = "rngd", name = "pe-loop-512-x-896")]
pub async fn pe_loop_512x896() -> Result<()> {
    let _ = wasm_direct_core::builtins::clock::wall_clock_now().await?;
    run_window::<512, 896, true>()?;
    run_window::<512, 896, true>()
}

/// Runs one 16 x 16 window whose rows cancel two large terms around
/// two ones, the large positive term first.
#[export(namespace = "rngd", name = "pe-loop-reduction-16-x-16")]
pub async fn pe_loop_reduction_16x16() -> Result<()> {
    let _ = wasm_direct_core::builtins::clock::wall_clock_now().await?;
    let input = [0x3f80_u16; 16];
    let weights: [[u16; 16]; 16] = core::array::from_fn(|row| {
        let mut values = [0_u16; 16];
        let [big, one, negative_big, other_one] = REDUCTION_PLACEMENTS[row];
        values[big] = 0x4b80;
        values[one] = 0x3f80;
        values[negative_big] = 0xcb80;
        values[other_one] = 0x3f80;
        values
    });
    let mut output = [0.0_f32; 16];
    let matvec = marker::<Accelerator, arch::Npu, _>(bf16_matvec_window);
    unsafe {
        matvec(
            input.as_ptr(),
            output.as_mut_ptr(),
            weights.as_ptr().cast(),
            16,
            16,
        )
    };
    Ok(())
}

/// Runs one 16 x 16 window whose rows cancel two large terms around
/// two ones, the large negative term first.
#[export(namespace = "rngd", name = "pe-loop-reduction-mirror-16-x-16")]
pub async fn pe_loop_reduction_mirror_16x16() -> Result<()> {
    let _ = wasm_direct_core::builtins::clock::wall_clock_now().await?;
    let input = [0x3f80_u16; 16];
    let weights: [[u16; 16]; 16] = core::array::from_fn(|row| {
        let mut values = [0_u16; 16];
        let [negative_big, one, big, other_one] = REDUCTION_PLACEMENTS[row];
        values[negative_big] = 0xcb80;
        values[one] = 0x3f80;
        values[big] = 0x4b80;
        values[other_one] = 0x3f80;
        values
    });
    let mut output = [0.0_f32; 16];
    let matvec = marker::<Accelerator, arch::Npu, _>(bf16_matvec_window);
    unsafe {
        matvec(
            input.as_ptr(),
            output.as_mut_ptr(),
            weights.as_ptr().cast(),
            16,
            16,
        )
    };
    Ok(())
}

/// Runs one 16 x 32 window: a large leading term, then the cancelling
/// rows of the 16 x 16 reduction.
#[export(namespace = "rngd", name = "pe-loop-reduction-16-x-32")]
pub async fn pe_loop_reduction_16x32() -> Result<()> {
    let _ = wasm_direct_core::builtins::clock::wall_clock_now().await?;
    let input = [0x3f80_u16; 32];
    let weights: [[u16; 32]; 16] = core::array::from_fn(|row| {
        let mut values = [0_u16; 32];
        values[0] = 0x4b80;
        let [big, one, negative_big, other_one] = REDUCTION_PLACEMENTS[row];
        values[16 + big] = 0x4b80;
        values[16 + one] = 0x3f80;
        values[16 + negative_big] = 0xcb80;
        values[16 + other_one] = 0x3f80;
        values
    });
    let mut output = [0.0_f32; 16];
    let matvec = marker::<Accelerator, arch::Npu, _>(bf16_matvec_window);
    unsafe {
        matvec(
            input.as_ptr(),
            output.as_mut_ptr(),
            weights.as_ptr().cast(),
            16,
            32,
        )
    };
    Ok(())
}
