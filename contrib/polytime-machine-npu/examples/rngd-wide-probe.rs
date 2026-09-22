//! Bounded DPE geometry research; candidates are not a supported API.
use polytime_machine_npu::arch::furiosa::rngd::{dot, runtime::Session, tuc};
use std::{error::Error, time::Duration};
fn mov64(code: &mut [u8], offset: usize, value: u64) {
    for i in 0..4 {
        let word = (if i == 0 {
            0xd2800001
        } else {
            0xf2800001 | (u32::try_from(i).unwrap() << 21)
        }) | (u32::try_from((value >> (i * 16)) & 65535).unwrap()
            << 5);
        code[offset + i * 4..offset + i * 4 + 4]
            .copy_from_slice(&word.to_le_bytes());
    }
}
fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let chip = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let fw = std::fs::read(&args[2])?;
    let mut session = Session::open(chip, &boot, &fw, Duration::from_secs(3))?;
    let x: Vec<f32> = (0..32)
        .map(|j| f32::from(i16::try_from(j % 9).unwrap()) - 4.0)
        .collect();
    let w: Vec<f32> = (0..32)
        .map(|j| f32::from(i16::try_from((j * 5) % 11).unwrap()) - 5.0)
        .collect();
    let expected: f32 = x.iter().zip(&w).map(|(x, w)| x * w).sum();
    let bf = |v: f32| u16::try_from(v.to_bits() >> 16).unwrap().to_le_bytes();
    let input: Vec<u8> = x.iter().flat_map(|&v| bf(v)).collect();
    let mut weights = vec![0; 4096];
    for slice in (0..64).step_by(2) {
        for p in 0..32 {
            let column = (p / 16) * 16 + (p % 16) / 2 + 8 * (p % 2);
            let off = slice * 64 + p * 2;
            weights[off..off + 2].copy_from_slice(&bf(w[column]));
        }
    }
    for variant in 0..2048_u32 {
        let pop = u8::try_from(variant & 1)?;
        let shift = u8::try_from((variant >> 1) & 1)?;
        let stride = if variant & 4 == 0 { 16_i32 } else { 32 };
        let acc = if variant & 8 == 0 { 1_u32 } else { 2 };
        let flits = if variant & 16 == 0 { 2 } else { 4 };
        let rows = if variant & 32 == 0 { 2_u64 } else { 4 };
        let period = if variant & 64 == 0 { 1_u64 } else { 2 };
        let mut code = dot::task(0xc010300000, 0xc010600000, 0xc010400000)?;
        for (off, source, destination, is_weights) in [
            (1024, 0xc010300000, 0x10000000, false),
            (3328, 0xc010600000, 0x10010000, true),
        ] {
            let dma = tuc::TensorDma {
                source,
                destination,
                source_limits: [2, 64, 1, 1, 1, 1, 1, 1],
                destination_limits: [2, 64, 1, 1, 1, 1, 1, 1],
                source_strides: [
                    32,
                    if is_weights { 64 } else { 0 },
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                destination_strides: [32, 0x400000, 0, 0, 0, 0, 0, 0],
            }
            .encode()?;
            code[off..off + 256].copy_from_slice(&dma);
        }
        mov64(&mut code, 0xd0, (64_u64 << 24) | 0x10000);
        mov64(
            &mut code,
            0xf8,
            (rows << 16) | (8 << 28) | (period << 32) | (period << 48),
        );
        let c = &mut code[1536..2856];
        c[0x20..0x22].copy_from_slice(&2_u16.to_le_bytes());
        c[0x50..0x54].copy_from_slice(&2_u32.to_le_bytes());
        c[0x91] = if variant & 128 == 0 { 1 } else { 0 };
        c[0xf3] = u8::try_from((variant >> 8) & 1)?;
        c[0xf2] = u8::try_from((variant >> 10) & 1)?;
        c[0x90] = flits;
        c[0x94] = pop;
        c[0x95] = shift;
        c[0xa0..0xa2].copy_from_slice(&2_u16.to_le_bytes());
        c[0xb0..0xb4].copy_from_slice(&stride.to_le_bytes());
        c[0xe0..0xe4].copy_from_slice(
            &(0x10010000_u32 | acc | (((variant >> 9) & 1) << 24))
                .to_le_bytes(),
        );
        let mut output = [0; 32];
        let result = unsafe {
            session.execute_task(
                &code,
                &[
                    (0xc010300000, &input),
                    (0xc010600000, &weights),
                    (0xc010400000, &[0xa5; 32]),
                ],
                0xc010400000,
                &mut output,
            )
        };
        let values: Vec<_> = output
            .as_chunks::<4>()
            .0
            .iter()
            .map(|v| f32::from_le_bytes(*v))
            .collect();
        println!(
            "variant={variant} status={result:?} expected={expected} actual={values:?} MATCH={}",
            values.iter().all(|&v| v == expected)
        );
        if result.is_err() {
            drop(session);
            session = Session::open(chip, &boot, &fw, Duration::from_secs(3))?;
        }
    }
    Ok(())
}
