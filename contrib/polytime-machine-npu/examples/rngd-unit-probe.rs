//! Bounded native candidate checks for additional vector units.
use polytime_machine_npu::arch::furiosa::rngd::{
    arithmetic::IntegerScalar, runtime::Session, task, vector,
};
use std::{error::Error, time::Duration};
fn main() -> Result<(), Box<dyn Error>> {
    let a: Vec<_> = std::env::args().skip(1).collect();
    let mut npu = Session::open(
        a[0].parse()?,
        &std::fs::read(&a[1])?,
        &std::fs::read(&a[2])?,
        Duration::from_secs(4),
    )?;
    for (name, cluster, unit, route, shift, io_shift, io_code, modes) in [
        ("and", 0x20, 0x28, 1, 0, 20, 6, 1),
        ("or", 0x20, 0x40, 2, 4, 20, 6, 1),
        ("xor", 0x20, 0x58, 3, 8, 20, 6, 1),
        ("logic-left", 0x20, 0x70, 4, 12, 20, 6, 1),
        ("logic-right", 0x20, 0x88, 5, 16, 20, 6, 2),
        ("fxp-add", 0xa0, 0xa8, 1, 0, 16, 5, 4),
        ("fxp-left", 0xa0, 0xc0, 2, 4, 16, 5, 2),
        ("fxp-mul", 0xa0, 0xd8, 3, 8, 16, 5, 2),
        ("fxp-right", 0xa0, 0xf0, 4, 12, 16, 5, 3),
        ("clip-add", 0x1c8, 0x1d0, 1, 0, 12, 4, 3),
        ("clip-max", 0x1c8, 0x1e8, 2, 4, 12, 4, 4),
        ("clip-min", 0x1c8, 0x200, 3, 8, 12, 4, 4),
    ] {
        for floating in [false, true] {
            if floating && !name.starts_with("clip") {
                continue;
            }
            for mode in 1..=modes {
                let mut code = task::integer_scalar_8(
                    0xc010300000,
                    0xc010400000,
                    IntegerScalar::Add(0),
                )?;
                let mut ar = vector::arithmetic_defaults();
                ar[cluster..cluster + 8].copy_from_slice(
                    &((u64::try_from(route)? << io_shift)
                        | (u64::try_from(io_code)? << shift))
                        .to_le_bytes(),
                );
                ar[unit..unit + 8].copy_from_slice(
                    &(0xf0000100_u64 | u64::try_from(mode)?).to_le_bytes(),
                );
                ar[unit + 8..unit + 12].copy_from_slice(
                    &(if floating { 2_f32.to_bits() } else { 2_u32 })
                        .to_le_bytes(),
                );
                code[1024 + 0x230..2344].copy_from_slice(&ar);
                let input = if floating {
                    [-7_f32, -1., 0., 1., 2., 3., 16., 127.]
                        .iter()
                        .flat_map(|v| v.to_le_bytes())
                        .collect::<Vec<_>>()
                } else {
                    [
                        -2147483648_i32,
                        -1073741825,
                        -7,
                        -1,
                        0,
                        1,
                        1073741824,
                        2147483647,
                    ]
                    .iter()
                    .flat_map(|v| v.to_le_bytes())
                    .collect()
                };
                let mut output = [0; 32];
                unsafe {
                    npu.execute_task(
                        &code,
                        &[(0xc010300000, &input)],
                        0xc010400000,
                        &mut output,
                    )
                }?;
                if floating {
                    println!(
                        "unit={name} floating=true mode={mode} output={:?}",
                        output
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .map(|v| f32::from_le_bytes(*v))
                            .collect::<Vec<_>>()
                    );
                } else {
                    println!(
                        "unit={name} floating=false mode={mode} output={:?}",
                        output
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .map(|v| i32::from_le_bytes(*v))
                            .collect::<Vec<_>>()
                    );
                }
            }
        }
    }
    // The public ternary operation is stream * operand0 + operand1.
    // FMA's 32-byte slot has room for three operand pairs. Locate reg0's
    // second operand with distinct constants, without assuming its layout.
    for mode in [3_u64, 4] {
        for second in [12, 16, 20] {
            let mut code = task::integer_scalar_8(
                0xc010300000,
                0xc010400000,
                IntegerScalar::Add(0),
            )?;
            let mut ar = vector::arithmetic_defaults();
            ar[0x108..0x110].copy_from_slice(&0x100006_u64.to_le_bytes());
            ar[0x110..0x118]
                .copy_from_slice(&(0xf0000100 | mode).to_le_bytes());
            ar[0x118..0x11c].copy_from_slice(&2_f32.to_le_bytes());
            ar[0x110 + second..0x114 + second]
                .copy_from_slice(&3_f32.to_le_bytes());
            code[1024 + 0x230..2344].copy_from_slice(&ar);
            let input: Vec<_> = [-7_f32, -1., 0., 1., 2., 3., 16., 127.]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect();
            let mut output = [0; 32];
            unsafe {
                npu.execute_task(
                    &code,
                    &[(0xc010300000, &input)],
                    0xc010400000,
                    &mut output,
                )?;
            }
            let values: Vec<_> = output
                .as_chunks::<4>()
                .0
                .iter()
                .map(|v| f32::from_le_bytes(*v))
                .collect();
            println!(
                "fma mode={mode} second_offset={second} output={values:?}"
            );
        }
    }
    Ok(())
}
