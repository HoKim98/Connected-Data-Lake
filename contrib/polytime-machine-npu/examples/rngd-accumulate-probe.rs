//! Research candidates for eight distinct persistent DPE accumulators.
//! Results are observations, not supported execution modes.
use polytime_machine_npu::arch::furiosa::rngd::{dot, runtime::Session};
use std::{error::Error, time::Duration};
fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let chip = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let fw = std::fs::read(&args[2])?;
    let mut session = Session::open(chip, &boot, &fw, Duration::from_secs(3))?;
    let x: [f32; 32] =
        std::array::from_fn(|j| f32::from(u16::try_from(j % 9).unwrap()) - 4.0);
    let w: [[f32; 32]; 8] = std::array::from_fn(|r| {
        std::array::from_fn(|j| {
            f32::from(u16::try_from((r * 3 + j * 5) % 11).unwrap()) - 5.0
        })
    });
    let expected: [f32; 8] =
        w.map(|row| row.iter().zip(x).map(|(&a, b)| a * b).sum());
    let input: Vec<_> = x
        .iter()
        .flat_map(|v| u16::try_from(v.to_bits() >> 16).unwrap().to_le_bytes())
        .collect();
    let mut packed = Vec::new();
    for block in 0..2 {
        let matrix = std::array::from_fn(|r| {
            std::array::from_fn(|j| {
                u16::try_from(w[r][block * 16 + j].to_bits() >> 16).unwrap()
            })
        });
        packed.extend(dot::pack_weights(&matrix));
    }
    for variant in 0..32_u32 {
        let mut first = dot::task(0xc010300000, 0xc010600000, 0xc010400000)?;
        for (out, value) in
            first[0x27c..0x288].as_chunks_mut::<4>().0.iter_mut().zip([
                0xb5000040_u32,
                0x14000000 | ((3584 - 0x280) / 4),
                0xd61f0120,
            ])
        {
            out.copy_from_slice(&value.to_le_bytes());
        }
        let mut second = dot::task(0xc010300020, 0xc010600800, 0xc010400000)?;
        let map = &mut second[1536..2856];
        let acc = 0x10000
            | (if variant & 4 == 0 { 1 } else { 2 })
            | ((variant & 1) << 24)
            | (((variant >> 1) & 1) << 28);
        map[0xe0..0xe4].copy_from_slice(&acc.to_le_bytes());
        map[0x8c..0x90].copy_from_slice(
            &(if variant & 8 == 0 { 0_u32 } else { 8 }).to_le_bytes(),
        );
        map[0xf2] = u8::try_from((variant >> 4) & 1)?;
        let code = [first.as_slice(), second.as_slice()].concat();
        let mut output = [0; 32];
        let status = unsafe {
            session.execute_task(
                &code,
                &[
                    (0xc010300000, &input),
                    (0xc010600000, &packed),
                    (0xc010400000, &[0; 32]),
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
            "variant={variant} status={status:?} expected={expected:?} actual={values:?} MATCH={}",
            status.is_ok() && values == expected
        );
        if status.is_err() {
            drop(session);
            session = Session::open(chip, &boot, &fw, Duration::from_secs(3))?;
        }
    }
    Ok(())
}
