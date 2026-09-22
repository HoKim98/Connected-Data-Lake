//! Native fetch-conversion research using one eight-element packet.
use polytime_machine_npu::arch::furiosa::rngd::{runtime::Session, task};
use std::{error::Error, time::Duration};
fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err("usage: rngd-cast-probe CHIP BOOT FIRMWARE".into());
    }
    let chip = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let fw = std::fs::read(&args[2])?;
    let mut session = Session::open(chip, &boot, &fw, Duration::from_secs(3))?;
    let integers = [-8_i32, -3, -1, 0, 1, 2, 3, 7];
    let floats = [-2_f32, -1., -0.5, 0., 0.5, 1., 2., 4.];
    for conversion in [2_u8, 4, 5, 6, 7, 8, 9, 10] {
        let (input, width, expected): (Vec<u8>, u8, Vec<u8>) = match conversion
        {
            2 => (
                vec![0xd8, 0x0f, 0x21, 0x73],
                4,
                integers.iter().flat_map(|v| v.to_le_bytes()).collect(),
            ),
            4 => (
                integers
                    .iter()
                    .map(|v| i8::try_from(*v).unwrap().cast_unsigned())
                    .collect(),
                8,
                integers.iter().flat_map(|v| v.to_le_bytes()).collect(),
            ),
            5 => (
                integers
                    .iter()
                    .flat_map(|v| i16::try_from(*v).unwrap().to_le_bytes())
                    .collect(),
                16,
                integers.iter().flat_map(|v| v.to_le_bytes()).collect(),
            ),
            6 => (
                vec![0xc0, 0xb8, 0xb0, 0, 0x30, 0x38, 0x40, 0x48],
                8,
                floats.iter().flat_map(|v| v.to_le_bytes()).collect(),
            ),
            7 => (
                vec![0xc0, 0xbc, 0xb8, 0, 0x38, 0x3c, 0x40, 0x44],
                8,
                floats.iter().flat_map(|v| v.to_le_bytes()).collect(),
            ),
            8 => (
                floats
                    .iter()
                    .flat_map(|v| {
                        u16::try_from(v.to_bits() >> 16).unwrap().to_le_bytes()
                    })
                    .collect(),
                16,
                floats.iter().flat_map(|v| v.to_le_bytes()).collect(),
            ),
            9 => (
                [
                    0xc000_u16, 0xbc00, 0xb800, 0, 0x3800, 0x3c00, 0x4000,
                    0x4400,
                ]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect(),
                16,
                floats.iter().flat_map(|v| v.to_le_bytes()).collect(),
            ),
            10 => (
                floats.iter().flat_map(|v| v.to_le_bytes()).collect(),
                32,
                floats
                    .iter()
                    .flat_map(|v| {
                        u16::try_from(v.to_bits() >> 16).unwrap().to_le_bytes()
                    })
                    .collect(),
            ),
            _ => unreachable!(),
        };
        let mut padded = [0_u8; 32];
        padded[..input.len()].copy_from_slice(&input);
        let mut code = task::tensor_copy_32(0xc010300000, 0xc010400000)?;
        let map = &mut code[1024..1376];
        map[14] = conversion;
        map[0x1c] = width;
        map[0x20..0x22].copy_from_slice(&1_u16.to_le_bytes());
        map[0x30..0x34].copy_from_slice(&i32::from(width).to_le_bytes());
        map[0x10c] = u8::try_from(expected.len())?;
        map[0x10d] = u8::try_from(expected.len())?;
        map[0x120..0x124]
            .copy_from_slice(&i32::try_from(expected.len())?.to_le_bytes());
        let mut output = [0_u8; 32];
        let status = unsafe {
            session.execute_task(
                &code,
                &[(0xc010300000, &padded), (0xc010400000, &[0; 32])],
                0xc010400000,
                &mut output,
            )
        };
        println!(
            "{}",
            serde_json::json!({"conversion": conversion, "input": input, "expected": expected, "actual": output.to_vec(), "status": format!("{status:?}"), "passed": status.is_ok() && output[..expected.len()] == expected})
        );
        if status.is_err() {
            drop(session);
            session = Session::open(chip, &boot, &fw, Duration::from_secs(3))?;
        }
    }
    Ok(())
}
