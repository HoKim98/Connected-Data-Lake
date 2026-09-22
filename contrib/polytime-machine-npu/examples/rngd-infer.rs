//! Run directly encoded BF16 dense or MLP inference on RNGD, without a vendor
//! compiler. Tensor files contain row-major little-endian BF16; outputs are
//! FP32.
use polytime_machine_npu::arch::furiosa::rngd::runtime::Session;
use std::{error::Error, time::Duration};

fn words(path: &str) -> Result<Vec<u16>, Box<dyn Error>> {
    let data = std::fs::read(path)?;
    let (pairs, remainder) = data.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err("BF16 file length must be even".into());
    }
    Ok(pairs.iter().map(|v| u16::from_le_bytes(*v)).collect())
}
fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 7 && args.len() != 8 {
        return Err("usage: rngd-infer CHIP BOOTLOADER FIRMWARE dot|mlp INPUTS FIRST_WEIGHTS [SECOND_WEIGHTS] OUTPUT; inputs are N×16 BF16, first weights 8×16 BF16, second weights 8×8 BF16, output N×8 FP32".into());
    }
    let mlp = match args[3].as_str() {
        "dot" if args.len() == 7 => false,
        "mlp" if args.len() == 8 => true,
        _ => return Err("mode/argument count mismatch".into()),
    };
    let input = words(&args[4])?;
    let (records, remainder) = input.as_chunks::<16>();
    if records.is_empty() || !remainder.is_empty() {
        return Err("inputs must contain one or more 16-BF16 records".into());
    }
    let first = words(&args[5])?;
    let (rows, remainder) = first.as_chunks::<16>();
    let first: &[[u16; 16]; 8] = rows
        .try_into()
        .map_err(|_| "first matrix must have eight rows")?;
    if !remainder.is_empty() {
        return Err("first matrix must have 128 BF16 elements".into());
    }
    let second = if mlp { Some(words(&args[6])?) } else { None };
    let second = second
        .as_deref()
        .map(|w| {
            let (rows, remainder) = w.as_chunks::<8>();
            if !remainder.is_empty() {
                return Err("second matrix must have 64 BF16 elements");
            }
            <&[[u16; 8]; 8]>::try_from(rows)
                .map_err(|_| "second matrix must have eight rows")
        })
        .transpose()?;
    let boot = std::fs::read(&args[1])?;
    let firmware = std::fs::read(&args[2])?;
    let mut session = Session::open(
        args[0].parse()?,
        &boot,
        &firmware,
        Duration::from_secs(10),
    )?;
    let mut output = Vec::with_capacity(records.len() * 32);
    for record in records {
        let result = if let Some(second) = second {
            session.mlp(record, first, second)?
        } else {
            session.matvec(record, first)?
        };
        for value in result {
            output.extend_from_slice(&value.to_le_bytes());
        }
    }
    std::fs::write(args.last().ok_or("output path missing")?, output)?;
    eprintln!(
        "RNGD inference completed: {} inputs, 8 FP32 outputs each",
        records.len()
    );
    Ok(())
}
