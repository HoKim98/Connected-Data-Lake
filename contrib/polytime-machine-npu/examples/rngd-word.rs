//! Native integer edge cases; emitted artifacts run unchanged in the VM.
use polytime_machine_npu::arch::furiosa::rngd::{
    runtime::Session,
    word::{self, Operation::*},
};
use std::{error::Error, path::Path, time::Duration};
fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let emit = args.first().is_some_and(|a| a == "--emit");
    let mut session = if emit {
        None
    } else {
        Some(Session::open(
            args[0].parse()?,
            &std::fs::read(&args[1])?,
            &std::fs::read(&args[2])?,
            Duration::from_secs(5),
        )?)
    };
    let input = [i32::MIN, -1073741825, -7, -1, 0, 1, 1073741824, i32::MAX];
    let source = 0xc010800000;
    let destination = source + 32;
    let mut ops = Vec::new();
    for shift in [0, 2, 31] {
        ops.extend([
            LeftShift(shift),
            LogicalRightShift(shift),
            ArithmeticRightShift(shift),
            SaturatingLeftShift(shift),
        ]);
    }
    for rhs in [2_i32, -3, i32::MIN, i32::MAX] {
        ops.extend([
            And(rhs.cast_unsigned()),
            Or(rhs.cast_unsigned()),
            Xor(rhs.cast_unsigned()),
            SaturatingAdd(rhs),
            Subtract(rhs),
            SaturatingSubtract(rhs),
            Minimum(rhs),
            Maximum(rhs),
        ]);
    }
    for (index, op) in ops.into_iter().enumerate() {
        let code = word::task_8(source, destination, op)?;
        let expected = input.map(|x| match op {
            And(v) => (x.cast_unsigned() & v).cast_signed(),
            Or(v) => (x.cast_unsigned() | v).cast_signed(),
            Xor(v) => (x.cast_unsigned() ^ v).cast_signed(),
            LeftShift(v) | FxpLeftShift(v) => x.wrapping_shl(u32::from(v)),
            LogicalRightShift(v) | FxpLogicalRightShift(v) => (x.cast_unsigned() >> v).cast_signed(),
            ArithmeticRightShift(v) | FxpArithmeticRightShift(v) => x >> v,
            RoundedArithmeticRightShift(v) => {
                let mask = 1_i32.wrapping_shl(u32::from(v)).wrapping_sub(1);
                let threshold = (mask >> 1) + i32::from(x < 0);
                (x >> v) + i32::from((x & mask) > threshold)
            }
            Add(v) | ClipAdd(v) => x.wrapping_add(v),
            Multiply(v) => x.wrapping_mul(v),
            FixedPointMultiply(v) => {
                if x == i32::MIN && v == i32::MIN {
                    i32::MAX
                } else {
                    i32::try_from((((i64::from(x) * i64::from(v)) >> 30) + 1) >> 1)
                        .expect("rounded Q31 product fits after sole overflow case")
                }
            }
            SaturatingLeftShift(v) => i32::try_from(
                (i64::from(x) << v)
                    .clamp(i64::from(i32::MIN), i64::from(i32::MAX)),
            )
            .expect("clamped"),
            SaturatingAdd(v) | ClipSaturatingAdd(v) => x.saturating_add(v),
            Subtract(v) => x.wrapping_sub(v),
            SaturatingSubtract(v) => x.saturating_sub(v),
            Minimum(v) => x.min(v),
            Maximum(v) => x.max(v),
        });
        let mut initial: Vec<u8> =
            input.iter().flat_map(|v| v.to_le_bytes()).collect();
        initial.resize(64, 0);
        if emit {
            let dir = Path::new(&args[1]).join(format!("word-{index}"));
            std::fs::create_dir_all(&dir)?;
            std::fs::write(dir.join("initial.bin"), initial)?;
            std::fs::write(dir.join("chunk-0.bin"), code)?;
            std::fs::write(
                dir.join("expected.json"),
                serde_json::to_vec_pretty(
                    &serde_json::json!({"name":format!("{op:?}"),"dtype":"i32","expected":expected,"output_offsets":[32,36,40,44,48,52,56,60],"operations":1}),
                )?,
            )?;
        } else {
            let mut output = [0; 32];
            unsafe {
                session.as_mut().expect("native session").execute_task(
                    &code,
                    &[(source, &initial)],
                    destination,
                    &mut output,
                )?;
            }
            let actual: Vec<_> = output
                .as_chunks::<4>()
                .0
                .iter()
                .copied()
                .map(i32::from_le_bytes)
                .collect();
            if actual != expected {
                return Err(
                    format!("{op:?}: {actual:?} != {expected:?}").into()
                );
            }
            println!(
                "{}",
                serde_json::json!({"operation":format!("{op:?}"),"input":input,"output":actual,"passed":true})
            );
        }
    }
    Ok(())
}
