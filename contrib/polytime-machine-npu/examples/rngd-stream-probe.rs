use polytime_machine_npu::arch::furiosa::rngd::runtime::Session;
use std::{error::Error, time::Duration};
fn main() -> Result<(), Box<dyn Error>> {
    let a: Vec<_> = std::env::args().skip(1).collect();
    let mut s = Session::open(
        a[0].parse()?,
        &std::fs::read(&a[1])?,
        &std::fs::read(&a[2])?,
        Duration::from_secs(10),
    )?;
    for (n, m) in [(33, 11), (128, 64), (1024, 256)] {
        let bf = |x: f32| u16::try_from(x.to_bits() >> 16).unwrap();
        let x: Vec<_> = (0..n)
            .map(|i| f32::from(i16::try_from(i % 7).unwrap()) - 3.)
            .collect();
        let w: Vec<_> = (0..m)
            .flat_map(|r| {
                (0..n).map(move |j| {
                    f32::from(i16::try_from((r * 3 + j * 5) % 11).unwrap()) - 5.
                })
            })
            .collect();
        let xb: Vec<_> = x.iter().copied().map(bf).collect();
        let wb: Vec<_> = w.iter().copied().map(bf).collect();
        let expected: Vec<f32> = w
            .chunks(n)
            .map(|row| row.iter().zip(&x).map(|(w, x)| w * x).sum())
            .collect();
        let start = std::time::Instant::now();
        let actual = s.matvec_large(&xb, &wb, m)?;
        println!(
            "shape={m}x{n} elapsed_us={} MATCH={}",
            start.elapsed().as_micros(),
            actual == expected
        );
        assert_eq!(actual, expected);
    }
    let input = [
        f32::from_bits(0x3f808000),
        f32::from_bits(0x3f818000),
        -f32::from_bits(0x3f808000),
        -f32::from_bits(0x3f818000),
        0.33333334,
        100.25,
        -100.25,
        0.0,
        core::f32::consts::PI,
    ];
    let actual = s.to_bf16(&input)?;
    let expected: Vec<_> = input
        .iter()
        .map(|v| {
            let bits = v.to_bits();
            u16::try_from(bits.wrapping_add(0x7fff + ((bits >> 16) & 1)) >> 16)
                .unwrap()
        })
        .collect();
    println!(
        "BF16_RNE expected={expected:?} actual={actual:?} MATCH={}",
        actual == expected
    );
    assert_eq!(actual, expected);
    Ok(())
}
