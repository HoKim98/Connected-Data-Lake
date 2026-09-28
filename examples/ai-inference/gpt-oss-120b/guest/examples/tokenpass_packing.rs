//! Portable MXFP4 token/pass packing fixture for the HTTP guest.

use gpt_oss_120b_guest::contraction::{mxfp4_matmul4_row_fp32, project_batch};
use wasm_direct_core::math::quantized::Mxfp4Planes;

fn components(value: f32) -> ([u16; 4], usize) {
    let mut parts = [0_u16; 4];
    let mut residual = value;
    for (index, slot) in parts.iter_mut().enumerate() {
        if residual == 0.0 {
            return (parts, index.max(1));
        }
        let bits = residual.to_bits() & 0xffff_0000;
        let exponent = bits & 0x7f80_0000;
        assert!(exponent != 0 && exponent != 0x7f80_0000);
        *slot = (bits >> 16) as u16;
        residual -= f32::from_bits(bits);
    }
    assert_eq!(residual.to_bits(), 0);
    (parts, 4)
}

fn original_schedule(
    input: &[f32], codes: &[u8], scales: &[u8],
    tokens: usize, rows: usize, columns: usize, bias: &[f32],
) -> Vec<f32> {
    let mut terms: [Vec<u16>; 4] = std::array::from_fn(|_| vec![0; input.len()]);
    let mut passes = 1;
    for (index, &value) in input.iter().enumerate() {
        let (parts, count) = components(value);
        passes = passes.max(count);
        for (pass, part) in parts.into_iter().enumerate() {
            terms[pass][index] = part;
        }
    }
    let mut output = vec![0.0_f32; tokens * rows];
    let mut batch = vec![0_u16; 4 * columns];
    let mut partial = vec![0.0_f32; 4 * rows];
    for first in (0..tokens).step_by(4) {
        let taken = (tokens - first).min(4);
        for term in terms.iter().take(passes) {
            batch.fill(0);
            batch[..taken * columns]
                .copy_from_slice(&term[first * columns..(first + taken) * columns]);
            unsafe {
                mxfp4_matmul4_row_fp32(
                    batch.as_ptr(), partial.as_mut_ptr(), codes.as_ptr(),
                    scales.as_ptr(), rows as u32, columns as u32,
                );
            }
            for token in 0..taken {
                for row in 0..rows {
                    output[(first + token) * rows + row] += partial[token * rows + row];
                }
            }
        }
    }
    for token in 0..tokens {
        for row in 0..rows {
            output[token * rows + row] += bias[row];
        }
    }
    output
}

fn main() {
    const ROWS: usize = 5;
    const COLUMNS: usize = 64;
    let blocks = ROWS * COLUMNS / 32;
    let mut codes = vec![0_u8; blocks * 16];
    let mut scales = vec![0_u8; blocks];
    for (index, byte) in codes.iter_mut().enumerate() {
        *byte = ((index * 7 % 16) | ((index * 11 % 16) << 4)) as u8;
    }
    for (index, byte) in scales.iter_mut().enumerate() {
        *byte = [123, 127, 129, 132][index % 4];
    }
    let weights = Mxfp4Planes::new(&codes, &scales).expect("compressed fixture");
    let bias = [0.125_f32, -0.25, 0.5, 0.0, 1.0];
    let patterns = [0x3f80_0000_u32, 0x3f81_0000, 0x3f81_2345];
    let mut cases = 0;
    let mut outputs = 0;
    for tokens in 1..=8 {
        for mode in 0..patterns.len() {
            let input: Vec<f32> = (0..tokens * COLUMNS)
                .map(|index| f32::from_bits(patterns[(mode + index / COLUMNS) % patterns.len()]))
                .collect();
            let expected = original_schedule(
                &input, &codes, &scales, tokens, ROWS, COLUMNS, &bias,
            );
            let mut actual = vec![0.0_f32; tokens * ROWS];
            project_batch(
                &weights, &input, Some(&bias), &mut actual,
                tokens, ROWS, COLUMNS,
            ).expect("portable projection");
            for (index, (&got, &want)) in actual.iter().zip(&expected).enumerate() {
                assert_eq!(got.to_bits(), want.to_bits(),
                    "tokens={tokens} mode={mode} output={index}");
            }
            cases += 1;
            outputs += actual.len();
        }
    }
    println!("token/pass portable bit parity: {cases} shapes, {outputs} outputs");
}
