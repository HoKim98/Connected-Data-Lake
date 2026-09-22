#![cfg(feature = "std")]
use polytime_machine_npu::arch::furiosa::rngd::{
    compute::{Binary, Program},
    float::{self, Operation},
    tensor::{Activation, Dense, Plan},
};
#[test]
fn graph_rejects_invalid_inputs_before_execution() {
    let mut p = Program::new();
    let x = p.input().unwrap();
    let y = p.unary(x, Operation::Sigmoid).unwrap();
    p.outputs(&[y]).unwrap();
    assert!(p.initial_bytes(&[]).is_err());
    assert!(p.initial_bytes(&[f32::NAN]).is_err());
    assert!(p.decode_outputs(&[0; 32]).is_err());
    assert!(p.fft(&[(x, x); 3], false).is_err());
    assert!(p.fft(&[], true).is_err());
    assert!(p.csr_matvec(&[0, 2], &[0], &[x], &[x]).is_err());
    assert!(p.csr_matvec(&[0, 1], &[1], &[x], &[x]).is_err());
    assert!(p.sgd(y, &[x], 0.0).is_err());
    assert!(p.softmax(&[]).is_err());
}

#[test]
fn unsupported_nonsmooth_gradients_and_oversized_shifts_fail() {
    use polytime_machine_npu::arch::furiosa::rngd::word;
    for operation in [
        word::Operation::LeftShift(32),
        word::Operation::LogicalRightShift(255),
        word::Operation::ArithmeticRightShift(32),
        word::Operation::SaturatingLeftShift(32),
    ] {
        assert!(word::task_8(0x1000, 0x2000, operation).is_err());
    }
    let mut p = Program::new();
    let x = p.input().unwrap();
    let y = p.unary(x, Operation::Maximum(0.0)).unwrap();
    assert!(p.gradients(y, &[x]).is_err());
}
#[test]
fn output_selection_and_input_binding_preserve_order() {
    let mut p = Program::new();
    let a = p.input().unwrap();
    let b = p.input().unwrap();
    let c = p.constant(7.0).unwrap();
    p.outputs(&[c, b, a, b]).unwrap();
    let bytes = p.initial_bytes(&[2.0, -3.0]).unwrap();
    assert_eq!(p.decode_outputs(&bytes).unwrap(), [7.0, -3.0, 2.0, -3.0]);
    assert_eq!(p.chunks().len(), 0);
}
#[test]
fn fp_windows_cannot_overlap_or_wrap() {
    assert!(float::task_4(0x1000, 0x1000, Operation::Exp).is_err());
    assert!(float::task_4(u64::MAX - 31, 0x1000, Operation::Exp).is_err());
    assert!(
        float::scalar_rhs_task(0x1000, 0x2000, 0x2000, Operation::Add(0.0))
            .is_err()
    );
    assert!(
        float::scalar_rhs_task(0x1000, 0x3001, 0x2000, Operation::Add(0.0))
            .is_err()
    );
    assert!(
        float::scalar_rhs_task(0x1000, 0x3000, 0x2000, Operation::Exp).is_err()
    );
}
#[test]
fn zero_dense_weights_need_no_arithmetic_and_preserve_bias() {
    let weights = [0; 5 * 3];
    let bias = [-2.0, 0.0, 3.0];
    let plan = Plan::compile(&[Dense {
        inputs: 5,
        outputs: 3,
        weights: &weights,
        bias: Some(&bias),
        activation: Activation::None,
    }])
    .unwrap();
    assert_eq!(plan.kernels(), 0);
    assert_eq!(plan.chunks().len(), 0);
    assert!(plan.weights().is_empty());
    for (index, value) in bias.iter().enumerate() {
        assert_eq!(
            &plan.initial_tensors()[index * 32..index * 32 + 4],
            &value.to_le_bytes()
        );
    }
}
#[test]
fn gradients_accept_shared_values_and_unconnected_parameters() {
    let mut p = Program::new();
    let x = p.input().unwrap();
    let unused = p.input().unwrap();
    let loss = p.binary(x, x, Binary::Multiply).unwrap();
    let gradients = p.gradients(loss, &[x, unused]).unwrap();
    p.outputs(&[gradients[1]]).unwrap();
    assert_eq!(
        p.decode_outputs(&p.initial_bytes(&[3.0, 4.0]).unwrap())
            .unwrap(),
        [0.0]
    );
}
