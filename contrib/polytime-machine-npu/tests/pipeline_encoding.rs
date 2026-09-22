use polytime_machine_npu::arch::furiosa::rngd::{
    arithmetic::IntegerScalar, pipeline,
};

#[test]
fn pipeline_rejects_invalid_windows_without_writing_output() {
    let operations = [IntegerScalar::Affine {
        multiplier: 2,
        bias: 2,
    }; 3];
    let mut bytes = [0xa5; 3 * pipeline::INTEGER_LAYER_BYTES];
    for (source, destination, scratch) in [
        (1, 32, 64),
        (0, 33, 64),
        (0, 32, 65),
        (0, 0, 64),
        (0, 32, 0),
        (0, 32, 32),
        (0, 32, u64::MAX - 31),
    ] {
        assert!(
            pipeline::integer_8(
                source,
                destination,
                scratch,
                &operations,
                &mut bytes
            )
            .is_err()
        );
        assert!(bytes.iter().all(|byte| *byte == 0xa5));
    }
    assert!(pipeline::integer_8(0, 32, 64, &[], &mut bytes).is_err());
    let short = bytes.len() - 1;
    assert!(
        pipeline::integer_8(0, 32, 64, &operations, &mut bytes[..short])
            .is_err()
    );
    assert!(bytes.iter().all(|byte| *byte == 0xa5));
    assert_eq!(
        pipeline::integer_8(0, 32, 64, &operations, &mut bytes).unwrap(),
        bytes.len()
    );
}
