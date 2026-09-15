use dynmodel::{consts::*, gguf::Gguf};

fn string(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u64).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
}
fn file(
    metadata: &[(&str, u32, Vec<u8>)],
    tensors: &[(&str, &[u64], u32, u64)],
    data: &[u8],
    alignment: usize,
) -> Vec<u8> {
    let mut out = Vec::from(GGUF_MAGIC);
    out.extend_from_slice(&GGUF_VERSION.to_le_bytes());
    out.extend_from_slice(&(tensors.len() as u64).to_le_bytes());
    out.extend_from_slice(&(metadata.len() as u64).to_le_bytes());
    for (key, kind, value) in metadata {
        string(&mut out, key);
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(value);
    }
    for (name, dims, kind, offset) in tensors {
        string(&mut out, name);
        out.extend_from_slice(&(dims.len() as u32).to_le_bytes());
        for dim in *dims {
            out.extend_from_slice(&dim.to_le_bytes());
        }
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
    }
    out.resize(out.len().next_multiple_of(alignment), 0);
    out.extend_from_slice(data);
    out
}

#[test]
fn mixed_types_reverse_axes_and_reject_every_truncation() {
    let mut data = Vec::new();
    for value in [1.0f32, 2.0, 3.0, 4.0, 5.0, 6.0] {
        data.extend_from_slice(&value.to_le_bytes());
    }
    data.resize(32, 0);
    data.extend_from_slice(&0x3c00u16.to_le_bytes());
    data.extend_from_slice(&0xc000u16.to_le_bytes());
    data.resize(64, 0);
    data.extend_from_slice(&0x3f80u16.to_le_bytes());
    let bytes = file(
        &[],
        &[
            ("bf", &[1], GGUF_TYPE_BF16, 64),
            ("matrix", &[3, 2], GGUF_TYPE_F32, 0),
            ("half", &[2], GGUF_TYPE_F16, 32),
        ],
        &data,
        32,
    );
    let index = Gguf::<3, 2>::new(&bytes).unwrap();
    assert_eq!(index.len(), 3);
    let matrix = index.tensor::<2>("matrix").unwrap();
    assert_eq!(matrix.dimensions(), &[2, 3]);
    let mut values = [0.0; 6];
    matrix.decode_into(&mut values).unwrap();
    assert_eq!(values, [1., 2., 3., 4., 5., 6.]);
    assert_eq!(
        index.tensor::<1>("half").unwrap().weights().get(1),
        Some(-2.)
    );
    assert_eq!(index.tensor::<1>("bf").unwrap().weights().get(0), Some(1.));
    assert!(index.tensor::<1>("matrix").is_none());
    assert!(Gguf::<2, 2>::new(&bytes).is_none());
    assert!(Gguf::<3, 1>::new(&bytes).is_none());
    for length in 0..bytes.len() {
        assert!(
            Gguf::<3, 2>::new(&bytes[..length]).is_none(),
            "prefix {length}"
        );
    }
}

#[test]
fn malformed_descriptors_and_offsets_are_rejected() {
    for tensors in [
        vec![
            ("x", &[1][..], GGUF_TYPE_F32, 0),
            ("x", &[1][..], GGUF_TYPE_F32, 32),
        ],
        vec![
            ("x", &[9][..], GGUF_TYPE_F32, 0),
            ("y", &[1][..], GGUF_TYPE_F32, 32),
        ],
        vec![("x", &[1][..], GGUF_TYPE_F32, 1)],
        vec![("x", &[1][..], GGUF_TYPE_F32, u64::MAX)],
        vec![("x", &[u64::MAX, 2][..], GGUF_TYPE_F32, 0)],
        vec![("x", &[1][..], 2, 0)],
        vec![("", &[1][..], GGUF_TYPE_F32, 0)],
    ] {
        assert!(
            Gguf::<4, 4>::new(&file(&[], &tensors, &[0; 64], 32)).is_none()
        );
    }
    let mut bytes = file(&[], &[("x", &[1], GGUF_TYPE_F32, 0)], &[0; 4], 32);
    bytes[4..8].copy_from_slice(&GGUF_VERSION.to_be_bytes());
    assert!(Gguf::<1, 1>::new(&bytes).is_none());
    let name = "x".repeat(GGUF_NAME_BYTES + 1);
    assert!(
        Gguf::<1, 1>::new(&file(
            &[],
            &[(&name, &[1], GGUF_TYPE_F32, 0)],
            &[0; 4],
            32
        ))
        .is_none()
    );
}

#[test]
fn metadata_arrays_have_explicit_depth_and_count_bounds() {
    let mut leaf = Vec::new();
    string(&mut leaf, "test");
    let mut inner = Vec::from(GGUF_VALUE_STRING.to_le_bytes());
    inner.extend_from_slice(&1u64.to_le_bytes());
    inner.extend_from_slice(&leaf);
    let mut outer = Vec::from(GGUF_VALUE_ARRAY.to_le_bytes());
    outer.extend_from_slice(&1u64.to_le_bytes());
    outer.extend_from_slice(&inner);
    let bytes =
        file(&[("general.tags", GGUF_VALUE_ARRAY, outer)], &[], &[], 32);
    assert!(Gguf::<0, 0, 1, 2>::new(&bytes).unwrap().is_empty());
    assert!(Gguf::<0, 0, 1, 1>::new(&bytes).is_none());
    assert!(Gguf::<0, 0, 0, 2>::new(&bytes).is_none());
    let mut malformed = Vec::from(GGUF_VALUE_STRING.to_le_bytes());
    malformed.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(
        Gguf::<0, 0, 1>::new(&file(
            &[("general.tags", GGUF_VALUE_ARRAY, malformed)],
            &[],
            &[],
            32
        ))
        .is_none()
    );
    let mut unknown = Vec::from(99u32.to_le_bytes());
    unknown.extend_from_slice(&0u64.to_le_bytes());
    assert!(
        Gguf::<0, 0, 1>::new(&file(
            &[("general.tags", GGUF_VALUE_ARRAY, unknown)],
            &[],
            &[],
            32
        ))
        .is_none()
    );
}

#[test]
fn metadata_keys_boolean_and_alignment_are_checked() {
    for metadata in [
        vec![(
            "general.alignment",
            GGUF_VALUE_U32,
            0u32.to_le_bytes().to_vec(),
        )],
        vec![(
            "general.alignment",
            GGUF_VALUE_U32,
            3u32.to_le_bytes().to_vec(),
        )],
        vec![("general.alignment", GGUF_VALUE_BOOL, vec![1])],
        vec![("x", GGUF_VALUE_BOOL, vec![2])],
        vec![
            ("x", GGUF_VALUE_BOOL, vec![1]),
            ("x", GGUF_VALUE_BOOL, vec![0]),
        ],
        vec![("bad..key", GGUF_VALUE_BOOL, vec![0])],
        vec![("Upper", GGUF_VALUE_BOOL, vec![0])],
    ] {
        assert!(Gguf::<0, 0, 2>::new(&file(&metadata, &[], &[], 32)).is_none());
    }
    let metadata = [(
        "general.alignment",
        GGUF_VALUE_U32,
        64u32.to_le_bytes().to_vec(),
    )];
    let bytes = file(
        &metadata,
        &[("x", &[1], GGUF_TYPE_F32, 0)],
        &1f32.to_le_bytes(),
        64,
    );
    assert_eq!(
        Gguf::<1, 1>::new(&bytes)
            .unwrap()
            .tensor::<1>("x")
            .unwrap()
            .weights()
            .get(0),
        Some(1.)
    );
}

#[test]
fn alignment_accepts_non_power_of_two_multiples_of_eight() {
    let metadata = [(
        "general.alignment",
        GGUF_VALUE_U32,
        24u32.to_le_bytes().to_vec(),
    )];
    let bytes = file(
        &metadata,
        &[("x", &[1], GGUF_TYPE_F32, 0)],
        &1f32.to_le_bytes(),
        24,
    );
    assert_eq!(
        Gguf::<1, 1>::new(&bytes)
            .unwrap()
            .tensor::<1>("x")
            .unwrap()
            .weights()
            .get(0),
        Some(1.)
    );
    let metadata = [(
        "general.alignment",
        GGUF_VALUE_U32,
        4u32.to_le_bytes().to_vec(),
    )];
    assert!(Gguf::<1, 1>::new(&file(&metadata, &[], &[], 4)).is_none());
}

#[test]
fn scalar_empty_shapes_and_header_padding() {
    let bytes = file(
        &[],
        &[
            ("scalar", &[], GGUF_TYPE_F32, 0),
            ("empty", &[0, usize::MAX as u64], GGUF_TYPE_F32, 0),
        ],
        &1f32.to_le_bytes(),
        GGUF_ALIGNMENT,
    );
    let index = Gguf::<2, 2>::new(&bytes).unwrap();
    assert_eq!(
        index.tensor::<0>("scalar").unwrap().weights().get(0),
        Some(1.)
    );
    assert!(index.tensor::<2>("empty").unwrap().weights().is_empty());
    let mut empty = file(&[], &[], &[], GGUF_ALIGNMENT);
    assert!(Gguf::<0, 0>::new(&empty).unwrap().is_empty());
    *empty.last_mut().unwrap() = 1;
    assert!(Gguf::<0, 0>::new(&empty).is_none());
}

#[test]
fn quantized_payloads_require_version_and_complete_rows() {
    let metadata = [(
        "general.quantization_version",
        GGUF_VALUE_U32,
        GGUF_QUANTIZATION_VERSION.to_le_bytes().to_vec(),
    )];
    for (kind, width) in [(GGUF_TYPE_Q4_0, 18), (GGUF_TYPE_Q8_0, 34)] {
        let mut block = vec![0; width];
        block[..2].copy_from_slice(&0x4000u16.to_le_bytes());
        block[2..].fill(if kind == GGUF_TYPE_Q4_0 { 0x99 } else { 1 });
        let bytes = file(
            &metadata,
            &[("x", &[32, 1], kind, 0)],
            &block,
            GGUF_ALIGNMENT,
        );
        let index = Gguf::<1, 2>::new(&bytes).unwrap();
        let payload = index.tensor::<2>("x").unwrap();
        assert_eq!(payload.dimensions(), &[1, 32]);
        let mut output = [0f32; 32];
        payload.decode_into(&mut output).unwrap();
        assert_eq!(output, [2.; 32]);
        assert!(
            Gguf::<1, 2>::new(&file(
                &[],
                &[("x", &[32, 1], kind, 0)],
                &block,
                32
            ))
            .is_none()
        );
        assert!(
            Gguf::<1, 2>::new(&file(
                &metadata,
                &[("x", &[16, 2], kind, 0)],
                &block,
                32
            ))
            .is_none()
        );
        assert!(Gguf::<1, 2>::new(&bytes[..bytes.len() - 1]).is_none());
    }
}

#[test]
fn common_source_payload_outlives_the_gguf_index() {
    use dynmodel::source::Source;
    let bytes = file(
        &[],
        &[("x", &[1], GGUF_TYPE_F32, 0)],
        &2.5f32.to_le_bytes(),
        GGUF_ALIGNMENT,
    );
    let payload = {
        let mut source = Gguf::<1, 1>::new(&bytes).unwrap();
        assert!(Source::tensor::<1>(&mut source, "missing").is_none());
        Source::tensor::<1>(&mut source, "x").unwrap()
    };
    assert_eq!(payload.weights().get(0), Some(2.5));
}
