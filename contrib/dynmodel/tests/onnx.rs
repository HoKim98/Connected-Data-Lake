use dynmodel::onnx::Onnx;

fn varint(mut value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    while value >= 128 {
        bytes.push((value as u8 & 127) | 128);
        value >>= 7;
    }
    bytes.push(value as u8);
    bytes
}
fn scalar(field: u64, value: u64) -> Vec<u8> {
    let mut bytes = varint(field << 3);
    bytes.extend(varint(value));
    bytes
}
fn message(field: u64, payload: &[u8]) -> Vec<u8> {
    let mut bytes = varint((field << 3) | 2);
    bytes.extend(varint(payload.len() as u64));
    bytes.extend(payload);
    bytes
}
fn tensor(name: &str, dtype: u64, data: &[u8]) -> Vec<u8> {
    let mut bytes = scalar(2, dtype);
    bytes.extend(message(8, name.as_bytes()));
    bytes.extend(message(9, data));
    bytes
}
fn model(tensors: &[Vec<u8>]) -> Vec<u8> {
    let graph: Vec<_> = tensors
        .iter()
        .flat_map(|tensor| message(5, tensor))
        .collect();
    let mut bytes = scalar(1, 10);
    bytes.extend(message(7, &graph));
    bytes
}

#[test]
fn raw_initializers_decode_with_packed_and_unpacked_dimensions() {
    let mut a = tensor(
        "a",
        1,
        &[0, 0, 128, 63, 0, 0, 0, 64, 0, 0, 64, 64, 0, 0, 128, 64],
    );
    a.extend(scalar(1, 2));
    a.extend(message(1, &[2]));
    let mut b = tensor("b", 16, &[0x80, 0xbf]);
    b.extend(message(1, &[1]));
    let c = tensor("c", 10, &[0, 0x38]);
    let bytes = model(&[a, b, c]);
    let model = Onnx::new(&bytes).unwrap();
    let mut output = [0.0; 4];
    model
        .tensor::<2>("a")
        .unwrap()
        .decode_into(&mut output)
        .unwrap();
    assert_eq!(output, [1.0, 2.0, 3.0, 4.0]);
    assert_eq!(model.tensor::<1>("b").unwrap().weights().get(0), Some(-1.0));
    assert_eq!(model.tensor::<0>("c").unwrap().weights().get(0), Some(0.5));
    assert!(model.tensor::<1>("a").is_none());
    assert!(model.tensor::<2>("missing").is_none());
    for end in 0..bytes.len() {
        assert!(
            Onnx::new(&bytes[..end])
                .and_then(|model| model.tensor::<0>("c"))
                .is_none()
        );
    }
}

#[test]
fn ambiguous_unsupported_and_invalid_tensor_encodings_are_rejected() {
    let base = tensor("a", 1, &[0; 4]);
    let mut variants = Vec::new();
    for field in [2, 8, 9] {
        let mut bad = base.clone();
        bad.extend(if field == 2 {
            scalar(field, 1)
        } else {
            message(field, b"a")
        });
        variants.push(bad);
    }
    for field in [3, 4, 5, 6, 7, 10, 11, 13] {
        let mut bad = base.clone();
        bad.extend(message(field, &[]));
        variants.push(bad);
    }
    let mut external = base.clone();
    external.extend(scalar(14, 1));
    variants.push(external);
    let mut negative = base.clone();
    negative.extend(scalar(1, u64::MAX));
    variants.push(negative);
    let mut overflow = base.clone();
    overflow.extend(message(1, &[0xff; 11]));
    variants.push(overflow);
    for bad in variants {
        let bytes = model(&[bad]);
        assert!(Onnx::new(&bytes).unwrap().tensor::<0>("a").is_none());
    }
    let bytes = model(&[base.clone(), base]);
    assert!(Onnx::new(&bytes).unwrap().tensor::<0>("a").is_none());
    let bytes = model(&[tensor("a", 16, &[0; 3])]);
    assert!(Onnx::new(&bytes).unwrap().tensor::<0>("a").is_none());
}

#[test]
fn malformed_protobuf_keys_lengths_and_varints_are_rejected() {
    for bytes in [
        vec![0],
        vec![0x3a, 0xff],
        vec![0x3a, 1],
        vec![0xff; 11],
        vec![0x3b],
        [vec![0xff; 9], vec![2]].concat(),
        [message(7, &[]), message(7, &[])].concat(),
    ] {
        assert!(Onnx::new(&bytes).is_none());
    }
}

#[test]
fn empty_tensor_without_raw_data_has_zero_cardinality() {
    let mut value = scalar(2, 1);
    value.extend(message(8, b"empty"));
    value.extend(scalar(1, 0));
    let bytes = model(&[value]);
    assert!(
        Onnx::new(&bytes)
            .unwrap()
            .tensor::<1>("empty")
            .unwrap()
            .weights()
            .is_empty()
    );
}

fn external(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut bytes = scalar(2, 1);
    bytes.extend(message(8, b"external"));
    bytes.extend(scalar(14, 1));
    for &(key, value) in entries {
        let mut pair = message(1, key.as_bytes());
        pair.extend(message(2, value.as_bytes()));
        bytes.extend(message(13, &pair));
    }
    bytes
}

#[test]
fn external_offsets_and_optional_lengths_resolve_borrowed_bytes() {
    let source = [0xff, 0xff, 0, 0, 128, 63, 0xff];
    let bytes = model(&[external(&[
        ("location", "weights/data.bin"),
        ("offset", "2"),
        ("length", "4"),
    ])]);
    let onnx = Onnx::new(&bytes).unwrap();
    assert!(onnx.tensor::<0>("external").is_none());
    let payload = onnx
        .tensor_with::<0>("external", |name| {
            assert_eq!(name, "weights/data.bin");
            Some(source.as_slice())
        })
        .unwrap();
    assert_eq!(payload.weights().get(0), Some(1.0));
    let bytes = model(&[external(&[("location", "weights"), ("offset", "2")])]);
    assert_eq!(
        Onnx::new(&bytes)
            .unwrap()
            .tensor_with::<0>("external", |_| Some(&source[..6]))
            .unwrap()
            .weights()
            .get(0),
        Some(1.0)
    );
    let bytes = model(&[external(&[("location", "weights")])]);
    assert_eq!(
        Onnx::new(&bytes)
            .unwrap()
            .tensor_with::<0>("external", |_| Some(&source[2..6]))
            .unwrap()
            .weights()
            .get(0),
        Some(1.0)
    );
}

#[test]
fn external_metadata_and_out_of_bounds_ranges_are_rejected() {
    for entries in [
        vec![("location", "../weights")],
        vec![("location", "/weights")],
        vec![("location", "C:\\weights")],
        vec![("location", "a/../../weights")],
        vec![("location", "a"), ("location", "b")],
        vec![("location", "a"), ("offset", "-1")],
        vec![("location", "a"), ("offset", "184467440737095516160")],
        vec![("location", "a"), ("length", "4"), ("length", "4")],
        vec![("location", "a"), ("checksum", "unverified")],
        vec![("offset", "0")],
    ] {
        let bytes = model(&[external(&entries)]);
        let mut called = false;
        assert!(
            Onnx::new(&bytes)
                .unwrap()
                .tensor_with::<0>("external", |_| {
                    called = true;
                    Some(&[0; 4])
                })
                .is_none()
        );
        assert!(!called);
    }
    for entries in [
        vec![("location", "a"), ("offset", "5")],
        vec![("location", "a"), ("length", "5")],
        vec![
            ("location", "a"),
            ("offset", "18446744073709551615"),
            ("length", "4"),
        ],
    ] {
        let bytes = model(&[external(&entries)]);
        assert!(
            Onnx::new(&bytes)
                .unwrap()
                .tensor_with::<0>("external", |_| Some(&[0; 4]))
                .is_none()
        );
    }
}

#[test]
fn raw_and_external_storage_cannot_be_combined() {
    let mut value = external(&[("location", "weights")]);
    value.extend(message(9, &[0; 4]));
    let bytes = model(&[value]);
    assert!(
        Onnx::new(&bytes)
            .unwrap()
            .tensor_with::<0>("external", |_| Some(&[0; 4]))
            .is_none()
    );
}

#[test]
fn common_sources_retain_payloads_and_external_reader_state() {
    use dynmodel::source::{ExternalOnnx, Source};
    let data = 2.5f32.to_le_bytes();
    let inline = model(&[tensor("x", 1, &data)]);
    let payload = {
        let mut source = Onnx::new(&inline).unwrap();
        Source::tensor::<0>(&mut source, "x").unwrap()
    };
    assert_eq!(payload.weights().get(0), Some(2.5));
    let bytes = model(&[external(&[("location", "weights")])]);
    let mut calls = 0;
    let payload = {
        let mut source = ExternalOnnx {
            model: Onnx::new(&bytes).unwrap(),
            read: |name: &str| {
                calls += 1;
                (name == "weights").then_some(data.as_slice())
            },
        };
        Source::tensor::<0>(&mut source, "external").unwrap()
    };
    assert_eq!(calls, 1);
    assert_eq!(payload.weights().get(0), Some(2.5));
}
