use dynmodel::safetensors::Safetensors;

fn file(header: &str, data: &[u8]) -> Vec<u8> {
    let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
    bytes.extend_from_slice(header.as_bytes());
    bytes.extend_from_slice(data);
    bytes
}

#[test]
fn named_mixed_dtypes_metadata_escapes_and_empty_shapes() {
    let bytes = file(
        r#"{
        "b":{"shape":[1],"data_offsets":[4,6],"dtype":"BF16"},
        "\u0061\ud83d\ude00":{"dtype":"F32","shape":[],"data_offsets":[0,4]},
        "empty":{"dtype":"F16","shape":[0,3],"data_offsets":[0,0]},
        "__metadata__":{"format":"pt","note":"line\nquote\""},
        "h":{"dtype":"F16","shape":[1],"data_offsets":[6,8]}
    }   "#,
        &[0, 0, 128, 63, 0, 64, 0, 188],
    );
    let index = Safetensors::new(&bytes).unwrap().index::<8, 4>().unwrap();
    assert_eq!(index.len(), 4);
    assert_eq!(
        index.tensor::<0>("a😀").unwrap().weights().get(0),
        Some(1.0)
    );
    assert_eq!(index.tensor::<1>("b").unwrap().weights().get(0), Some(2.0));
    assert_eq!(index.tensor::<1>("h").unwrap().weights().get(0), Some(-1.0));
    assert!(index.tensor::<2>("empty").unwrap().weights().is_empty());
    assert!(index.tensor::<1>("a😀").is_none());
    assert!(index.tensor::<1>("missing").is_none());
    assert!(Safetensors::new(&bytes).unwrap().index::<2, 4>().is_none());
    assert!(Safetensors::new(&bytes).unwrap().index::<8, 1>().is_none());
    for end in 0..bytes.len() {
        assert!(
            Safetensors::new(&bytes[..end])
                .and_then(|file| file.index::<8, 4>())
                .is_none()
        );
    }
}

#[test]
fn malformed_and_ambiguous_headers_are_rejected() {
    let descriptors = [
        r#"{"dtype":"F32","dtype":"F32","shape":[1],"data_offsets":[0,4]}"#,
        r#"{"dtype":"F32","shape":[01],"data_offsets":[0,4]}"#,
        r#"{"dtype":"F32","shape":[1,],"data_offsets":[0,4]}"#,
        r#"{"dtype":"F32","shape":[1],"data_offsets":[4,0]}"#,
        r#"{"dtype":"F32","shape":[1],"data_offsets":[0,8]}"#,
        r#"{"dtype":"F32","shape":[1],"data_offsets":[0,4],}"#,
        r#"{"dtype":"F32","shape":[1],"data_offsets":[0,4],"extra":0}"#,
        r#"{"dtype":"F32","shape":[18446744073709551615,2],"data_offsets":[0,4]}"#,
        r#"{"dtype":"F32","shape":[1]}"#,
        r#"{"dtype":"unknown","shape":[1],"data_offsets":[0,4]}"#,
    ];
    for descriptor in descriptors {
        let bytes = file(&format!("{{\"a\":{descriptor}}}"), &[0; 4]);
        assert!(
            Safetensors::new(&bytes).unwrap().index::<8, 4>().is_none(),
            "{descriptor}"
        );
    }
    for header in [
        r#"{"a":{"dtype":"F32","shape":[1],"data_offsets":[0,4]},"\u0061":{"dtype":"F32","shape":[0],"data_offsets":[4,4]}}"#,
        r#"{"a":{"dtype":"F32","shape":[1],"data_offsets":[0,4]},"b":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}"#,
        r#"{"a":{"dtype":"F16","shape":[1],"data_offsets":[2,4]}}"#,
        r#"{"__metadata__":{"a":"x","\u0061":"y"}}"#,
        r#"{"__metadata__":{"a":1}}"#,
        r#"{"__metadata__":{},"__metadata__":{}}"#,
        r#"{"\ud800":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}"#,
        r#"{"\udc00":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}"#,
        r#"{"\q":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}"#,
        "{} garbage",
        "{\"unescaped\ncontrol\":{}}",
    ] {
        let bytes = file(header, &[0; 4]);
        assert!(
            Safetensors::new(&bytes).unwrap().index::<8, 4>().is_none(),
            "{header}"
        );
    }
}

#[test]
fn empty_file_is_valid_but_unindexed_trailing_data_is_not() {
    let bytes = file("{}", &[]);
    assert!(
        Safetensors::new(&bytes)
            .unwrap()
            .index::<0, 0>()
            .unwrap()
            .is_empty()
    );
    let bytes = file("{}", &[0]);
    assert!(Safetensors::new(&bytes).unwrap().index::<0, 0>().is_none());
}

#[test]
fn metadata_validation_does_not_depend_on_payload_coverage() {
    for header in [
        r#"{"__metadata__":{"a":"x","\u0061":"y"}}"#,
        r#"{"__metadata__":{"a":1}}"#,
        r#"{"__metadata__":{},"__metadata__":{}}"#,
        r#"{"__metadata__":{"a":"\ud800"}}"#,
    ] {
        let bytes = file(header, &[]);
        assert!(Safetensors::new(&bytes).unwrap().index::<8, 4>().is_none());
    }
    let bytes = file(r#"{"__metadata__":{"format":"pt"}}"#, &[]);
    assert!(
        Safetensors::new(&bytes)
            .unwrap()
            .index::<8, 4>()
            .unwrap()
            .is_empty()
    );
}
