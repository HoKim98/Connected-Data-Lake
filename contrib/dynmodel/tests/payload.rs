use dynmodel::{payload::Payload, safetensors::Safetensors};
use wasm_direct_core::math::weights::{BFloat16, Float32};

#[test]
fn framed_weight_payload_becomes_a_checked_tensor() {
    let header =
        br#"{"w":{"dtype":"F32","shape":[2,2],"data_offsets":[0,16]}}"#;
    let mut file = (header.len() as u64).to_le_bytes().to_vec();
    file.extend_from_slice(header);
    for value in [1.0f32, 2.0, 3.0, 4.0] {
        file.extend_from_slice(&value.to_le_bytes());
    }
    let container = Safetensors::new(&file).unwrap();
    assert_eq!(container.header().as_bytes(), header);
    let payload = container.payload(0..16, [2, 2], Float32).unwrap();
    let mut values = [0.0; 4];
    let tensor = payload.decode_into(&mut values).unwrap();
    assert_eq!(tensor.get(&[1, 0]), Some(&3.0));
    assert!(container.payload(0..17, [2, 2], Float32).is_none());
    assert!(container.payload(0..16, [3, 2], Float32).is_none());
    assert!(container.payload(0..16, [usize::MAX, 2], Float32).is_none());
    assert!(Safetensors::new(&file[..7]).is_none());
    assert!(Safetensors::new(&u64::MAX.to_le_bytes()).is_none());
}

#[test]
fn scalar_empty_and_bfloat_payloads_obey_exact_cardinality() {
    let scalar = Payload::new(&[0x80, 0x3f], [], BFloat16).unwrap();
    assert_eq!(scalar.weights().get(0), Some(1.0));
    let empty = Payload::new(&[], [0, 4], Float32).unwrap();
    assert!(empty.weights().is_empty());
    assert!(Payload::new(&[], [], Float32).is_none());
}
