#![feature(core_intrinsics)]
#![expect(internal_features, reason = "no_std transcendental test policy")]
use dynmodel::{
    layer::{Layer, Names},
    safetensors::Safetensors,
};
use wasm_direct_core::math::{
    attention::{KeyValue, KvCache},
    decoder::Math,
};

struct Native;
impl Math for Native {
    fn exp(&mut self, x: f32) -> f32 {
        core::intrinsics::expf32(x)
    }

    fn pow(&mut self, x: f32, y: f32) -> f32 {
        core::intrinsics::powf32(x, y)
    }

    fn sin_cos(&mut self, x: f32) -> (f32, f32) {
        (core::intrinsics::sinf32(x), core::intrinsics::cosf32(x))
    }

    fn sqrt(&mut self, x: f32) -> f32 {
        core::intrinsics::sqrtf32(x)
    }
}
fn names() -> Names<'static> {
    Names {
        query: "q",
        key: "k",
        value: "v",
        output: "o",
        gate: "gate",
        up: "up",
        down: "down",
        attention_norm: Some("norm"),
        feedforward_norm: None,
        query_norm: None,
        key_norm: None,
    }
}
fn checkpoint(query_shape: &[usize], norm: &[f32]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut entries = Vec::new();
    for (name, shape, values) in [
        ("q", query_shape, &[0.0; 8][..]),
        ("k", &[2, 2][..], &[0.0; 4][..]),
        ("v", &[2, 2][..], &[1., 0., 0., 1.][..]),
        ("o", &[2, 4][..], &[1., 0., 0., 0., 0., 1., 0., 0.][..]),
        ("gate", &[3, 2][..], &[0.; 6][..]),
        ("up", &[3, 2][..], &[0.; 6][..]),
        ("down", &[2, 3][..], &[0.; 6][..]),
        ("norm", &[norm.len()][..], norm),
    ] {
        let start = data.len();
        data.extend(values.iter().flat_map(|x| x.to_le_bytes()));
        entries.push(format!("\"{name}\":{{\"dtype\":\"F32\",\"shape\":{shape:?},\"data_offsets\":[{start},{}]}}",data.len()));
    }
    let header = format!("{{{}}}", entries.join(","));
    let mut bytes = Vec::from((header.len() as u64).to_le_bytes());
    bytes.extend_from_slice(header.as_bytes());
    bytes.extend(data);
    bytes
}
#[test]
fn named_layer_outlives_index_and_executes_distinct_head_geometry() {
    let bytes = checkpoint(&[4, 2], &[1., 1.]);
    let layer = {
        let mut index =
            Safetensors::new(&bytes).unwrap().index::<8, 2>().unwrap();
        Layer::<2, 3, 2, 1, 2, _>::new(&mut index, &names()).unwrap()
    };
    let block = layer.block().unwrap();
    let mut cache = KvCache::new(
        [KeyValue {
            key: [[0.; 2]; 1],
            value: [[0.; 2]; 1],
        }; 2],
    );
    let input = [0.5, -0.75];
    let mut output = [0.; 2];
    block
        .forward::<3, _, _>(
            &input,
            &mut cache,
            &mut output,
            0.001,
            10000.,
            &mut Native,
        )
        .unwrap();
    let denominator =
        core::intrinsics::sqrtf64((0.25 + 0.5625) / 2. + f64::from(0.001f32));
    for i in 0..2 {
        assert!(
            (f64::from(output[i])
                - (f64::from(input[i]) * (1. + 1. / denominator)))
                .abs()
                < 2e-6
        );
    }
    assert_eq!(cache.len(), 1);
}
#[test]
fn shapes_and_named_optional_norms_are_checked_at_load_time() {
    for bytes in [
        checkpoint(&[2, 4], &[1., 1.]),
        checkpoint(&[4, 2], &[1.]),
        checkpoint(&[4, 2], &[f32::NAN, 1.]),
    ] {
        let mut index =
            Safetensors::new(&bytes).unwrap().index::<8, 2>().unwrap();
        assert!(Layer::<2, 3, 2, 1, 2, _>::new(&mut index, &names()).is_none());
    }
    let bytes = checkpoint(&[4, 2], &[1., 1.]);
    let mut index = Safetensors::new(&bytes).unwrap().index::<8, 2>().unwrap();
    let mut names = names();
    names.key_norm = Some("missing");
    assert!(Layer::<2, 3, 2, 1, 2, _>::new(&mut index, &names).is_none());
    names.key_norm = None;
    assert!(Layer::<2, 3, 2, 3, 2, _>::new(&mut index, &names).is_none());
    assert!(Layer::<2, 3, 2, 1, 2, _>::new(&mut index, &names).is_some());
}
