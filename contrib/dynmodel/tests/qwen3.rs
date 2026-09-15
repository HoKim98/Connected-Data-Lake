use dynmodel::{payload::Payload, qwen3, source::Source};
use wasm_direct_core::math::weights::Float32;

struct Check<'a> {
    bytes: &'a [u8],
    names: Vec<String>,
}
impl<'a> Source<'a> for Check<'a> {
    type Encoding = Float32;

    fn tensor<const RANK: usize>(
        &mut self,
        name: &str,
    ) -> Option<Payload<'a, RANK, Float32>> {
        self.names.push(name.into());
        let suffix = name.strip_prefix("model.layers.27.")?;
        let shape: &[usize] = match suffix {
            "self_attn.q_proj.weight" => &[4, 2],
            "self_attn.k_proj.weight" | "self_attn.v_proj.weight" => &[2, 2],
            "self_attn.o_proj.weight" => &[2, 4],
            "mlp.gate_proj.weight" | "mlp.up_proj.weight" => &[3, 2],
            "mlp.down_proj.weight" => &[2, 3],
            "input_layernorm.weight"
            | "post_attention_layernorm.weight"
            | "self_attn.q_norm.weight"
            | "self_attn.k_norm.weight" => &[2],
            _ => return None,
        };
        let dimensions = shape.try_into().ok()?;
        Payload::new(
            &self.bytes[..shape.iter().product::<usize>() * 4],
            dimensions,
            Float32,
        )
    }
}
#[test]
fn official_names_include_the_layer_index_and_all_four_norms() {
    let data = [0u8; 32];
    let mut source = Check {
        bytes: &data,
        names: Vec::new(),
    };
    let layer = qwen3::layer::<2, 3, 2, 1, 2, 128, _>(&mut source, 27).unwrap();
    assert!(layer.block().is_some());
    assert_eq!(
        source.names,
        [
            "model.layers.27.self_attn.q_proj.weight",
            "model.layers.27.self_attn.k_proj.weight",
            "model.layers.27.self_attn.v_proj.weight",
            "model.layers.27.self_attn.o_proj.weight",
            "model.layers.27.mlp.gate_proj.weight",
            "model.layers.27.mlp.up_proj.weight",
            "model.layers.27.mlp.down_proj.weight",
            "model.layers.27.input_layernorm.weight",
            "model.layers.27.post_attention_layernorm.weight",
            "model.layers.27.self_attn.q_norm.weight",
            "model.layers.27.self_attn.k_norm.weight",
        ]
    );
}
#[test]
fn name_overflow_never_looks_up_a_truncated_identifier() {
    let data = [0u8; 32];
    let mut source = Check {
        bytes: &data,
        names: Vec::new(),
    };
    assert!(qwen3::layer::<2, 3, 2, 1, 2, 0, _>(&mut source, 27).is_none());
    assert!(qwen3::layer::<2, 3, 2, 1, 2, 20, _>(&mut source, 27).is_none());
    assert!(source.names.is_empty());
    assert!(
        qwen3::layer::<2, 3, 2, 1, 2, 128, _>(&mut source, usize::MAX)
            .is_none()
    );
    assert_eq!(
        source.names,
        [format!(
            "model.layers.{}.self_attn.q_proj.weight",
            usize::MAX
        )]
    );
}
