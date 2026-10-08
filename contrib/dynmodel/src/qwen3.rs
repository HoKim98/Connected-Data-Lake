//! Hugging Face Qwen3 tensor-name mapping with bounded local name storage.

use core::fmt::{self, Write};

use wasm_direct_core::math::consts::*;

use crate::{consts::*, layer::Layer, payload::Payload, source::Source};

/// Published Qwen3-0.6B geometry, retaining a generic checkpoint encoding.
pub type SmallLayer<'a, E> = Layer<
    'a,
    QWEN_SMALL_WIDTH,
    QWEN_SMALL_HIDDEN,
    QWEN_SMALL_QUERIES,
    QWEN_SMALL_KEYS,
    QWEN_SMALL_HEAD,
    E,
>;

/// Loads a layer using `model.layers.{index}.…` names. This mapping requires
/// all four Qwen3 norm vectors. Dimensions remain explicit const parameters;
/// a model configuration must establish its layer count before choosing an
/// index.
pub fn layer<
    'a,
    const WIDTH: usize,
    const HIDDEN: usize,
    const QUERIES: usize,
    const KEYS: usize,
    const HEAD: usize,
    const NAME_BYTES: usize,
    S: Source<'a>,
>(
    source: &mut S,
    index: usize,
) -> Option<Layer<'a, WIDTH, HIDDEN, QUERIES, KEYS, HEAD, S::Encoding>> {
    Layer::new(
        &mut LayerSource::<_, NAME_BYTES> { source, index },
        &QWEN_LAYER_NAMES,
    )
}

/// A source that prefixes every name with one Qwen3 layer's path.
struct LayerSource<'s, S, const BYTES: usize> {
    source: &'s mut S,
    index: usize,
}

impl<'a, S: Source<'a>, const BYTES: usize> Source<'a>
    for LayerSource<'_, S, BYTES>
{
    type Encoding = S::Encoding;

    fn tensor<const RANK: usize>(
        &mut self,
        name: &str,
    ) -> Option<Payload<'a, RANK, Self::Encoding>> {
        let mut buffer = Name::<BYTES> {
            bytes: [MODEL_NAME_FILL; BYTES],
            len: ZERO,
        };
        write!(&mut buffer, "{QWEN_LAYER_PREFIX}{}.{name}", self.index).ok()?;
        let name = core::str::from_utf8(&buffer.bytes[..buffer.len]).ok()?;
        self.source.tensor(name)
    }
}

/// A bounded name buffer that formatting writes into.
struct Name<const BYTES: usize> {
    bytes: [u8; BYTES],
    len: usize,
}

impl<const BYTES: usize> Write for Name<BYTES> {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        let end = self.len.checked_add(value.len()).ok_or(fmt::Error)?;
        self.bytes
            .get_mut(self.len..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(value.as_bytes());
        self.len = end;
        Ok(())
    }
}
