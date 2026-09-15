//! A common borrowed tensor source for model architecture loaders.

use crate::{gguf::Gguf, index::Index, onnx::Onnx, payload::Payload};
use wasm_direct_core::math::weights::{Dtype, Encoding};

/// Returned payloads borrow checkpoint storage for `'a`, independently of the
/// lookup borrow, so a loader can retain multiple tensors without copying them.
pub trait Source<'a> {
    type Encoding: Encoding;
    fn tensor<const RANK: usize>(
        &mut self,
        name: &str,
    ) -> Option<Payload<'a, RANK, Self::Encoding>>;
}

impl<'a, const TENSORS: usize, const RANK: usize> Source<'a>
    for Index<'a, TENSORS, RANK>
{
    type Encoding = Dtype;

    fn tensor<const DIMENSIONS: usize>(
        &mut self,
        name: &str,
    ) -> Option<Payload<'a, DIMENSIONS, Dtype>> {
        Index::tensor(self, name)
    }
}

impl<
    'a,
    const TENSORS: usize,
    const RANK: usize,
    const METADATA: usize,
    const DEPTH: usize,
> Source<'a> for Gguf<'a, TENSORS, RANK, METADATA, DEPTH>
{
    type Encoding = Dtype;

    fn tensor<const DIMENSIONS: usize>(
        &mut self,
        name: &str,
    ) -> Option<Payload<'a, DIMENSIONS, Dtype>> {
        Gguf::tensor(self, name)
    }
}

impl<'a> Source<'a> for Onnx<'a> {
    type Encoding = Dtype;

    fn tensor<const RANK: usize>(
        &mut self,
        name: &str,
    ) -> Option<Payload<'a, RANK, Dtype>> {
        Onnx::tensor(self, name)
    }
}

/// ONNX with caller-provided external storage; location validation and byte
/// range checks remain in the ONNX parser. The reader may maintain lookup
/// state.
pub struct ExternalOnnx<'a, F> {
    pub model: Onnx<'a>,
    pub read: F,
}

impl<'a, F: FnMut(&str) -> Option<&'a [u8]>> Source<'a>
    for ExternalOnnx<'a, F>
{
    type Encoding = Dtype;

    fn tensor<const RANK: usize>(
        &mut self,
        name: &str,
    ) -> Option<Payload<'a, RANK, Dtype>> {
        self.model.tensor_with(name, &mut self.read)
    }
}
