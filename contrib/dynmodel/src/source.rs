//! A common borrowed tensor source for model architecture loaders.

use wasm_direct_core::math::dense::consts::Code;

use crate::{
    gguf::Gguf,
    index::Index,
    onnx::Onnx,
    payload::{Encoding, Payload},
};

/// Returned payloads borrow checkpoint storage for `'a`, independently of the
/// lookup borrow, so a loader retains multiple tensors in place, copy-free.
pub trait Source<'a> {
    /// The encoding every payload of this source carries.
    type Encoding: Encoding;

    /// Resolves the payload named `name` at rank `RANK`, and answers `None`
    /// for a missing name or a different rank.
    fn tensor<const RANK: usize>(
        &mut self,
        name: &str,
    ) -> Option<Payload<'a, RANK, Self::Encoding>>;
}

impl<'a, const TENSORS: usize, const RANK: usize> Source<'a>
    for Index<'a, TENSORS, RANK>
{
    type Encoding = Code;

    fn tensor<const DIMENSIONS: usize>(
        &mut self,
        name: &str,
    ) -> Option<Payload<'a, DIMENSIONS, Code>> {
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
    type Encoding = Code;

    fn tensor<const DIMENSIONS: usize>(
        &mut self,
        name: &str,
    ) -> Option<Payload<'a, DIMENSIONS, Code>> {
        Gguf::tensor(self, name)
    }
}

impl<'a> Source<'a> for Onnx<'a> {
    type Encoding = Code;

    fn tensor<const RANK: usize>(
        &mut self,
        name: &str,
    ) -> Option<Payload<'a, RANK, Code>> {
        Onnx::tensor(self, name)
    }
}

/// ONNX with caller-provided external storage; the ONNX parser checks the
/// locations and byte ranges, and the reader keeps whatever lookup state it
/// wants.
pub struct ExternalOnnx<'a, F> {
    /// The model whose initializers name external files.
    pub model: Onnx<'a>,

    /// The reader that maps a checked relative path to its file bytes.
    pub read: F,
}

impl<'a, F: FnMut(&str) -> Option<&'a [u8]>> Source<'a>
    for ExternalOnnx<'a, F>
{
    type Encoding = Code;

    fn tensor<const RANK: usize>(
        &mut self,
        name: &str,
    ) -> Option<Payload<'a, RANK, Code>> {
        self.model.tensor_with(name, &mut self.read)
    }
}
