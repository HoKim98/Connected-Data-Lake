//! The [`Model`] every model crate's `XxxForCausalLM` implements: the
//! smallest surface the generation loop drives.

use alloc::{collections::BTreeMap, string::String};

use wasm_direct_core::math::dense::Operand;

use crate::{config::Config, tensor::Tensor};

/// Every published tensor of one checkpoint in resident memory, by name.
pub type Tensors = BTreeMap<String, Operand>;

/// One causal language model over a resident checkpoint.
pub trait Model: Sized + Send + Sync + 'static {
    /// The `config.json` fields the model reads.
    type Config: Config;

    /// One conversation's key and value caches.
    type Cache;

    /// Binds the published `tensors` to the decoder `config` states.
    fn new(config: Self::Config, tensors: &Tensors) -> Option<Self>;

    /// Caches for `capacity` positions; `None` beyond the positions the
    /// released weights reach.
    fn cache(&self, capacity: usize) -> Option<Self::Cache>;

    /// `forward` over the I64 `input_ids` `[1, tokens]` at the cache
    /// positions `past..past + tokens`: the BF16 logits of the last
    /// position, its last axis the vocabulary.
    fn forward(
        &self,
        input_ids: Operand,
        cache: &mut Self::Cache,
        past: usize,
    ) -> Option<Tensor>;
}
