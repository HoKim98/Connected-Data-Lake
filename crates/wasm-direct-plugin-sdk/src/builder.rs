use core::fmt;
use std::io;

use utils::clap::{Args, FromArgMatches};
use wasm_direct_async_runtime::dma::DMAKind;

pub trait Builder
where
    Self: Clone + fmt::Debug + Args + FromArgMatches,
{
    type Target;

    fn build(self) -> impl Future<Output = io::Result<Self::Target>> + Send;

    #[inline]
    fn dma(&self) -> DMAKind {
        Default::default()
    }
}
