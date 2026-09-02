use serde::Deserialize;

use crate::result::Result;

use super::super::{EPipeBuf, ElementResult, StaticElement};

#[derive(Debug, Deserialize, StaticElement)]
pub struct Try {}

impl StaticElement for Try {
    const NUM_SRCS: usize = 1;

    #[inline]
    async fn call(
        &mut self,
        srcs: [Option<EPipeBuf>; Self::NUM_SRCS],
    ) -> Result<ElementResult> {
        // get sources
        let [src] = srcs;

        // do nothing
        match src {
            Some(src) => Ok(ElementResult::Ready(src)),
            None => Ok(ElementResult::Fuse),
        }
    }
}
