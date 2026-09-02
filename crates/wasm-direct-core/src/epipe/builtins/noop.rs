use serde::Deserialize;

use crate::result::Result;

use super::super::{
    EPipeBuf, EPipeBufQueue, ElementResult, StaticElement, static_element,
};

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct NoopTemplate {}

#[static_element(crate_name = "crate")]
pub struct Noop {}

impl StaticElement for Noop {
    type Template = NoopTemplate;

    const NUM_SRCS: usize = 0;
    const NUM_SINKS: usize = 0;

    #[inline]
    async fn init(
        template: &Self::Template,
        srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        let &Self::Template {} = template;

        // get sources
        let [] = srcs;

        // get sinks
        let [] = sinks;

        // done
        Ok(Self {})
    }

    #[inline]
    async fn call(
        &mut self,
        srcs: [Option<EPipeBuf>; Self::NUM_SRCS],
        sinks: &mut [EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<ElementResult> {
        let &mut Self {} = self;

        // get sources
        let [] = srcs;

        // get sinks
        let [] = sinks;

        // do nothing
        Ok(ElementResult::Fuse)
    }
}
