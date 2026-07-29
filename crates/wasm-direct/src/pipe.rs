use clap::Parser;
use wasm_direct_core::{
    RuntimeBuilder, default::TryDefault, epipe::EPipeInterpreter,
    result::Result,
};

/// Execute a standalone `ePipe`.
#[derive(Debug, Parser)]
#[group(skip)]
pub(super) struct Builder {
    command: String,
}

impl Builder {
    pub(super) fn handle(self, rt: RuntimeBuilder) -> Result<()> {
        let Self { command } = self;

        // start an event loop
        rt.try_block_on(async move {
            // spawn
            let rt = EPipeInterpreter::<usize>::try_default()?;
            let handle = rt.eval(&command)?;

            // wait
            handle.await?;

            // complete
            Ok(())
        })
    }
}
