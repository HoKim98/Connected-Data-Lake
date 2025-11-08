mod direct;

use clap::{Parser, Subcommand};
use wasm_direct_async_runtime::dma::{DefaultDMABuilder, pool::PoolBuilder, rt::Runtime};

#[derive(Clone, Debug, Subcommand)]
enum Command {
    Direct(self::direct::Args),
}

impl Command {
    async fn run(self) {
        match self {
            Self::Direct(args) => args.run().await,
        }
    }
}

#[derive(Clone, Debug, Parser)]
struct Args {
    #[command(subcommand)]
    command: Command,

    #[command(flatten)]
    dma: DefaultDMABuilder,

    #[command(flatten)]
    pool: PoolBuilder,
}

impl Args {
    fn run(self) {
        let Args { command, dma, pool } = self;
        let dma = dma.build().expect("Failed to create a new DMA instance");
        let rt = Runtime::new(dma, pool);

        let future = command.run();
        rt.block_on(future)
    }
}

#[inline]
fn main() {
    let args = Args::parse();
    args.run()
}
