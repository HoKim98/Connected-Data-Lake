// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다."
use clap::Parser;
use wasm_direct_console_relay::{consts, server};
use wasm_direct_core::{RuntimeBuilder, result::Result};

#[derive(Parser)]
struct Options {
    #[command(flatten)]
    runtime: RuntimeBuilder,
    #[arg(long, env = consts::ENV_LISTEN, default_value = consts::LISTEN)]
    listen: core::net::SocketAddr,
    #[arg(long, env = consts::ENV_CONFIG)]
    config: String,
    #[arg(long, env = consts::ENV_KEY)]
    key: String,
}

fn main() -> Result<()> {
    let options = Options::parse();
    options.runtime.try_block_on(async {
        let config = wasm_direct_console::io::read(&options.config).await?;
        let key = wasm_direct_console::io::read(&options.key).await?;
        server::serve(options.listen, serde_json::from_slice(&config)?, key)
            .await
    })
}
