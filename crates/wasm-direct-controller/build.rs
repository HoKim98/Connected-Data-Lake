#[path = "build/consts.rs"]
mod consts;

use clap::Parser;

// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다."
#[derive(Parser)]
struct Options {
    #[arg(env = consts::TARGET_ENV)]
    target: String,
}

fn main() {
    if Options::parse().target == consts::MSVC {
        for argument in consts::LINK_ARGUMENTS {
            println!(
                "cargo:rustc-link-arg-bin=wasm-direct-controller={argument}"
            );
        }
    }
}
