#[path = "build/consts.rs"]
mod consts;

use clap::Parser;

// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다."
#[derive(Parser)]
struct Options {
    #[arg(env = consts::TARGET_ENV)]
    target: String,
    #[arg(env = consts::ICON_ENV)]
    windows_icon: Option<String>,
}

fn main() {
    let options = Options::parse();
    println!("cargo:rerun-if-env-changed={}", consts::ICON_ENV);
    if options.target == consts::MSVC {
        let icon = options.windows_icon.expect(consts::ICON_REQUIRED);
        println!("cargo:rerun-if-changed={icon}");
        println!("cargo:rustc-link-arg-bin=wasm-direct-controller={icon}");
        for argument in consts::LINK_ARGUMENTS {
            println!(
                "cargo:rustc-link-arg-bin=wasm-direct-controller={argument}"
            );
        }
    }
}
