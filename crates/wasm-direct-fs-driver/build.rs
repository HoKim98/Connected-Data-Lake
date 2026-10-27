#[cfg(feature = "platform")]
#[path = "build/consts.rs"]
mod consts;

#[cfg(feature = "platform")]
use clap::Parser;

// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다."
#[cfg(feature = "platform")]
#[derive(Parser)]
struct Options {
    #[arg(env = consts::ENV_MANIFEST_DIR)]
    manifest_dir: String,
    #[arg(env = consts::ENV_TARGET_ENV)]
    target_env: String,
    #[arg(env = consts::ENV_TARGET_OS)]
    target_os: String,
}

// 교시: "패키지 생성 스크립트 같은 네이티브 필수 구현은 그대로 쓰라고"
#[cfg(feature = "platform")]
fn main() {
    let options = Options::parse();
    if options.target_os == consts::WINDOWS {
        winfsp::build::winfsp_link_delayload();
        if options.target_env == consts::MSVC {
            println!("cargo:rerun-if-changed={}", consts::MANIFEST);
            for binary in consts::BINARIES {
                println!(
                    "cargo:rustc-link-arg-bin={binary}={}",
                    consts::EMBED_MANIFEST
                );
                println!(
                    "cargo:rustc-link-arg-bin={binary}=/MANIFESTINPUT:{}/{}",
                    options.manifest_dir,
                    consts::MANIFEST,
                );
            }
        }
    }
}

#[cfg(not(feature = "platform"))]
fn main() {}
