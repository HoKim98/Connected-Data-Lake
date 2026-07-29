#[cfg(all(not(target_os = "none"), not(target_os = "unknown"), test))]
fn build_guests() {
    let status_code = std::process::Command::new("cargo")
        .arg("build")
        .args([
            "--package",
            "wasm-direct-test-guest",
            "--profile",
            "nostd",
            "--target",
            "wasm64-unknown-unknown",
        ])
        .status()
        .expect("failed to spawn a guest package build process");

    if !status_code.success() {
        panic!("failed to build a guest package");
    }
}

fn main() {
    #[cfg(all(not(target_os = "none"), not(target_os = "unknown"), test))]
    build_guests();

    #[cfg(feature = "epipe-parser")]
    ::lalrpop::process_src().unwrap();
}
