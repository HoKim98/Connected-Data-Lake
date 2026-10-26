fn main() {
    #[cfg(all(windows, feature = "platform"))]
    winfsp::build::winfsp_link_delayload();
    #[cfg(all(windows, target_env = "msvc", feature = "platform"))]
    {
        println!("cargo:rerun-if-changed=assets/windows.manifest");
        println!(
            "cargo:rustc-link-arg-bin=wasm-direct-fs-driver=/MANIFEST:EMBED"
        );
        println!(
            "cargo:rustc-link-arg-bin=wasm-direct-fs-driver=/MANIFESTINPUT:{}",
            concat!(env!("CARGO_MANIFEST_DIR"), "/assets/windows.manifest"),
        );
        // 교시: "마운트를 했더니 터미널 창이 켜지는 형편없는 일이 없도록 하라."
        println!(
            "cargo:rustc-link-arg-bin=wasm-direct-nvme-driver=/MANIFEST:EMBED"
        );
        println!(
            "cargo:rustc-link-arg-bin=wasm-direct-nvme-driver=/MANIFESTINPUT:{}",
            concat!(env!("CARGO_MANIFEST_DIR"), "/assets/windows.manifest"),
        );
    }
}
