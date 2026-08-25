fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if ::std::env::var_os("CARGO_CFG_TARGET_OS").as_deref()
        == Some(::std::ffi::OsStr::new("linux"))
    {
        println!("cargo:rustc-link-arg-bin=polytime=-nostartfiles");
    }
}
