fn main() {
    #[cfg(feature = "subring-rdma")]
    {
        assert_eq!(
            std::env::var("CARGO_CFG_TARGET_OS").as_deref(),
            Ok("linux")
        );
        println!("cargo:rerun-if-changed=native/rdma.c");
        cc::Build::new()
            .file("native/rdma.c")
            .flag("-std=c11")
            .compile("cdl_db_rdma");
        println!("cargo:rustc-link-lib=ibverbs");
    }
}
