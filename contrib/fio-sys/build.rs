use std::{
    env, fs,
    path::{Path, PathBuf},
};

use regex::Regex;

#[cfg(unix)]
fn find_fio_src() -> PathBuf {
    // use an environment variable ahead
    if let Ok(path) = env::var("FIO_SRC") {
        let path = PathBuf::from(path);
        assert!(
            path.join("ioengines.h").exists(),
            "`fio` source code not found in {path:?}"
        );
        return path;
    }

    // use a default path
    let path = PathBuf::from("/usr/src/fio");
    if path.join("ioengines.h").exists() {
        return path;
    }

    // not found
    panic!("`fio` source code not found")
}

fn extract_ioops_version(fio_src: &Path) -> u32 {
    // use an environment variable ahead
    if let Ok(version) = env::var("FIO_IOOPS_VERSION") {
        return version
            .parse()
            .expect("invalid `FIO_IOOPS_VERSION` environment variable");
    }

    // validate the file
    let path = fio_src.join("ioengines.h");
    assert!(path.exists(), "{path:?} not found");

    // parse
    let data = fs::read_to_string(&path).unwrap();
    let re = Regex::new(
        r"(\n|^)#define[ \t]+FIO_IOOPS_VERSION[ \t]+([0-9]+)[ \t]*(\n|$)",
    )
    .unwrap();
    let c = re.captures(&data).expect("FIO_IOOPS_VERSION not found");
    let version = c.get(2).unwrap();
    version
        .as_str()
        .parse()
        .expect("invalid `FIO_IOOPS_VERSION` value")
}

fn main() {
    // find a source code
    let fio_src = find_fio_src();

    // validate the build status
    let cfg_host = fio_src.join("config-host.h");
    assert!(
        cfg_host.exists(),
        "{cfg_host:?} not found; you may want to build it ahead",
    );

    // detect the version
    let version = extract_ioops_version(&fio_src);

    // propagate to the cargo
    println!("cargo:rustc-env=FIO_IOOPS_VERSION={version}");
    println!("cargo:rerun-if-changed=src/shim-common.c");
    println!("cargo:rerun-if-changed=src/shim-common.h");
    println!("cargo:rerun-if-env-changed=FIO_SRC");

    // create builders
    #[allow(unused_mut)]
    let mut bindgen = ::bindgen::Builder::default();

    // apply features
    #[cfg(feature = "ioengine")]
    {
        println!("cargo:rerun-if-changed=src/shim-ioengine.c");
        println!("cargo:rerun-if-changed=src/shim-ioengine.h");
        bindgen = bindgen
            .allowlist_item(r"ioengine_\w")
            .allowlist_item(r"opt_\w+")
            .allowlist_type(r"ioengine_ops")
            .header("src/shim-ioengine.h");
    }

    // bindgen
    let bindings = bindgen
        .allowlist_function(r"generic_\w+")
        .allowlist_item(r"file_\w+")
        .allowlist_item(r"fio_\w+")
        .allowlist_item(r"FIO_\w+")
        .allowlist_item(r"io_u_\w+")
        .clang_arg("-D_GNU_SOURCE")
        .clang_arg("-include")
        .clang_arg(cfg_host.to_string_lossy())
        .clang_arg(format!("-I{}", fio_src.display()))
        .clang_arg("-Wall")
        .default_enum_style(::bindgen::EnumVariation::ModuleConsts)
        .derive_debug(true)
        .derive_default(false)
        .header("src/shim-common.h")
        .layout_tests(false)
        .parse_callbacks(Box::new(::bindgen::CargoCallbacks::default()))
        .use_core()
        .generate()
        .expect("unable to generate bindings");

    // export
    let out_path = PathBuf::from(env::var("OUT_DIR").unwrap());
    bindings
        .write_to_file(out_path.join("bindings.rs"))
        .expect("could not write bindings");
}
