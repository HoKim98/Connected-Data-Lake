use std::{
    env, fmt, fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
};

use regex::Regex;

/// Hands cargo one build script directive on standard output.
fn directive(line: fmt::Arguments<'_>) {
    writeln!(io::stdout().lock(), "{line}")
        .expect("cargo reads the build script directives");
}

/// Point `bindgen` at a `libclang` that finds its own headers.
///
/// `clang-sys` loads the highest-versioned `libclang` it sees, and on a distro
/// carrying several that is `/usr/lib/x86_64-linux-gnu/libclang-N.so.N`. A
/// `libclang` loaded from there derives its resource directory from where the
/// library sits, `<dir>/../lib/clang/<version>`, which resolves to
/// `/usr/lib/lib/clang/N` and holds nothing. Everything under `/usr/include`
/// resolves, so the failure is narrow: only the headers the *compiler itself*
/// owns go missing. `<stdatomic.h>` is one of them, nothing else on the system
/// provides it, and `arch/arch.h` includes it on its first line, so the parse
/// answers with every `atomic_*` name undeclared.
///
/// `llvm-config` names a prefix laid out the way `libclang` expects, so ask it
/// where its libraries are and take the answer only when `libclang` sits
/// there. An `LIBCLANG_PATH` set in the environment stands: whoever sets it
/// says which one they mean.
fn prefer_self_consistent_libclang() {
    directive(format_args!("cargo:rerun-if-env-changed=LIBCLANG_PATH"));
    directive(format_args!("cargo:rerun-if-env-changed=LLVM_CONFIG_PATH"));
    if env::var_os("LIBCLANG_PATH").is_some() {
        return;
    }

    let llvm_config =
        env::var("LLVM_CONFIG_PATH").unwrap_or_else(|_| "llvm-config".into());
    let Ok(output) = Command::new(&llvm_config).arg("--libdir").output() else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let Ok(libdir) = String::from_utf8(output.stdout) else {
        return;
    };
    let libdir = PathBuf::from(libdir.trim());
    if !libdir.join("libclang.so").exists() {
        return;
    }

    // SAFETY: a build script runs single-threaded here. Nothing in this file
    // spawns a thread, and the call to `bindgen` comes later, so no other
    // thread reads the environment while this writes it. `clang-sys` reads
    // `LIBCLANG_PATH` when it first loads the library, inside the `generate()`
    // call further down.
    unsafe { env::set_var("LIBCLANG_PATH", &libdir) };
}

/// A candidate is usable only when it answers **both** headers this build
/// needs: `ioengines.h` (the ABI version) and `config-host.h` (the configured
/// build).  A source tree that carries the checkout without the configuration
/// answers only the first, so accepting it here moves the failure to the
/// `config-host.h` assertion in [`main`].
fn is_fio_src(path: &Path) -> bool {
    path.join("ioengines.h").exists() && path.join("config-host.h").exists()
}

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

    // ask the disk: the in-tree vendored checkout, then the system copy.
    //
    // The vendored tree lives under some ancestor of this crate, so walking
    // the ancestors answers where it sits at whatever nesting the crate takes,
    // and a fixed relative depth answers only one of them.
    let manifest =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect(
            "`CARGO_MANIFEST_DIR` is set by cargo for every build script",
        ));
    let candidates = manifest
        .ancestors()
        .map(|dir| dir.join("3rd").join("fio"))
        .chain(::core::iter::once(PathBuf::from("/usr/src/fio")));
    for path in candidates {
        if is_fio_src(&path) {
            return path;
        }
    }

    // not found
    panic!(
        "`fio` source code not found; set `FIO_SRC`, or configure the vendored \
         checkout so that it carries both `ioengines.h` and `config-host.h`"
    )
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
    // choose a `libclang` before anything asks one to parse
    prefer_self_consistent_libclang();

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
    directive(format_args!("cargo:rustc-env=FIO_IOOPS_VERSION={version}"));
    directive(format_args!("cargo:rerun-if-changed=src/shim-common.c"));
    directive(format_args!("cargo:rerun-if-changed=src/shim-common.h"));
    directive(format_args!("cargo:rerun-if-env-changed=FIO_SRC"));

    // create builders
    let bindgen = ::bindgen::Builder::default();

    // apply features
    let bindgen = cfg_select! {
        feature = "ioengine" => {{
            directive(format_args!("cargo:rerun-if-changed=src/shim-ioengine.c"));
            directive(format_args!("cargo:rerun-if-changed=src/shim-ioengine.h"));
            bindgen
                .allowlist_item(r"ioengine_\w")
                .allowlist_item(r"opt_\w+")
                .allowlist_type(r"ioengine_ops")
                .header("src/shim-ioengine.h")
        }}
        _ => bindgen,
    };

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
