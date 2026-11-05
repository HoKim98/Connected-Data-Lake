#![feature(rustc_private)]

extern crate rustc_driver;
extern crate rustc_session;

use std::path::PathBuf;
use std::process::ExitCode;

type CreateExtension = unsafe fn(&mut Vec<String>) -> Box<dyn rustc_driver::Callbacks + Send>;

fn main() -> ExitCode {
    let early = rustc_session::EarlyDiagCtxt::new(Default::default());
    rustc_driver::init_rustc_env_logger(&early);
    rustc_driver::install_ice_hook(rustc_driver::DEFAULT_BUG_REPORT_URL, |_| ());
    rustc_driver::install_ctrlc_handler();
    rustc_driver::catch_with_exit_code(|| {
        let mut args = rustc_driver::args::raw_args(&early);
        let explicit = std::env::var_os("RUSTC_EXTENSION");
        let library = explicit.clone().map(PathBuf::from).unwrap_or_else(|| {
            std::env::current_exe().unwrap().parent().unwrap().join("../lib").join(
                format!("{}polyasm_rust{}", std::env::consts::DLL_PREFIX, std::env::consts::DLL_SUFFIX),
            )
        });
        if explicit.is_none() && !library.exists() {
            rustc_driver::compiler_entrypoint(&args, &mut rustc_driver::TimePassesCallbacks::default());
            return;
        }
        unsafe {
            let library = libloading::Library::new(&library).unwrap_or_else(|error| {
                early.early_fatal(format!("loading compiler extension {}: {error}", library.display()))
            });
            let create = library.get::<CreateExtension>(b"__rustc_extension\0").unwrap_or_else(|error| {
                early.early_fatal(format!("loading compiler extension entry point: {error}"))
            });
            let mut callbacks = create(&mut args);
            rustc_driver::compiler_entrypoint(&args, callbacks.as_mut());
            drop(callbacks);
            drop(library);
        }
    })
}
