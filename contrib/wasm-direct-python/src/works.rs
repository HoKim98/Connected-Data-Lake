//! The work `python/run` (`#[export]`, namespace `python`).
//!
//! The first line of standard input is one JSON request:
//!
//! - `root`: the host directory of the wasm-direct-fs store every Python path
//!   names;
//! - `argv`: the program arguments, the script's Python path first;
//! - `path`: the module search path, Python paths;
//! - `env`: the environment, an object of strings;
//! - `cwd`: the working directory, a Python path (`/` when absent).
//!
//! The bytes after that line are the program's standard input. The work
//! runs `argv[0]` as `__main__` and completes when the program exits with
//! status 0.

use alloc::{
    boxed::Box,
    string::{String, ToString},
    vec::Vec,
};

use rustpython_vm::{InterpreterBuilder, Settings};
use serde_json::Value;
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    export,
    result::Result,
};
use wasm_direct_fs::Filesystem;

use crate::{
    consts::{
        CHUNK, RETRY, Stdio,
        request::{ARGV, CWD, ENV, PATH, ROOT},
    },
    host::Guest,
    tree::Tree,
};

/// Reads standard input through the end of the request line, answering the
/// line and the bytes after it.
async fn read_request() -> Result<(Vec<u8>, Vec<u8>)> {
    let mut input = Vec::new();
    loop {
        if let Some(end) = input.iter().position(|byte| *byte == b'\n') {
            let rest = input.split_off(end + 1);
            input.truncate(end);
            return Ok((input, rest));
        }
        match builtins::pipe::read(
            Stdio::Input.descriptor(),
            &mut input,
            CHUNK,
            true,
        )
        .await
        {
            Ok(0) => return Ok((input, Vec::new())),
            Ok(_) => {}
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock) => {
                builtins::time::sleep(RETRY).await?;
            }
            Err(error) => return Err(error),
        }
    }
}

/// The string list `key` of the request.
fn strings(request: &Value, key: &str) -> Result<Vec<String>> {
    let Some(values) = request.get(key).and_then(Value::as_array) else {
        bail!(InvalidInput, "the request requires the list `{key}`");
    };
    values
        .iter()
        .map(|value| match value.as_str() {
            Some(value) => Ok(value.to_string()),
            None => bail!(InvalidInput, "`{key}` holds strings"),
        })
        .collect()
}

/// The environment of the request as byte pairs.
fn environ(request: &Value) -> Vec<(Vec<u8>, Vec<u8>)> {
    request
        .get(ENV)
        .and_then(Value::as_object)
        .map(|env| {
            env.iter()
                .filter_map(|(name, value)| {
                    Some((name.as_bytes().to_vec(), value.as_str()?.into()))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// `python/run`: runs `argv[0]` of the request as `__main__`.
#[export(namespace = "python", name = "run")]
pub async fn run() -> Result<()> {
    let (line, stdin) = read_request().await?;
    let Ok(request) = serde_json::from_slice::<Value>(&line) else {
        bail!(InvalidInput, "the first line of standard input is JSON");
    };
    let Some(root) = request.get(ROOT).and_then(Value::as_str) else {
        bail!(InvalidInput, "the request requires `{ROOT}`");
    };
    let argv = strings(&request, ARGV)?;
    let Some(script) = argv.first().cloned() else {
        bail!(InvalidInput, "`{ARGV}` names the script first");
    };
    let cwd = request.get(CWD).and_then(Value::as_str).unwrap_or("/");

    let fs = Filesystem::new(String::leak(root.to_string()));
    let tree = Tree::list(&fs).await?;
    let Ok(guest) = Guest::new(
        fs,
        tree,
        argv.iter().map(|arg| arg.as_bytes().to_vec()).collect(),
        environ(&request),
        cwd.as_bytes(),
        stdin,
    ) else {
        bail!(InvalidInput, "`{CWD}` is a Python path of UTF-8 text");
    };
    let guest: &'static Guest = Box::leak(Box::new(guest));
    rustpython_std::host::install(guest);

    let mut settings = Settings::default();
    settings.argv = argv;
    settings.path_list = strings(&request, PATH)?;
    settings.import_site = false;
    settings.install_signal_handlers = false;
    settings.safe_path = true;
    settings.utf8_mode = 1;
    settings.write_bytecode = false;

    let builder = InterpreterBuilder::new().settings(settings);
    let modules = rustpython_stdlib::stdlib_module_defs(&builder.ctx);
    let status = builder
        .add_native_modules(&modules)
        .interpreter()
        .run(|vm| {
            let scope = vm.new_scope_with_main()?;
            vm.run_script(scope, &script)
        });

    let finished = guest.finish();
    match (status, finished) {
        (0, Ok(())) => Ok(()),
        (0, Err(_)) => bail!(Other, "the files of the program stay unwritten"),
        (status, _) => bail!(Other, "python exits with status {status}"),
    }
}
