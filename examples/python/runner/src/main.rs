//! Runs a Python file on the PolyASM RustPython interpreter on wasm-direct.
//!
//! The interpreter is the `wasm-direct-python` guest, built for
//! `polyasm32-unknown-unknown`, and its storage is one wasm-direct-fs store.
//! The runner imports RustPython's `Lib` into `lib/python`, the SDK packages
//! of `contrib/wasm-direct-python/lib` into `lib/site` and the script's
//! directory into `programs/<directory>`; the import writes the names whose
//! contents changed, so a repeated run costs little. The interpreter then
//! reads one request line, and the runner's own standard input follows it.
//!
//! `--gateway` starts `wasm-direct gateway` on a store before the program
//! and stops it after, so a program written for the NPU SDK reaches the
//! model over HTTP.

use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::{self, Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Child, Command, ExitCode, ExitStatus, Stdio},
    thread,
    time::Instant,
};

use clap::{Parser, ValueEnum};
use nix::{
    sys::{
        resource::{Resource, getrlimit, setrlimit},
        signal::{Signal, kill},
    },
    unistd::Pid,
};
use serde_json::json;
use wasm_direct_example_base::{repository, target};
use wasm_direct_fs::store::Store;

mod consts;

/// Code generator of the PolyASM toolchain.
#[derive(Copy, Clone, ValueEnum)]
enum Backend {
    Cranelift,
    Llvm,
}

impl Backend {
    /// The rustc flag that selects this code generator.
    const fn flag(self) -> &'static str {
        match self {
            Self::Cranelift => "-Zcodegen-backend=cranelift",
            Self::Llvm => "-Zcodegen-backend=llvm",
        }
    }
}

/// Run a Python file on the PolyASM RustPython interpreter on wasm-direct
#[derive(Parser)]
struct Args {
    /// Python file the interpreter runs as `__main__`
    #[arg(long, value_name = "PATH", default_value = consts::SCRIPT)]
    script: PathBuf,

    /// wasm-direct-fs store of the program [default:
    /// <target>/examples/python-root]
    #[arg(long, value_name = "DIR", env = "EXAMPLE_PYTHON_ROOT")]
    root: Option<PathBuf>,

    /// wasm-direct binary [default: a release build into the target
    /// directory]
    #[arg(long, value_name = "BIN", env = "EXAMPLE_PYTHON_WASM_DIRECT")]
    wasm_direct: Option<PathBuf>,

    /// Interpreter image [default: a build of `wasm-direct-python`]
    #[arg(long, value_name = "POLY", env = "EXAMPLE_PYTHON_IMAGE")]
    image: Option<PathBuf>,

    /// Code generator of the interpreter image build
    #[arg(long, value_enum, default_value_t = Backend::Llvm)]
    backend: Backend,

    /// Toolchain the interpreter image is built with
    #[arg(
        long,
        value_name = "TOOLCHAIN",
        env = "EXAMPLE_PYTHON_TOOLCHAIN",
        default_value = consts::TOOLCHAIN
    )]
    toolchain: String,

    /// Cargo profile the interpreter image is built with
    #[arg(long, value_name = "PROFILE", default_value = consts::PROFILE)]
    profile: String,

    /// Cargo program that builds wasm-direct and the interpreter image
    #[arg(long, value_name = "CARGO", env = "CARGO", default_value = "cargo")]
    cargo: OsString,

    /// Cargo target directory; a relative path starts at the repository root
    #[arg(
        long,
        value_name = "DIR",
        env = "CARGO_TARGET_DIR",
        default_value = consts::TARGET
    )]
    target_dir: PathBuf,

    /// Rustflags of the interpreter image build, the backend flag appended
    #[arg(
        long,
        value_name = "FLAGS",
        env = "CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS",
        default_value = ""
    )]
    image_rustflags: String,

    /// `KEY=VALUE` entry of `os.environ`; repeatable
    #[arg(long = "env", value_name = "KEY=VALUE", value_parser = pair)]
    environment: Vec<(String, String)>,

    /// `RLIMIT_STACK` soft limit of the wasm-direct child in MiB: the AOT
    /// lane runs guest code on the host thread stack
    #[arg(long, value_name = "MIB", default_value_t = consts::STACK_MIB)]
    stack: u64,

    /// wasm-direct-fs root of a `wasm-direct gateway` that serves the run
    #[arg(long, value_name = "FS_ROOT")]
    gateway: Option<PathBuf>,

    /// Address the gateway listens on
    #[arg(long, value_name = "ADDR", default_value = consts::GATEWAY_ADDR)]
    gateway_addr: String,

    /// Module directory the gateway watches [default: an empty directory]
    #[arg(long, value_name = "DIR")]
    gateway_watch: Option<PathBuf>,

    /// Route the gateway answers once it serves
    #[arg(long, value_name = "PATH", default_value = consts::GATEWAY_READY)]
    gateway_ready: String,

    /// Further gateway argument; repeatable
    #[arg(long, value_name = "ARG", allow_hyphen_values = true)]
    gateway_arg: Vec<String>,

    /// Arguments of the program: `sys.argv[1:]`
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    args: Vec<String>,
}

/// A `wasm-direct gateway` child, stopped on drop.
struct Gateway {
    child: Child,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        if let Ok(pid) = i32::try_from(self.child.id()) {
            if let Err(error) = kill(Pid::from_raw(pid), Signal::SIGINT) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to interrupt the gateway: {error}"
                );
            }
        }
        let began = Instant::now();
        while began.elapsed() < consts::GATEWAY_GRACE {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return;
            }
            thread::sleep(consts::GATEWAY_POLL);
        }
        if let Err(error) = self.child.kill() {
            ::wasm_direct_core::tracing::warn!(
                "failed to kill the gateway: {error}"
            );
        }
        if let Err(error) = self.child.wait() {
            ::wasm_direct_core::tracing::warn!(
                "failed to wait for the gateway: {error}"
            );
        }
    }
}

impl Gateway {
    /// Starts the gateway on `root` and answers once it serves.
    fn start(wasm_direct: &Path, root: &Path, args: &Args) -> io::Result<Self> {
        let log = target(&args.target_dir).join(consts::GATEWAY_LOG);
        let watch = match &args.gateway_watch {
            Some(directory) => directory.clone(),
            None => target(&args.target_dir).join(consts::GATEWAY_WATCH),
        };
        fs::create_dir_all(&watch)?;
        if let Some(parent) = log.parent() {
            fs::create_dir_all(parent)?;
        }
        let output = fs::File::create(&log)?;
        let child = Command::new(wasm_direct)
            .arg("gateway")
            .arg("--fs-root")
            .arg(root)
            .arg("--watcher-dir")
            .arg(&watch)
            .args(["--addr", &args.gateway_addr, "--max-local-threads", "1"])
            .args(&args.gateway_arg)
            .stdin(Stdio::null())
            .stdout(output.try_clone()?)
            .stderr(output)
            .spawn()?;
        let mut gateway = Self { child };
        let began = Instant::now();
        while began.elapsed() < consts::GATEWAY_START {
            if let Some(status) = gateway.child.try_wait()? {
                return Err(io::Error::other(format!(
                    "wasm-direct gateway left with {status}; {} holds its \
                     output",
                    log.display(),
                )));
            }
            if routed(&args.gateway_addr, &args.gateway_ready).unwrap_or(false)
            {
                return Ok(gateway);
            }
            thread::sleep(consts::GATEWAY_POLL);
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "{} stays unrouted on wasm-direct gateway; {} holds its output",
                args.gateway_ready,
                log.display(),
            ),
        ))
    }
}

/// Whether the gateway at `address` routes `route`: any answer other than
/// the bodiless `404` of an unrouted path.
fn routed(address: &str, route: &str) -> io::Result<bool> {
    let mut stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(consts::GATEWAY_PROBE))?;
    write!(
        stream,
        "POST {route} HTTP/1.1\r\nHost: {address}\r\nContent-Length: \
         0\r\nConnection: close\r\n\r\n",
    )?;
    let mut head = Vec::new();
    let mut chunk = [0; consts::GATEWAY_HEAD];
    while !head
        .windows(consts::HEAD_END.len())
        .any(|window| window == consts::HEAD_END)
    {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&chunk[..read]);
    }
    let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
    let unrouted = head.split_whitespace().nth(1) == Some("404")
        && head.contains("\r\ncontent-length: 0\r\n");
    Ok(!head.is_empty() && !unrouted)
}

/// Parses one `KEY=VALUE` pair.
fn pair(text: &str) -> Result<(String, String), String> {
    text.split_once('=')
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .ok_or_else(|| format!("{text} needs the form KEY=VALUE"))
}

/// Answers `path` as UTF-8 text.
fn text(path: &Path) -> io::Result<&str> {
    path.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is a non-UTF-8 path", path.display()),
        )
    })
}

/// Answers success, or the failure of the step `what`.
fn succeeded(status: ExitStatus, what: &str) -> io::Result<()> {
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("{what} ended with {status}")))
    }
}

/// Builds wasm-direct with the PolyASM engine and answers its binary.
fn host(args: &Args) -> io::Result<PathBuf> {
    wasm_direct_example_base::build(
        Path::new(&args.cargo),
        &args.target_dir,
        consts::HOST_MANIFEST,
        &["--no-default-features", "--features", consts::HOST_FEATURES],
    )?;
    Ok(target(&args.target_dir).join(consts::HOST_BINARY))
}

/// Builds the interpreter image, `core` and `alloc` from source for its
/// target, and answers its path.
fn image(args: &Args) -> io::Result<PathBuf> {
    let directory = target(&args.target_dir).join(consts::IMAGE_DIR);
    let flags = format!(
        "CARGO_TARGET_{}_RUSTFLAGS",
        consts::POLYASM_TARGET.replace('-', "_").to_uppercase(),
    );
    let status = Command::new(&args.cargo)
        .current_dir(repository())
        .arg(format!("+{}", args.toolchain))
        .args(["rustc", "--lib", "--crate-type", "cdylib"])
        .args(["--package", consts::PACKAGE])
        .args(["--profile", &args.profile])
        .args(["--target", consts::POLYASM_TARGET, consts::BUILD_STD])
        .env(
            "CARGO_TARGET_DIR",
            target(&args.target_dir).join(consts::TARGET_DIR),
        )
        .env(
            &flags,
            format!("{} {}", args.image_rustflags, args.backend.flag()),
        )
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("RUSTFLAGS")
        .status()?;
    succeeded(status, "the interpreter image build")?;
    let image = directory.join(consts::IMAGE_FILE);
    let built = target(&args.target_dir).join(consts::TARGET_DIR);
    let built = built.join(consts::POLYASM_TARGET).join(&args.profile);
    fs::create_dir_all(&directory)?;
    fs::copy(built.join(consts::IMAGE_FILE), &image)?;
    Ok(image)
}

/// Imports the standard library, the SDK packages and the script's
/// directory into the store, and answers the store directory of the script.
fn import(root: &Path, directory: &Path) -> io::Result<String> {
    let store = Store::open(text(root)?);
    let name = directory
        .file_name()
        .map(Path::new)
        .map(text)
        .transpose()?
        .unwrap_or_default();
    let program = format!("{}/{name}", consts::PROGRAMS);
    let sources = [
        (
            repository().join(consts::STDLIB_SOURCE),
            consts::LIB_STDLIB,
            consts::STDLIB_SKIP,
        ),
        (
            repository().join(consts::SITE_SOURCE),
            consts::LIB_SITE,
            consts::CACHE_SKIP,
        ),
        (directory.to_owned(), program.as_str(), consts::CACHE_SKIP),
    ];
    for (source, name, skip) in sources {
        let source = text(&source)?.to_owned();
        let name = name.to_owned();
        store
            .run(move |fs| async move {
                fs.import(&source, &name, skip, false).await
            })
            .map_err(|error| io::Error::other(format!("{error}")))?;
    }
    Ok(program)
}

/// The request line of the interpreter.
fn request(
    args: &Args,
    root: &Path,
    program: &str,
    file: &str,
) -> io::Result<Vec<u8>> {
    let directory = format!("/{program}");
    let mut argv = vec![format!("{directory}/{file}")];
    argv.extend(args.args.iter().cloned());
    let environment: BTreeMap<&str, &str> = args
        .environment
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let mut line = serde_json::to_vec(&json!({
        "argv": argv,
        "cwd": consts::CWD,
        "env": environment,
        "path": [
            directory,
            format!("/{}", consts::LIB_SITE),
            format!("/{}", consts::LIB_STDLIB),
        ],
        "root": text(root)?,
    }))?;
    line.push(b'\n');
    Ok(line)
}

/// Sets the `RLIMIT_STACK` soft limit the wasm-direct child inherits.
fn stack(mib: u64) -> io::Result<()> {
    let (_, hard) = getrlimit(Resource::RLIMIT_STACK)?;
    let soft = mib.saturating_mul(consts::MIB).min(hard);
    setrlimit(Resource::RLIMIT_STACK, soft, hard)?;
    Ok(())
}

/// Runs the interpreter on one request, the runner's standard input
/// following it, and answers its status.
fn run(
    wasm_direct: &Path,
    image: &Path,
    request: &[u8],
) -> io::Result<ExitStatus> {
    let mut child = Command::new(wasm_direct)
        .args(["--edma-kind", "blocking", "run"])
        .args(["--namespace", consts::NAMESPACE, "--name", consts::WORK])
        .arg(image)
        .stdin(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().ok_or_else(|| {
        io::Error::other("the stdin pipe of wasm-direct is taken")
    })?;
    let sent = input.write_all(request);
    if sent.is_ok() {
        thread::spawn(move || io::copy(&mut io::stdin().lock(), &mut input));
    }
    let status = child.wait()?;
    match sent {
        Err(error) if status.success() => Err(error),
        _ => Ok(status),
    }
}

fn main() -> io::Result<ExitCode> {
    let args = Args::parse();
    let script = args
        .script
        .canonicalize()
        .or_else(|_| repository().join(&args.script).canonicalize())?;
    let (Some(directory), Some(file)) = (script.parent(), script.file_name())
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} needs a file name", script.display()),
        ));
    };
    let file = text(Path::new(file))?;
    let wasm_direct = match &args.wasm_direct {
        Some(binary) => binary.clone(),
        None => host(&args)?,
    };
    let image = match &args.image {
        Some(image) => image.clone(),
        None => image(&args)?,
    };
    let root = args
        .root
        .clone()
        .unwrap_or_else(|| target(&args.target_dir).join(consts::ROOT));
    fs::create_dir_all(&root)?;
    let root = root.canonicalize()?;
    let program = import(&root, directory)?;
    let request = request(&args, &root, &program, file)?;
    stack(args.stack)?;
    let gateway = args
        .gateway
        .as_deref()
        .map(|store| Gateway::start(&wasm_direct, store, &args))
        .transpose()?;
    let status = run(&wasm_direct, &image, &request)?;
    drop(gateway);
    Ok(status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .map_or(ExitCode::FAILURE, ExitCode::from))
}
