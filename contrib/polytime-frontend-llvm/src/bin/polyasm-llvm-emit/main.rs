//! The emitter `rustc_codegen_llvm` reaches the PolyASM lowering through.
//!
//! # Why this is a process and not a call
//!
//! `rustc` links its own LLVM, and this crate links the system's, in whichever
//! way `llvm-sys` resolves it; the workspace's other consumer of that crate
//! settles that question for both of them (see `Cargo.toml`). What matters
//! here is that two copies stand, and which kind of library each side links
//! leaves that untouched. Two copies of LLVM in one address space share neither
//! their command-line registry nor their type tables, and the second one to
//! register an option aborts the process. So the lowering cannot be a
//! function the backend calls; it is a program the backend runs, and the
//! boundary between them is a bitcode file and a `.poly` file.
//!
//! That also means the backend needs nothing from this crate at build time:
//! it needs only a path, which is what keeps the vendored compiler free of a
//! dependency on the outer workspace's LLVM bindings.
//!
//! # What it accepts
//!
//! One or more LLVM modules, textual or bitcode, which are linked into one
//! before anything is lowered, a record's callee has to be in the same module
//! as its caller for the image to name it, so a crate graph reaches here
//! merged, which is what fat LTO leaves behind.

use ::std::{
    fmt::{Debug, Write as _},
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    process::ExitCode,
};

use ::clap::Parser;
use ::inkwell::{
    context::Context, memory_buffer::MemoryBuffer, module::Module,
    targets::TargetData,
};
use ::polyasm_format::{
    port::{self, Port},
    syscall::PointerWidth,
};
use ::polytime_frontend_llvm::{
    LlvmFrontend, Result, options::LlvmFrontendOptions,
};
use ::wasm_direct_core::error::bail;
use ::wasm_direct_core::tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Id, Record},
};

mod consts;

use crate::consts::ONLY_SPAN;

/// Where what the lowering says goes.
///
/// A compiler backend runs this as a program and reads its exit status, so a
/// stop that said nothing would be a stop nobody could act on. `tracing`
/// says nothing without a subscriber, so this is that subscriber: it writes
/// each event to the error stream the backend inherits, which is
/// where a person running `rustc` is looking.
struct Report {
    quiet: bool,
}

/// Collects one event's fields into the line it is written as.
struct Line(String);

impl Visit for Line {
    /// Appends one field's own rendering.
    fn record_debug(&mut self, _: &Field, value: &dyn Debug) {
        let _recorded = write!(self.0, "{value:?}");
    }
}

impl Subscriber for Report {
    /// Suppresses every recoverable lowering event for compiler-owned runs.
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        !self.quiet
    }

    /// Answers the one span identity, which nothing reads back.
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(ONLY_SPAN)
    }

    /// Records nothing: no span here carries a value anything asks for.
    fn record(&self, _: &Id, _: &Record<'_>) {}

    /// Records no causal link, for the same reason.
    fn record_follows_from(&self, _: &Id, _: &Id) {}

    /// Writes one event where the caller will see it.
    fn event(&self, event: &Event<'_>) {
        let mut line = Line(String::new());
        event.record(&mut line);
        let mut stream = ::std::io::stderr().lock();
        let _written =
            writeln!(stream, "{}: {}", event.metadata().level(), line.0);
        let _flushed = stream.flush();
    }

    /// Enters nothing.
    fn enter(&self, _: &Id) {}

    /// Leaves nothing.
    fn exit(&self, _: &Id) {}
}

/// What one run of the emitter is asked to do.
#[derive(Debug, Parser)]
#[command(name = "polyasm-llvm-emit")]
struct Arguments {
    /// The LLVM modules to lower, textual or bitcode.
    #[arg(value_name = "MODULE", required = true)]
    modules: Vec<PathBuf>,

    /// Where the emitted `.poly` container is written.
    #[arg(long, short, value_name = "PATH")]
    output: PathBuf,

    /// Suppresses successful progress reports while retaining stops.
    #[arg(long)]
    quiet: bool,

    /// The image a companion compilation of the same crate produced at
    /// another pointer width, as `<bits>=<path>`; the written container then
    /// carries this lowering and that image as one port per width.
    #[arg(long, value_name = "BITS=PATH")]
    port: Option<String>,

    /// How the lowering is tuned.
    #[command(flatten)]
    options: LlvmFrontendOptions,
}

/// Links every named module into one and answers its bytes.
///
/// A single module is handed through untouched rather than round-tripped,
/// because re-serializing it is work that answers nothing: the one case this
/// path exists for is fat LTO, which leaves one module behind.
fn merged(context: &Context, modules: &[PathBuf]) -> Result<Vec<u8>> {
    let Some((first, rest)) = modules.split_first() else {
        bail!(InvalidInput, "no module is named");
    };
    let bytes = match fs::read(first) {
        Err(error) => {
            bail!(NotFound, "{} does not read: {error}", first.display())
        }
        Ok(bytes) => bytes,
    };
    if rest.is_empty() {
        return Ok(bytes);
    }
    let joined = parsed(context, &bytes, first)?;
    for path in rest {
        let bytes = match fs::read(path) {
            Err(error) => {
                bail!(NotFound, "{} does not read: {error}", path.display())
            }
            Ok(bytes) => bytes,
        };
        let next = parsed(context, &bytes, path)?;
        if let Err(error) = joined.link_in_module(next) {
            bail!(InvalidData, "{} does not link: {error}", path.display());
        }
    }
    Ok(joined.write_bitcode_to_memory().as_slice().to_vec())
}

/// Reads one module, whichever of the two spellings it arrived in.
fn parsed<'ctx>(
    context: &'ctx Context,
    bytes: &[u8],
    path: &Path,
) -> Result<Module<'ctx>> {
    let buffer = MemoryBuffer::create_from_memory_range_copy(
        bytes,
        env!("CARGO_PKG_NAME"),
    );
    match context.create_module_from_ir(buffer) {
        Err(error) => {
            bail!(InvalidData, "{} is no module: {error}", path.display())
        }
        Ok(module) => Ok(module),
    }
}

/// Answers the pointer width the merged module's own data layout declares.
fn own_width(
    context: &Context,
    bytes: &[u8],
    path: &Path,
) -> Result<PointerWidth> {
    let module = parsed(context, bytes, path)?;
    let layout = module.get_data_layout();
    let Ok(text) = layout.as_str().to_str() else {
        bail!(
            InvalidData,
            "{} spells its data layout outside UTF-8",
            path.display()
        );
    };
    match TargetData::create(text).get_pointer_byte_size(None) {
        4 => Ok(PointerWidth::Bits32),
        8 => Ok(PointerWidth::Bits64),
        bytes => bail!(
            Unsupported,
            "a PolyASM address spans 4 or 8 bytes, and this layout names {bytes}"
        ),
    }
}

/// Bundles this lowering with the image named by `port` (`<bits>=<path>`).
fn bundled(image: &[u8], width: PointerWidth, port: &str) -> Result<Vec<u8>> {
    let Some((bits, path)) = port.split_once('=') else {
        bail!(InvalidInput, "--port takes <bits>=<path>, and reads {port}");
    };
    let Some(other) = bits
        .parse::<u8>()
        .ok()
        .and_then(|bits| PointerWidth::try_from(bits).ok())
    else {
        bail!(
            InvalidInput,
            "--port names the PolyASM widths 32 and 64, and reads {bits}"
        );
    };
    let companion = match fs::read(path) {
        Err(error) => bail!(NotFound, "{path} does not read: {error}"),
        Ok(bytes) => bytes,
    };
    match port::bundle(&[
        Port { width, image },
        Port {
            width: other,
            image: &companion,
        },
    ]) {
        Err(error) => bail!(
            InvalidData,
            "the ports of {path} bundle with a stop: {error}"
        ),
        Ok(bundle) => Ok(bundle),
    }
}

/// Lowers what is named and leaves the container where it is asked for.
fn emit(arguments: &Arguments) -> Result<usize> {
    let context = Context::create();
    let bytes = merged(&context, &arguments.modules)?;
    let frontend = LlvmFrontend::new(arguments.options.clone());
    let image = frontend.image(&bytes)?;
    let image = match &arguments.port {
        Some(port) => {
            let path = arguments.modules.first().cloned().unwrap_or_default();
            bundled(&image, own_width(&context, &bytes, &path)?, port)?
        }
        None => image,
    };
    if let Some(parent) = arguments.output.parent()
        && !parent.as_os_str().is_empty()
        && let Err(error) = fs::create_dir_all(parent)
    {
        bail!(
            PermissionDenied,
            "{} cannot be made: {error}",
            parent.display()
        );
    }
    match fs::write(&arguments.output, &image) {
        Err(error) => bail!(
            PermissionDenied,
            "{} does not write: {error}",
            arguments.output.display()
        ),
        Ok(()) => Ok(image.len()),
    }
}

/// Runs one lowering and says whether it stood.
///
/// The answer is an exit status because the caller is a compiler backend
/// and no person: what it needs is whether the file it asked for
/// exists, and anything said about why is said through `tracing`.
fn main() -> ExitCode {
    let arguments = Arguments::parse();
    if ::wasm_direct_core::tracing::subscriber::set_global_default(Report {
        quiet: arguments.quiet,
    })
    .is_err()
    {
        return ExitCode::FAILURE;
    }
    match emit(&arguments) {
        Err(error) => {
            if arguments.quiet {
                let mut stream = ::std::io::stderr().lock();
                let _written = writeln!(
                    stream,
                    "ERROR: {} is not emitted: {error}",
                    arguments.output.display()
                );
                let _flushed = stream.flush();
            } else {
                ::wasm_direct_core::tracing::error!(
                    "{} is not emitted: {error}",
                    arguments.output.display()
                );
            }
            ExitCode::FAILURE
        }
        Ok(bytes) => {
            ::wasm_direct_core::tracing::info!(
                "{} is {bytes} bytes",
                arguments.output.display()
            );
            ExitCode::SUCCESS
        }
    }
}
