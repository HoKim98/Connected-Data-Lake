//! The emitter `rustc_codegen_llvm` reaches the PolyASM lowering through.
//!
//! # Why this is a process
//!
//! `rustc` links its own LLVM, and this crate links the system's, in whichever
//! way `llvm-sys` resolves it; the workspace's other consumer of that crate
//! settles that question for both of them (see `Cargo.toml`). Two copies of
//! LLVM in one address space share neither their command-line registry nor
//! their type tables, and the second one to register an option aborts the
//! process. So the lowering is a program the backend runs, and the boundary
//! between them is a bitcode file and a `.poly` file.
//!
//! The backend therefore names this program by its path alone, which keeps
//! the vendored compiler free of a dependency on the outer workspace's LLVM
//! bindings.
//!
//! # What it accepts
//!
//! One or more LLVM modules, textual or bitcode, linked into one before
//! anything is lowered. A record's callee stands in the same module as its
//! caller for the image to name it, so a crate graph reaches here merged,
//! which is what fat LTO leaves behind.
//!
//! The lowering is [`LlvmFrontend`]'s [`Frontend::translate`], and the file
//! this writes is the container the translated program carries.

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
    ir::Program as _,
    port::{self, Companion, Port},
    syscall::PointerWidth,
};
use ::polytime_frontend_llvm::{
    Frontend as _, LlvmFrontend, Result, options::LlvmFrontendOptions,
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
/// A compiler backend runs this as a program and reads its exit status, and a
/// stop carries its reason to the person running `rustc`. `tracing` speaks
/// through a subscriber, so this is that subscriber: it writes each event to
/// the error stream the backend inherits.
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

    /// Keeps the span values out: a run asks for its events alone.
    fn record(&self, _: &Id, _: &Record<'_>) {}

    /// Keeps the causal links out, for the same reason.
    fn record_follows_from(&self, _: &Id, _: &Id) {}

    /// Writes one event where the caller sees it.
    fn event(&self, event: &Event<'_>) {
        let mut line = Line(String::new());
        event.record(&mut line);
        let mut stream = ::std::io::stderr().lock();
        let _written =
            writeln!(stream, "{}: {}", event.metadata().level(), line.0);
        let _flushed = stream.flush();
    }

    /// Enters the one span identity, which holds no state.
    fn enter(&self, _: &Id) {}

    /// Leaves the one span identity, which holds no state.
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
/// A single module passes through untouched: fat LTO leaves one module
/// behind, and its bytes are already the answer.
fn merged(context: &Context, modules: &[PathBuf]) -> Result<Vec<u8>> {
    let Some((first, rest)) = modules.split_first() else {
        bail!(InvalidInput, "no module is named");
    };
    let bytes = match fs::read(first) {
        Err(error) => {
            bail!(NotFound, "{} reads with {error}", first.display())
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
                bail!(NotFound, "{} reads with {error}", path.display())
            }
            Ok(bytes) => bytes,
        };
        let next = parsed(context, &bytes, path)?;
        if let Err(error) = joined.link_in_module(next) {
            bail!(InvalidData, "{} links with {error}", path.display());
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

/// Bundles this lowering with the companion image `port` names
/// (`<bits>=<path>`), through `polyasm-format`'s one companion bundling.
fn bundled(image: &[u8], width: PointerWidth, port: &str) -> Result<Vec<u8>> {
    let Some(companion) = Companion::named(port) else {
        bail!(
            InvalidInput,
            "--port takes <bits>=<path> over the PolyASM widths 32 and 64, \
             and reads {port}"
        );
    };
    let other = match fs::read(companion.path) {
        Err(error) => bail!(NotFound, "{} reads with {error}", companion.path),
        Ok(bytes) => bytes,
    };
    match port::paired(
        Port { width, image },
        Port {
            width: companion.width,
            image: &other,
        },
    ) {
        Err(error) => bail!(
            InvalidData,
            "the ports of {} bundle with a stop: {error}",
            companion.path
        ),
        Ok(bundle) => Ok(bundle),
    }
}

/// Lowers what is named and leaves the container where it is asked for.
fn emit(arguments: &Arguments) -> Result<usize> {
    let context = Context::create();
    let bytes = merged(&context, &arguments.modules)?;
    let frontend = LlvmFrontend::new(arguments.options.clone());
    let program = frontend.translate(&bytes)?;
    let Some(image) = program.encoded() else {
        bail!(InvalidData, "the translated program carries its container")
    };
    let image = match &arguments.port {
        Some(port) => {
            let path = arguments.modules.first().cloned().unwrap_or_default();
            bundled(image, own_width(&context, &bytes, &path)?, port)?
        }
        None => image.to_vec(),
    };
    if let Some(parent) = arguments.output.parent()
        && !parent.as_os_str().is_empty()
        && let Err(error) = fs::create_dir_all(parent)
    {
        bail!(
            PermissionDenied,
            "{} stops at creation with {error}",
            parent.display()
        );
    }
    match fs::write(&arguments.output, &image) {
        Err(error) => bail!(
            PermissionDenied,
            "{} stops at writing with {error}",
            arguments.output.display()
        ),
        Ok(()) => Ok(image.len()),
    }
}

/// Runs one lowering and says whether it stood.
///
/// The answer is an exit status because the caller is a compiler backend:
/// it asks whether the file it named exists, and every reason travels
/// through `tracing`.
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
                    "ERROR: {} stops at emission with {error}",
                    arguments.output.display()
                );
                let _flushed = stream.flush();
            } else {
                ::wasm_direct_core::tracing::error!(
                    "{} stops at emission with {error}",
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
