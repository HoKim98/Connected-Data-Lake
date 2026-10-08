//! What every emitter program a compiler backend starts shares.
//!
//! Both of the compiler's PolyASM lanes reach their frontend through a
//! program: the LLVM lane runs `polyasm-llvm-emit` because two LLVMs share no
//! address space, and the Cranelift lane runs `polyasm-cranelift-emit`
//! because its backend is built by a rustc older than the frontend's. Both
//! end in a `.poly` file written by this crate's encoders, and both answer the
//! backend the same two ways: an exit status, and lines on the error stream
//! it inherits. [`Report`] writes those lines and [`bundled`] reads the one
//! argument both programs share, the companion port of a width-unfixed crate.

use ::alloc::{string::String, vec::Vec};
use ::core::fmt::{Debug, Write as _};
use ::polyasm_format::{
    port::{self, Port},
    syscall::PointerWidth,
};
use ::polytime_core::Result;
use ::std::{fs, io::Write as _};
use ::wasm_direct_core::{
    error::bail,
    tracing::{
        Event, Level, Metadata, Subscriber,
        field::{Field, Visit},
        span::{Attributes, Id, Record},
    },
};

use crate::consts::REPORT_SPAN;

/// Where what an emitter program says goes.
///
/// A compiler backend runs the program and reads its exit status, and a stop
/// it can act on carries its reason. `tracing` says nothing without a
/// subscriber, so this is that subscriber: it writes each event to the error
/// stream the backend inherits, where a person running `rustc` is looking.
/// `quiet` keeps the stops and leaves every other level out.
#[derive(Copy, Clone, Debug, Default)]
pub struct Report {
    /// Whether events below [`Level::ERROR`] stay out of the stream.
    pub quiet: bool,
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
    /// Keeps every event, or the stops alone for a quiet run.
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        !self.quiet || *metadata.level() == Level::ERROR
    }

    /// Answers the one span identity, which nothing reads back.
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(REPORT_SPAN)
    }

    /// Records nothing: no span here carries a value anything asks for.
    fn record(&self, _: &Id, _: &Record<'_>) {}

    /// Records no causal link, for the same reason.
    fn record_follows_from(&self, _: &Id, _: &Id) {}

    /// Writes one event where the backend's reader sees it.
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

/// Bundles one emitted image with the image `port` names (`<bits>=<path>`).
///
/// A width-unfixed crate is compiled once per pointer width, and the second
/// compilation hands the first one's image to its emitter; the written
/// container then carries both as one port per width.
///
/// # Errors
///
/// Answers `Err` where `port` names no PolyASM width or no readable file, or
/// where the two images bundle with a stop.
pub fn bundled(image: &[u8], width: PointerWidth, port: &str) -> Result<Vec<u8>> {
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
