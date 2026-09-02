//! Which lowering a `.poly` becomes a shared object through.
//!
//! Two lowerings in this tree answer the same question. `polytime-jit` emits
//! the code every recorded number was taken from, reached through
//! `polytime-backend-aot`'s `AheadOfTime`. `polytime-machine-host` carries an
//! independent one, built on `polytime-core` and `polyasm-format` alone and
//! naming neither `polytime-jit` nor `polytime-portable`.
//!
//! Whether the first can be deleted is therefore a measurement rather than a
//! reading, and this is the switch that decides which one a run compiles
//! through. It is a run-time choice and not a `cfg`, so both routes are
//! present in one binary and the two measurements differ in the route taken
//! and in nothing else -- neither in the harness, nor in the profile, nor in
//! any crate below.

use core::fmt;

use crate::consts::DEFAULT_EMITTER;

/// Which lowering emits the shared object one `.poly` is compiled into.
///
/// A closed set rather than a string, because a spelling nothing implements
/// has to be refused when the command line is read and not when a guest is
/// already half compiled.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "clap", derive(::clap::ValueEnum))]
pub enum Emitter {
    /// `polytime-jit`'s ahead-of-time emission.
    ///
    /// The route that exists today and the only one any recorded number came
    /// from, which is why it is what [`DEFAULT_EMITTER`] names.
    Jit,

    /// `polytime-machine-host`'s own emission.
    ///
    /// The second path, present so that the first one's necessity can be
    /// measured rather than argued. It reaches the same `AheadOfTime` walk
    /// and hands each directive to a machine that shares no code with the
    /// route above.
    MachineHost,
}

impl Default for Emitter {
    /// Answers [`DEFAULT_EMITTER`], so which route is the default is stated
    /// in one place and read everywhere else.
    #[inline]
    fn default() -> Self {
        DEFAULT_EMITTER
    }
}

impl fmt::Display for Emitter {
    /// Writes the word the command line accepts for this emitter.
    ///
    /// The same spelling `clap` derives, so a help text, an environment
    /// variable and a message all name the route identically.
    #[inline]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl Emitter {
    /// The word this emitter is asked for by.
    ///
    /// Written out rather than derived from the variant, because it is the
    /// public spelling of a command-line value: renaming the variant must not
    /// silently rename the flag a benchmark script already sets.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Jit => "jit",
            Self::MachineHost => "machine-host",
        }
    }
}

/// Re-envelopes one artifact into the payload layout the machine side reads.
///
/// A `.poly` the toolchain produced carries its source records ahead of the
/// section table, and `polytime-artifact` is the one reader in this tree that
/// resolves both that layout and the one whose payload is the section table
/// alone. Everything on the machine side -- `polytime-backend-aot`'s
/// container reader, `polytime-analysis`'s and `polytime-core`'s -- reads the
/// payload as a section table and nothing else, so an artifact with source
/// records is refused at its first four bytes.
///
/// So the artifact is handed over in the layout that side accepts rather than
/// that side being changed: the sections are exactly the ones the measured
/// route compiles, and the header is restated with no source records because
/// the domain this re-encodes is empty.
#[cfg(feature = "runtime-jit")]
fn as_section_payload(
    bytes: &[u8],
) -> ::wasm_direct_core::result::Result<::alloc::vec::Vec<u8>> {
    let Ok(container) = ::polytime_artifact::decode(bytes) else {
        ::wasm_direct_core::error::bail!(
            InvalidData,
            "the artifact is not a v6 container this tree reads"
        )
    };
    let header = ::polyasm_format::Header::new(
        container.header.memory_pages(),
        container.header.entry(),
        container.header.function_count(),
        0,
    );
    match ::polyasm_format::encode_container(header, &[], &container.sections) {
        Err(error) => ::wasm_direct_core::error::bail!(
            InvalidData,
            "the artifact does not re-envelope: {error}"
        ),
        Ok(program) => Ok(program),
    }
}

/// Emits one `.poly` through `polytime-machine-host`'s own lowering.
///
/// The walk is `polytime-backend-aot`'s, exactly as it is on the route this
/// is compared against: every record is opened before any is entered. What
/// differs is the machine each directive is handed to, so what this answers
/// is what that machine alone can produce for a whole guest.
///
/// It reports what the machine emitted and then refuses, because instructions
/// are not yet a loadable guest: the message names what is still missing so
/// that the gap is read off the code rather than guessed at.
#[cfg(feature = "runtime-jit")]
pub(crate) fn compile_shared_object(
    poly: &::std::path::Path,
    out: &::std::path::Path,
    exported: &[::alloc::string::String],
) -> ::wasm_direct_core::result::Result<()> {
    use ::alloc::vec;
    use ::polytime_backend_aot::{
        AheadOfTime, Backend, Capabilities, Reach, decode_image,
    };
    use ::polytime_machine_host::{
        NativeMachine,
        encode::Entry,
        native::{Pending, Placed},
        options::NativeMachineOptions,
    };

    use crate::consts::{
        MACHINE_HOST_CODE_BYTES_PER_RECORD,
        MACHINE_HOST_MAP_ENTRIES_PER_RECORD,
        MACHINE_HOST_PENDING_ENTRIES_PER_RECORD, MACHINE_HOST_REGISTERS,
    };

    let bytes = self::as_section_payload(&::std::fs::read(poly)?)?;
    let backend = AheadOfTime::default();
    let image = decode_image(&bytes)?;
    let defined = backend.defined(&image)?.len().max(1);

    let mut code = vec![0_u8; defined * MACHINE_HOST_CODE_BYTES_PER_RECORD];
    let mut map =
        vec![Entry::EMPTY; defined * MACHINE_HOST_MAP_ENTRIES_PER_RECORD];
    let mut placed = vec![Placed::EMPTY; defined];
    let mut pending =
        vec![Pending::EMPTY; defined * MACHINE_HOST_PENDING_ENTRIES_PER_RECORD];
    let mut linear = ::alloc::vec::Vec::new();
    let mut machine = NativeMachine::<MACHINE_HOST_REGISTERS>::new(
        NativeMachineOptions::default(),
        Capabilities::NATIVE,
        &mut code,
        &mut map,
        &mut placed,
        &mut pending,
        &mut linear,
    );

    let opened = Backend::<MACHINE_HOST_REGISTERS>::reach::<(), (), _>(
        &backend,
        &bytes,
        Reach::Loaded,
        &(),
        &mut machine,
    )?;
    let linked = machine.link()?;
    let emitted = machine.code().len();
    let bodies = machine.placed().len();

    ::std::eprintln!(
        "machine-host walked {}: {opened} of {defined} records opened, \
         {bodies} bodies emitted into {emitted} bytes, {linked} call sites \
         bound",
        poly.display(),
    );

    ::wasm_direct_core::error::bail!(
        Unsupported,
        "the host machine answers instructions and a record table, not a \
         loadable guest: {} still needs an ELF object with a symbol and a \
         relocation per record, the {} entry points {} names, an undefined \
         symbol per host operation instead of the dispatch pointer this \
         machine calls through, and an indirect-call dispatcher; \
         polytime-machine-host writes none of those and polytime-backend-aot \
         reaches the ones that exist only through polytime-jit",
        out.display(),
        exported.len(),
        poly.display(),
    )
}
