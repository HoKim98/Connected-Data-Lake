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

/// Reads one `.poly` file the whole way down to the records a walk directs.
///
/// Four steps and no shortcut, which is the path `polytime-machine-polyasm`'s
/// own load tests assert: the envelope, the section table, the linker and the
/// instruction decoder. The envelope and the section table are read by
/// `polytime-artifact`, because a toolchain artifact carries its source
/// records ahead of the section table and that crate is the one reader in this
/// tree that resolves both layouts; the linker and the decoder are read
/// straight from `polytime-portable`.
///
/// The two steps that were missing are the ones that matter. Decoding the
/// executable section alone answers an [`::polyasm_format::executable::Image`]
/// whose relocations are unapplied and whose bodies still address records by
/// symbol, so every call in a real guest names nothing. `link` applies them
/// and answers the linked bodies, and `decode` turns those into the record
/// table a walk indexes. A guest of any size is refused at its first call
/// site without them, which is why re-enveloping the container and stopping at
/// the executable section could read only images that had no calls.
#[cfg(feature = "runtime-jit")]
fn linked_program(
    bytes: &[u8],
) -> ::wasm_direct_core::result::Result<
    ::polytime_portable::portable::decode::Program,
> {
    let ::polytime_artifact::ExecutableContainer { header, sections } =
        ::polytime_host::map_result(::polytime_artifact::decode(bytes))?;
    let linked = ::polytime_host::map_result(
        ::polytime_portable::portable::link::link(&sections, header),
    )?;
    ::polytime_host::map_result(
        ::polytime_portable::portable::decode::decode(&linked.functions),
    )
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
    use ::polyasm_format::ir::Program;
    use ::polytime_backend_aot::{AheadOfTime, Backend, Capabilities, Reach};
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

    let program = self::linked_program(&::std::fs::read(poly)?)?;
    let mut defined = 0_usize;
    for ordinal in 0..Program::records(&program) {
        if Program::record(&program, ordinal).is_some() {
            defined += 1;
        }
    }
    let lent = defined.max(1);
    let backend = AheadOfTime::default();

    let mut code = vec![0_u8; lent * MACHINE_HOST_CODE_BYTES_PER_RECORD];
    let mut map =
        vec![Entry::EMPTY; lent * MACHINE_HOST_MAP_ENTRIES_PER_RECORD];
    let mut placed = vec![Placed::EMPTY; lent];
    let mut pending =
        vec![Pending::EMPTY; lent * MACHINE_HOST_PENDING_ENTRIES_PER_RECORD];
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

    let opened =
        backend.reach_ir(&program, Reach::Loaded, &(), &mut machine)?;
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
