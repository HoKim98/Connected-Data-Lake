//! Backend that compiles every record before any is entered.
//!
//! The one backend that names another. An ahead-of-time image is nothing but
//! the just-in-time compilation of every record, taken at once, so this is
//! built on a lazy [`Backend`] rather than beside it: each record is handed to
//! that backend on its own, exactly as it would be seen on first entry, and the
//! results are laid down together. That is the whole of what makes this backend
//! the one it is, and it is why the type parameter is a boundary and not a
//! name, nothing here reads the lazy backend's internals.
//!
//! Taking the records together is what earns the difference. A lazy backend
//! cannot reach a callee it has not compiled yet, so it leaves a trampoline at
//! every call site; here every callee is already present, so a call naming a
//! record in this image is bound straight to it and the trampoline is gone.
//! [`object`] is where that is written down, so what is eliminated can be
//! read back rather than timed.
//!
//! It is **hardware-neutral**. The walk is this backend's and the object is
//! the machine's: nothing here spells an instruction, and every byte a record
//! becomes is written by whichever [`::polytime_core::machine::Machine`] the
//! caller handed over.
//!
//! It has no exception any more. The one inherent method that reached
//! `polytime-jit` for a host object went with that crate, so every byte a
//! record becomes is now written by the machine the caller handed over and by
//! nothing else. What this crate answers is a machine that is driven, never
//! an artifact of its own devising.

mod consts;
mod global;
pub mod object;
pub mod options;

use ::polyasm_format::{
    Header, SectionKind,
    executable::{
        Image, Linkage, RelocationTarget, decode as decode_executable,
    },
    ir::Program,
};
pub use ::polytime_backend_jit::JitBackend;
pub use ::polytime_core::{
    Result,
    backend::{
        Backend, Compiling, Directing, Extending, Extent, Reach, Reacher,
    },
    capability::Capabilities,
    environment::Environment,
    machine::{Directed, Emitter, Machine, Machines},
    placement::{Placed as PlacedOn, Placement},
    plugin::Guard,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

/// The ahead-of-time backend over the generator it is built on.
///
/// Naming it here is what the crate is for: an image compiled ahead of time
/// is the same generator's work, asked for every record instead of one.
pub type AheadOfTime = AotBackend<JitBackend>;

use self::{object::Edge, options::AotBackendOptions};

/// The ahead-of-time implementation of the PolyASM-to-runnable boundary.
///
/// `J` is the just-in-time backend every record's body comes from. It is a
/// parameter, so that this crate depends on the lazy backend's boundary and
/// not on its internals.
#[derive(Clone, Debug, Default)]
pub struct AotBackend<J> {
    jit: J,
    options: AotBackendOptions,
}

impl<J> AotBackend<J> {
    /// Opens an ahead-of-time backend over one just-in-time backend.
    #[inline]
    pub const fn new(jit: J, options: AotBackendOptions) -> Self {
        Self { jit, options }
    }

    /// Answers the just-in-time backend every record is compiled through.
    #[inline]
    pub const fn jit(&self) -> &J {
        &self.jit
    }

    /// Answers the tuning this backend compiles under.
    #[inline]
    pub const fn options(&self) -> &AotBackendOptions {
        &self.options
    }

    /// Answers the target triple the records are compiled for.
    ///
    /// Not a method of [`Backend`], and deliberately: a backend is
    /// hardware-neutral and has no target to name. This is what the emitted
    /// object is stamped with so a reader can refuse one it cannot load, and
    /// it is asked of the concrete backend rather than of the boundary.
    #[inline]
    pub fn triple(&self) -> &str {
        self.options.triple.as_str()
    }

    /// Answers every record this image defines, in image order.
    ///
    /// An imported record has no body to compile, so it is left out here
    /// rather than being refused later by whatever is asked to open it.
    pub fn defined(&self, image: &Image) -> Result<Vec<u32>> {
        let mut defined = Vec::new();
        for (record, function) in image.functions().iter().enumerate() {
            if function.linkage() == Linkage::Import {
                continue;
            }
            let Some(ordinal) = u32::try_from_usize(record) else {
                bail!(
                    StorageFull,
                    "the image names more records than an ordinal can count"
                )
            };
            defined.push(ordinal);
        }
        if defined.len() > self.options.record_capacity.to_usize() {
            bail!(
                StorageFull,
                "the image names {} records and {} are allowed",
                defined.len(),
                self.options.record_capacity
            );
        }
        Ok(defined)
    }

    /// Answers every call site in the image and what it binds to.
    ///
    /// A call naming a record this image defines binds straight to it, which
    /// is the whole difference from compiling one record at a time. A generic
    /// syscall relocation cannot be bound at all and stays a trampoline.
    /// Dedicated ePipe and runtime instructions carry their named registers in
    /// the body itself, so they create no syscall edge here and are handed
    /// unchanged to the machine that emits that one operation.
    pub fn edges(&self, image: &Image) -> Result<Vec<Edge>> {
        let mut edges = Vec::new();
        for (record, function) in image.functions().iter().enumerate() {
            if function.linkage() == Linkage::Import {
                continue;
            }
            let Some(caller) = u32::try_from_usize(record) else {
                bail!(
                    StorageFull,
                    "the image names more records than an ordinal can count"
                )
            };
            for relocation in function.relocations() {
                let callee = match relocation.target {
                    RelocationTarget::Function
                        if self.options.bind_direct_calls =>
                    {
                        Some(relocation.target_index)
                    }
                    RelocationTarget::Function | RelocationTarget::Syscall => {
                        None
                    }
                    RelocationTarget::Data
                    | RelocationTarget::FunctionOffset => continue,
                };
                edges.push(Edge {
                    caller,
                    callee,
                    site: relocation.place_offset,
                });
            }
        }
        Ok(edges)
    }
}

impl<J> Reacher for AotBackend<J>
where
    J: Reacher,
{
    /// The bytes of every record, laid down together.
    ///
    /// An ahead-of-time compilation is bytes and nothing else, which is why
    /// this backend is the first consumer of [`Backend::Machines`]: what a
    /// machine set answers through
    /// [`::polytime_core::machine::Machines::region`] is already what this
    /// artifact is made of.
    type Artifact = Vec<u8>;

    /// Names how this backend reaches a body, not what it reaches it on.
    #[inline]
    fn name(&self) -> &str {
        self.options.name.as_str()
    }

    /// Answers exactly what [`Self::reach`] would ask of a machine.
    ///
    /// The sum over every record, because that is what the walk opens. The
    /// widest is a maximum: a caller sizing one record's scratch needs the
    /// largest body and not the total.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "aot_extent",
        level = tracing::Level::INFO,
        skip(self, extending),
        fields(reach = ?extending.reach),
        err(Display),
    ))]
    fn extent<G>(&self, extending: Extending<'_, [u8], G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        let Extending {
            program,
            reach,
            plugin,
            capabilities,
        } = extending;
        let mut total = Extent::default();
        if !matches!(reach, Reach::Loaded) {
            return Ok(total);
        }
        let image = decode_image(program)?;
        for record in self.defined(&image)? {
            let extent = self.jit.extent(Extending {
                capabilities,
                plugin,
                program,
                reach: Reach::Entered(record),
            })?;
            total.records = total.records.saturating_add(extent.records);
            total.directives =
                total.directives.saturating_add(extent.directives);
            total.widest = Ord::max(total.widest, extent.widest);
        }
        Ok(total)
    }

    /// Opens every record before any is entered.
    ///
    /// `Reach::Loaded` is the whole of what this backend does, and
    /// `Reach::Entered` opens nothing because nothing is left to open. That
    /// asymmetry is the definition of eagerness:
    /// a caller that enters a record after this ran finds a body already
    /// there.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "aot_reach",
        level = tracing::Level::INFO,
        skip(self, directing),
        fields(reach = ?directing.reach),
        err(Display),
    ))]
    fn reach<G, D>(&self, directing: Directing<'_, [u8], G, D>) -> Result<usize>
    where
        G: Guard + ?Sized,
        D: Machine + ?Sized,
    {
        let Directing {
            program,
            reach,
            plugin,
            machine,
        } = directing;
        if !matches!(reach, Reach::Loaded) {
            return Ok(0);
        }
        let image = decode_image(program)?;
        let mut opened = 0;
        for record in self.defined(&image)? {
            opened += self.jit.reach(Directing {
                machine,
                plugin,
                program,
                reach: Reach::Entered(record),
            })?;
        }
        #[cfg(feature = "tracing")]
        ::tracing::debug!(opened, "every record of an image is opened");
        Ok(opened)
    }
}

/// This backend lays down every record of the program it is handed.
impl<P, J> Backend<P> for AotBackend<J>
where
    P: Program + ?Sized,
    J: Backend<P>,
{
    /// The set the backend underneath drives, because this one drives it.
    type Machines = J::Machines;
    /// The policy the backend underneath places by, for the same reason.
    type Placement = J::Placement;

    /// Writes every record of one program, each on the machine it is placed
    /// on.
    ///
    /// The placement is settled first and for every record, because where a
    /// record goes has to be known before any is written: a call becomes one
    /// thing where the callee is on this machine and another where it is not,
    /// and the first record written may call the last. It is settled in call
    /// order from the entry, so each record is asked with the machine its
    /// caller landed on.
    ///
    /// A record the placement left to the interpreter contributes no bytes.
    /// That is not a refusal: an interpreter needs no compiled body, and
    /// writing an empty one would claim the record is compiled.
    ///
    /// Each record is lent [`options::AotBackendOptions::record_scratch`]
    /// bytes. The machine answers how much room its *selection* needs and
    /// [`::polytime_core::machine::Machines::region`] lends exactly that, but
    /// how many bytes those emits become is the encoding's answer and not a
    /// number anything can give beforehand, so the byte ceiling is the
    /// caller's to state.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "aot_compile",
        level = tracing::Level::INFO,
        skip(self, compiling),
        err(Display),
    ))]
    fn compile(
        &self,
        compiling: Compiling<'_, P, Self>,
    ) -> Result<Self::Artifact> {
        let Compiling {
            program,
            machines,
            placement,
        } = compiling;
        let mut placed =
            vec![PlacedOn::Interpreted; program.records().to_usize()];
        ::polytime_backend_jit::settle(::polytime_backend_jit::Settled {
            shape: &self.options.shape,
            program,
            machines,
            placement,
            into: &mut placed,
        })?;
        let mut object = Vec::new();
        #[cfg(feature = "tracing")]
        let mut compiled = 0;
        let mut scratch = vec![0_u8; self.options.record_scratch];
        for record in self.ordinals(program)? {
            let Some(cell) = placed.get(record.to_usize()) else {
                bail!(
                    InvalidData,
                    "record {record} is never placed, and every record is"
                )
            };
            let Some(here) = cell.machine() else {
                continue;
            };
            let Some(index) = u16::try_from_usize(here) else {
                bail!(
                    InvalidData,
                    "a placement named machine {here}, which is wider than a \
                     machine index"
                )
            };
            let written = machines.region(Directed {
                index,
                into: &mut scratch,
                program,
                record,
            })?;
            let Some(body) = scratch.get(..written) else {
                bail!(
                    InvalidData,
                    "record {record} reported {written} bytes into the {} it \
                     is lent",
                    scratch.len()
                )
            };
            object.extend_from_slice(body);
            #[cfg(feature = "tracing")]
            {
                compiled += 1;
            }
        }

        #[cfg(feature = "tracing")]
        ::tracing::debug!(
            records = program.records(),
            compiled,
            interpreted = program.records().saturating_sub(compiled),
            bytes = object.len(),
            "an image is laid down"
        );
        Ok(object)
    }

    /// Answers what [`Self::reach_ir`] would ask of a machine.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "aot_extent_ir",
        level = tracing::Level::INFO,
        skip(self, extending),
        fields(reach = ?extending.reach),
        err(Display),
    ))]
    fn extent_ir<G>(&self, extending: Extending<'_, P, G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        let Extending {
            program,
            reach,
            plugin,
            capabilities,
        } = extending;
        let mut total = Extent::default();
        if !matches!(reach, Reach::Loaded) {
            return Ok(total);
        }
        for ordinal in self.ordinals(program)? {
            let extent = self.jit.extent_ir(Extending {
                capabilities,
                plugin,
                program,
                reach: Reach::Entered(ordinal),
            })?;
            total.records = total.records.saturating_add(extent.records);
            total.directives =
                total.directives.saturating_add(extent.directives);
            total.widest = Ord::max(total.widest, extent.widest);
        }
        Ok(total)
    }

    /// Opens every record of a program that is an IR rather than bytes.
    ///
    /// The path a frontend that never encoded anything takes. What the walk
    /// does is the same walk `Reach` names above; only where the records are
    /// read from differs, and this backend cannot tell the two apart.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "aot_reach_ir",
        level = tracing::Level::INFO,
        skip(self, directing),
        fields(reach = ?directing.reach),
        err(Display),
    ))]
    fn reach_ir<G, D>(&self, directing: Directing<'_, P, G, D>) -> Result<usize>
    where
        G: Guard + ?Sized,
        D: Machine + ?Sized,
    {
        let Directing {
            program,
            reach,
            plugin,
            machine,
        } = directing;
        if !matches!(reach, Reach::Loaded) {
            return Ok(0);
        }
        let mut opened = 0;
        for ordinal in self.ordinals(program)? {
            opened += self.jit.reach_ir(Directing {
                machine,
                plugin,
                program,
                reach: Reach::Entered(ordinal),
            })?;
        }
        #[cfg(feature = "tracing")]
        ::tracing::debug!(opened, "every record of an IR is opened");
        Ok(opened)
    }
}

impl<J> AotBackend<J> {
    /// Answers every record an IR defines, in ordinal order.
    ///
    /// Read through the trait and nowhere else, so a frontend that numbers
    /// its records sparsely is walked correctly: an ordinal naming no body is
    /// skipped rather than opened.
    fn ordinals(&self, program: &(impl Program + ?Sized)) -> Result<Vec<u32>> {
        let mut ordinals = Vec::new();
        for ordinal in 0..program.records() {
            if program.record(ordinal).is_none() {
                continue;
            }
            ordinals.push(ordinal);
        }
        if ordinals.len() > self.options.record_capacity.to_usize() {
            bail!(
                StorageFull,
                "the program names {} records and {} are allowed",
                ordinals.len(),
                self.options.record_capacity
            );
        }
        Ok(ordinals)
    }
}

/// Reads the PolyASM executable one program carries.
pub fn decode_image(program: &[u8]) -> Result<Image> {
    Ok(decode_program(program)?.1)
}

/// Reads one program's container header beside its executable.
///
/// A record compiled on its own has to be handed over under the same header
/// it arrived under, so the two are read together.
///
/// The envelope is read through the loader's own reader. Taking the payload
/// and looking for a section table in it opens only a container whose payload
/// begins with that table, and a source-language artifact writes its domain
/// records ahead of it, so every guest a real compilation produced was
/// refused here while the loader opened the same bytes. Two readers of one
/// format disagreed and the one nothing measured was the one that was wrong.
pub fn decode_program(program: &[u8]) -> Result<(Header, Image)> {
    let Ok(::polytime_core::portable::container::ExecutableContainer {
        header,
        sections,
    }) = ::polytime_core::portable::container::decode(program)
    else {
        bail!(InvalidData, "not a container")
    };
    for section in &sections {
        if section.standardized_kind() != SectionKind::PolytimeExecutable {
            continue;
        }
        return match decode_executable(section) {
            Err(error) => {
                bail!(InvalidData, "the executable does not decode: {error}")
            }
            Ok(image) => Ok((header, image)),
        };
    }
    bail!(InvalidData, "the container carries no PolyASM executable")
}
