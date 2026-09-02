//! Backend that compiles every record before any is entered.
//!
//! The one backend that names another. An ahead-of-time image is nothing but
//! the just-in-time compilation of every record, taken at once, so this is
//! built on a lazy [`Backend`] rather than beside it: each record is handed to
//! that backend on its own, exactly as it would be seen on first entry, and
//! the results are laid down together. That is the whole of what makes this
//! backend the one it is, and it is why the type parameter is a boundary and
//! not a name -- nothing here reads the lazy backend's internals.
//!
//! Taking the records together is what earns the difference. A lazy backend
//! cannot reach a callee it has not compiled yet, so it leaves a trampoline at
//! every call site; here every callee is already present, so a call naming a
//! record in this image is bound straight to it and the trampoline is gone.
//! [`object`] is where that is written down, so what was eliminated can be
//! read back rather than timed.
//!
//! It is **hardware-neutral**. The walk is this backend's and the object is
//! the machine's: nothing here spells an instruction, and every byte a record
//! becomes is written by whichever [`::polytime_core::machine::Machine`] the
//! caller handed over.
//!
//! [`AotBackend::compile_object`] is the exception that says why the rest is
//! shaped as it is. A host shared object is emitted by the ahead-of-time
//! implementation that already exists and is measured, and this crate reaches
//! it rather than writing a second one, so that changing the *path* a guest
//! takes changes nothing about the code that runs.

mod consts;
mod global;
pub mod object;
pub mod options;

use ::polyasm_format::{
    Header, SectionKind, decode_container, decode_sections,
    executable::{
        Image, Linkage, RelocationTarget, decode as decode_executable,
    },
    ir::Program,
};
pub use ::polytime_backend_jit::JitBackend;
pub use ::polytime_core::{
    Result,
    backend::{Backend, Extent, Reach},
    capability::Capabilities,
    environment::Environment,
    machine::Machine,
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
/// parameter rather than a name so that this crate depends on the lazy
/// backend's boundary and not on its internals.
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
    /// rather than being refused later by whatever was asked to open it.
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
    /// is the whole difference from compiling one record at a time. A call
    /// naming a host operation cannot be bound at all and stays a trampoline.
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
                let callee = match relocation.target() {
                    RelocationTarget::Function
                        if self.options.bind_direct_calls =>
                    {
                        Some(relocation.target_index())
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
                    site: relocation.place_offset(),
                });
            }
        }
        Ok(edges)
    }
}

impl<J> AotBackend<J> {
    /// Emits one decoded artifact as a linkable host object, ahead of time.
    ///
    /// This is the ahead-of-time policy applied to the emission that already
    /// exists: every record is compiled before any is entered, and what each
    /// record becomes is decided by the implementation that is measured
    /// today rather than by a second one written here. Nothing about the
    /// emitted code is this crate's, which is why the answer is that
    /// implementation's own object and not a shape of this crate's devising.
    ///
    /// It is an inherent method and not a [`Backend`] one because the answer
    /// is an artifact rather than a machine that was driven. The boundary
    /// above has no artifact in it, so putting this there would mean widening
    /// every backend for the sake of one.
    #[inline]
    pub fn compile_object(
        &self,
        artifact: &::polytime_runtime::PortableArtifact,
        exported: &[String],
        options: ::polytime_runtime::JitLoweringOptions,
    ) -> ::core::result::Result<
        ::polytime_jit::portable::aot::AotObject,
        ::polytime_portable::error::Error,
    > {
        artifact.compile_object(exported, options)
    }
}

impl<J> Backend for AotBackend<J>
where
    J: Backend,
{
    /// Names how this backend reaches a body, not what it reaches it on.
    #[inline]
    fn name(&self) -> &str {
        self.options.name.as_str()
    }

    /// Answers exactly what [`Self::reach`] would ask of a machine.
    ///
    /// The sum over every record, because that is what the walk opens. The
    /// widest is a maximum rather than a sum: a caller sizing one record's
    /// scratch needs the largest body and not the total.
    fn extent<G>(
        &self,
        program: &[u8],
        reach: Reach,
        plugin: &G,
        capabilities: &Capabilities,
    ) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        let mut total = Extent::default();
        if !matches!(reach, Reach::Loaded) {
            return Ok(total);
        }
        let image = decode_image(program)?;
        for record in self.defined(&image)? {
            let extent = self.jit.extent::<G>(
                program,
                Reach::Entered(record),
                plugin,
                capabilities,
            )?;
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
    /// `Reach::Entered` opens nothing because nothing was left to open. That
    /// asymmetry is the definition of eagerness rather than an optimisation:
    /// a caller that enters a record after this ran finds a body already
    /// there.
    fn reach<G, M>(
        &self,
        program: &[u8],
        reach: Reach,
        plugin: &G,
        machine: &mut M,
    ) -> Result<usize>
    where
        G: Guard + ?Sized,
        M: Machine + ?Sized,
    {
        if !matches!(reach, Reach::Loaded) {
            return Ok(0);
        }
        let image = decode_image(program)?;
        let mut opened = 0;
        for record in self.defined(&image)? {
            opened += self.jit.reach::<G, M>(
                program,
                Reach::Entered(record),
                plugin,
                machine,
            )?;
        }
        Ok(opened)
    }

    /// Answers what [`Self::reach_ir`] would ask of a machine.
    fn extent_ir<P, G>(
        &self,
        program: &P,
        reach: Reach,
        plugin: &G,
        capabilities: &Capabilities,
    ) -> Result<Extent>
    where
        P: Program + ?Sized,
        G: Guard + ?Sized,
    {
        let mut total = Extent::default();
        if !matches!(reach, Reach::Loaded) {
            return Ok(total);
        }
        for ordinal in self.ordinals(program)? {
            let extent = self.jit.extent_ir::<P, G>(
                program,
                Reach::Entered(ordinal),
                plugin,
                capabilities,
            )?;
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
    /// does is the same walk `Reach` names above; only where the records were
    /// read from differs, and this backend cannot tell the two apart.
    fn reach_ir<P, G, M>(
        &self,
        program: &P,
        reach: Reach,
        plugin: &G,
        machine: &mut M,
    ) -> Result<usize>
    where
        P: Program + ?Sized,
        G: Guard + ?Sized,
        M: Machine + ?Sized,
    {
        if !matches!(reach, Reach::Loaded) {
            return Ok(0);
        }
        let mut opened = 0;
        for ordinal in self.ordinals(program)? {
            opened += self.jit.reach_ir::<P, G, M>(
                program,
                Reach::Entered(ordinal),
                plugin,
                machine,
            )?;
        }
        Ok(opened)
    }

    /// Spreads every record of one program over the machines that are present.
    ///
    /// Placement is asked once per record by the backend underneath, and this
    /// one only decides that every record is reached. `placed` is written by
    /// that backend and read by the caller, so a seam between two machines is
    /// answered here exactly as it is answered lazily.
    fn place<P, G, L, M>(
        &self,
        program: &P,
        reach: Reach,
        plugin: &G,
        placement: &L,
        machines: &mut [&mut M],
        placed: &mut [PlacedOn],
    ) -> Result<usize>
    where
        P: Program + ?Sized,
        G: Guard + ?Sized,
        L: Placement + ?Sized,
        M: Machine + ?Sized,
    {
        if !matches!(reach, Reach::Loaded) {
            return Ok(0);
        }
        let mut opened = 0;
        for ordinal in self.ordinals(program)? {
            opened += self.jit.place::<P, G, L, M>(
                program,
                Reach::Entered(ordinal),
                plugin,
                placement,
                machines,
                placed,
            )?;
        }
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
pub fn decode_program(program: &[u8]) -> Result<(Header, Image)> {
    let view = match decode_container(program) {
        Err(error) => bail!(InvalidData, "not a container: {error}"),
        Ok(view) => view,
    };
    let sections = match decode_sections(view.payload()) {
        Err(error) => bail!(InvalidData, "no section table: {error}"),
        Ok(sections) => sections,
    };
    for section in &sections {
        if section.standardized_kind() != Some(SectionKind::PolytimeExecutable)
        {
            continue;
        }
        return match decode_executable(section) {
            Err(error) => {
                bail!(InvalidData, "the executable does not decode: {error}")
            }
            Ok(image) => Ok((view.header(), image)),
        };
    }
    bail!(InvalidData, "the container carries no PolyASM executable")
}
