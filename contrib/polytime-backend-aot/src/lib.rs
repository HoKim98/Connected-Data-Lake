//! Backend that defines the form the target takes: ahead of time. Every
//! record is compiled before any is entered.
//!
//! The one backend that names another. An ahead-of-time image is the
//! just-in-time compilation of every record, taken at once, so this backend
//! stands on the lazy [`JitBackend`]: the program is shaped once under that
//! backend's policy, a placement is settled over that shape, and each record
//! is opened by that backend exactly as on first entry. That is the whole of
//! what makes this backend the one it is.
//!
//! Taking the records together is what earns the difference. A lazy backend
//! reaches a callee once that callee is compiled, so it leaves a trampoline at
//! every call site; here every callee stands in the image, so a call naming a
//! record in this image binds straight to it and the trampoline goes away.
//! The object this backend writes is where that is written down, so a reader
//! reads back what is eliminated.
//!
//! [`AotBackend::lay`] is the walk itself, and every caller that compiles a
//! whole program reaches it: one shape, every record it names directed into
//! one machine under the [`AotBackend::strict`] setting, a throwaway [`Trial`]
//! machine where a caller lends one, and a [`Keeping`] the caller reads where
//! the machine put each record through.
//!
//! [`AotBackend`] is the one item this crate is reached through: every setting
//! is a field of it, built through [`From`] over the just-in-time backend or
//! through [`Default`]. The items beside it are the ones
//! `polytime::Runtime` names when it composes this form.
//!
//! It is **hardware-neutral**. The walk is this backend's and the object is
//! the machine's: every instruction and every byte a record becomes is
//! written by whichever [`::polytime_core::machine::Machine`] the caller
//! handed over. What this crate answers is a machine that is driven.

#![feature(macro_attr)]
#![recursion_limit = "512"]

extern crate alloc;

mod consts;
mod global;
mod lay;
mod link;
mod object;

use ::alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};
use ::core::time::Duration;
use ::std::path::PathBuf;

use ::polyasm_format::{
    Header, SectionKind,
    executable::{
        Image, Linkage, RelocationTarget, decode as decode_executable,
    },
    ir::{Program, Site},
};
use ::polytime_backend_jit::{
    JitBackend, Settling,
    analysis::{Bodies, steps::Body},
    settle,
    walk::Shape,
};
use ::polytime_core::machine::{WrittenThrough, written_through};
use ::polytime_core::{
    Result,
    backend::{
        Backend, Compiling, Directing, Extending, Extent, Reach, Reacher,
    },
    machine::{Machine, Machines, Member},
    placement::{Placed as PlacedOn, Placement},
    plugin::{Guard, Stop, Stopped},
    portable::site::Site as StopSite,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

pub use self::lay::{Keeping, Laid, Laying, Reaching, Records, Trial};
use self::{
    lay::{Keep, Measuring},
    link::Compiled,
    object::{Edge, Placed},
};

/// The ahead-of-time backend over the generator it is built on.
///
/// Naming it here is what the crate is for: an image compiled ahead of time
/// is the same generator's work, asked for every record at once.
pub type AheadOfTime = AotBackend<JitBackend>;

/// The ahead-of-time form a target takes: every record of a program stands
/// runnable before any is entered.
///
/// `J` is the just-in-time backend every record's body comes from, and every
/// other field is a setting. [`From`] opens the form over a just-in-time
/// backend a caller composed, with every setting at the constant
/// `crate::consts` declares for it, and [`Default`] does the same over the
/// just-in-time backend's own default.
#[derive(Clone, Debug)]
pub struct AotBackend<J> {
    /// The just-in-time backend every record's body comes from.
    pub jit: J,

    /// The most records one image carries.
    pub record_capacity: u32,

    /// Bytes of scratch one record's just-in-time compilation is given.
    pub record_scratch: usize,

    /// Byte alignment each record's compiled body is placed at.
    pub code_align: u32,

    /// Whether a call naming a record in this image is bound directly.
    ///
    /// An ahead-of-time image holds every callee compiled beside its caller,
    /// so a call binds straight to its callee and skips the trampoline a lazy
    /// backend leaves at each call site. Turning it off trampolines every
    /// call site, which is the just-in-time shape.
    pub bind_direct_calls: bool,

    /// Version stamped into the emitted object.
    pub object_version: u16,

    /// Names how this backend reaches a body.
    ///
    /// A backend is hardware-neutral, so the name states the policy (every
    /// record before any is entered) and the target stays with the machine.
    pub name: String,

    /// Whether the first record a walk stops ends the compilation.
    ///
    /// The first stop a walk reports is the answer either way, and this names
    /// what that answer ends. Set, the first stop ends the compilation,
    /// naming the record, the program counter, the step spelled there and the
    /// stop. Clear, the record stays out of the image, its first stop counts
    /// as its cause, and the compilation lays down every other record: each
    /// record walks first against a counter, which spells zero instructions
    /// and admits every directive, and then against a throwaway machine where
    /// the caller lends one, so the kept machine receives the records that
    /// walk to their end.
    pub strict: bool,

    /// Whether a lay reports how far it has got.
    pub progress: bool,

    /// The compiler driver that links every part a frontend translated into
    /// target code into one shared object.
    pub linker: String,

    /// The directory every linked object is kept in, under the stamp of its
    /// parts.
    pub directory: PathBuf,

    /// How long an entry of [`Self::directory`] stands unread before a link
    /// removes it, so the directory keeps the objects compilations open.
    pub kept_for: Duration,
}

impl<J> From<J> for AotBackend<J> {
    /// Opens the ahead-of-time form over `jit`, every setting at the
    /// constant declared for it.
    #[inline]
    fn from(jit: J) -> Self {
        Self {
            jit,
            record_capacity: consts::RECORD_CAPACITY,
            record_scratch: consts::RECORD_SCRATCH,
            code_align: consts::CODE_ALIGN,
            bind_direct_calls: consts::BIND_DIRECT_CALLS,
            object_version: consts::OBJECT_VERSION,
            name: consts::NAME.to_string(),
            strict: consts::STRICT,
            progress: consts::PROGRESS,
            linker: consts::LINKER.to_string(),
            directory: PathBuf::from(consts::DIRECTORY),
            kept_for: consts::KEPT_FOR,
        }
    }
}

impl<J: Default> Default for AotBackend<J> {
    /// Opens the ahead-of-time form over the just-in-time backend's own
    /// default, every setting at the constant declared for it.
    #[inline]
    fn default() -> Self {
        Self::from(J::default())
    }
}

impl<J> AotBackend<J> {
    /// Answers every call site in the image and what it binds to.
    ///
    /// A call naming a record this image defines binds straight to it, which
    /// is the whole difference from compiling one record at a time. A generic
    /// syscall relocation stays a trampoline. Dedicated ePipe and runtime
    /// instructions carry their named registers in the body itself, so they
    /// add zero syscall edges here and reach the machine that emits that one
    /// operation unchanged.
    pub(crate) fn edges(&self, image: &Image) -> Result<Vec<Edge>> {
        let mut edges = Vec::new();
        for (record, function) in image.functions().iter().enumerate() {
            if function.linkage() == Linkage::Import {
                continue;
            }
            let Some(caller) = u32::try_from_usize(record) else {
                bail!(
                    StorageFull,
                    "the image names more records than an ordinal counts"
                )
            };
            for relocation in function.relocations() {
                let callee = match relocation.target {
                    RelocationTarget::Function if self.bind_direct_calls => {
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

    /// Answers every call site of a program that is an IR, and what it binds
    /// to.
    ///
    /// A program that carries its bytes is read through its relocations,
    /// which is [`Self::edges`]. One built as an IR alone is read through
    /// [`Program::callee`], which names exactly the direct calls, at the
    /// program counter the step stands at.
    pub(crate) fn edges_ir<P>(&self, program: &P) -> Result<Vec<Edge>>
    where
        P: Program + ?Sized,
    {
        if let Some(encoded) = program.encoded() {
            return self.edges(&decode_image(encoded)?);
        }
        let mut edges = Vec::new();
        for record in 0..program.records() {
            for index in 0..program.length(record) {
                let site = Site { record, index };
                let Some(callee) = program.callee(site) else {
                    continue;
                };
                edges.push(Edge {
                    caller: record,
                    callee: self.bind_direct_calls.then_some(callee),
                    site: program.counter(site).unwrap_or(index),
                });
            }
        }
        Ok(edges)
    }
}

impl<M, L> AotBackend<JitBackend<M, L>> {
    /// Opens every record of a shaped program on the default machine.
    fn opened<G, D>(&self, opened: Opened<'_, G, D>) -> Result<usize>
    where
        G: Guard + ?Sized,
        D: Machine + ?Sized,
    {
        let Opened {
            bodies,
            plugin,
            machine,
        } = opened;
        let placed = self.jit.placed()?;
        let laid = self.lay(Laying {
            bodies,
            records: Records::Every,
            plugin,
            machine,
            trial: &mut (),
            keeping: &mut (),
            placed: &placed,
            here: ::polytime_core::consts::DEFAULT_MACHINE.to_usize(),
        })?;
        ::wasm_direct_core::tracing::debug!(
            opened = laid.kept.len(),
            stopped = ?laid.stopped,
            "every record of a program is opened"
        );
        Ok(laid.kept.len())
    }
}

/// One shaped program, laid into one machine.
struct Opened<'a, G: ?Sized, D: ?Sized> {
    /// The program, shaped once.
    bodies: &'a Bodies,
    /// The composed plugin.
    plugin: &'a G,
    /// The machine every record is directed into.
    machine: &'a mut D,
}

impl<M, L> Reacher for AotBackend<JitBackend<M, L>> {
    /// Every record laid down, and the object that indexes them.
    type Artifact = Compiled;

    /// Names how this backend reaches a body.
    #[inline]
    fn name(&self) -> &str {
        self.name.as_str()
    }

    /// Answers exactly what [`Self::reach`] would ask of a machine.
    ///
    /// One shape and one count over every record. The widest is a maximum: a
    /// caller sizing one record's scratch needs the largest body.
    #[::wasm_direct_core::tracing::instrument(
        name = "aot_extent",
        level = Level::INFO,
        fields(reach = ?extending.reach),
        err(Display),
    )]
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
        if !matches!(reach, Reach::Loaded) {
            return Ok(Extent::default());
        }
        self.measure(Measuring {
            bodies: &self.jit.shape(program)?,
            plugin,
            capabilities,
        })
    }

    /// Opens every record before any is entered.
    ///
    /// `Reach::Loaded` is the whole of what this backend does, and
    /// `Reach::Entered` opens zero records because the load opened them all.
    /// That asymmetry is the definition of eagerness: a caller that enters a
    /// record after this runs finds its body in place.
    #[::wasm_direct_core::tracing::instrument(
        name = "aot_reach",
        level = Level::INFO,
        fields(reach = ?directing.reach),
        err(Display),
    )]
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
        self.opened(Opened {
            bodies: &self.jit.shape(program)?,
            plugin,
            machine,
        })
    }
}

/// This backend lays down every record of the program it is handed.
impl<P, M, L> Backend<P> for AotBackend<JitBackend<M, L>>
where
    P: Program + ?Sized,
    M: Machines<P>,
    L: Placement<P>,
{
    /// The set the backend underneath drives, because this one drives it.
    type Machines = M;
    /// The policy the backend underneath places by, for the same reason.
    type Placement = L;

    /// Writes every record of one program, each on the machine it is placed
    /// on.
    ///
    /// The program is shaped once under the lazy backend's policy and the
    /// placement is settled over that shape for every record and kept there,
    /// because where a record goes is known before any is written: a call
    /// becomes one thing where the callee is on this machine and another
    /// where the callee stands elsewhere, and the first record written calls
    /// the last as readily as the next. It is settled in call order from the
    /// entry, so each record is asked with the machine its caller landed
    /// on.
    ///
    /// A record the placement leaves to the interpreter adds zero bytes, and
    /// the compilation goes on: an interpreter steps the record as it stands,
    /// and an empty body would claim the record is compiled. A record placed
    /// on a machine outside the set stands on the machine a later reach hands
    /// over, and that reach lays it.
    ///
    /// A member that takes a record whole is handed it as one region and lent
    /// [`AotBackend::record_scratch`] bytes for it, and the bytes it writes
    /// are laid into the object at [`AotBackend::code_align`]. Every other
    /// member is directed step by step under the [`AotBackend::strict`]
    /// setting, and its bytes stay in the machine that wrote them. A whole
    /// record its member stops stands under the same setting: clear, it is
    /// left out under its cause, and set, it ends the compilation there.
    #[::wasm_direct_core::tracing::instrument(
        name = "aot_compile",
        level = Level::INFO,
        err(Display),
    )]
    fn compile<G>(
        &self,
        compiling: Compiling<'_, P, G, Self>,
    ) -> Result<Self::Artifact>
    where
        G: Guard + ?Sized,
    {
        let Compiling {
            program,
            plugin,
            machines,
            placement,
        } = compiling;
        if let Some(compiled) = link::linked(link::Linking {
            program,
            machines: &*machines,
            linker: &self.linker,
            directory: &self.directory,
            kept_for: self.kept_for,
        })? {
            return Ok(compiled);
        }
        let bodies = self.jit.shape_ir(program)?;
        let count = bodies.bodies().len();
        if count > self.record_capacity.to_usize() {
            bail!(
                StorageFull,
                "the program names {count} records and {} are allowed",
                self.record_capacity
            );
        }
        let mut placed =
            vec![PlacedOn::Interpreted; program.records().to_usize()];
        settle(Settling {
            bodies: &bodies,
            program,
            machines: &*machines,
            placement,
            plugin,
            into: &mut placed,
        })?;
        let mut whole = Whole {
            code: Vec::new(),
            index: Vec::new(),
            align: self.code_align.to_usize().max(1),
            scratch: vec![0_u8; self.record_scratch],
        };
        let mut scratch = Vec::new();
        let mut laid = Laid::default();
        for body in bodies.bodies() {
            let Some(here) = placed
                .get(body.record.to_usize())
                .and_then(PlacedOn::machine)
            else {
                continue;
            };
            let Some(index) = u16::try_from_usize(here) else {
                bail!(
                    InvalidData,
                    "a placement named machine {here}, which is wider than a \
                     machine index"
                )
            };
            if index >= M::COUNT {
                continue;
            }
            machines.direct(
                index,
                Handed {
                    backend: self,
                    bodies: &bodies,
                    body,
                    program,
                    plugin,
                    placed: &placed,
                    here,
                    scratch: &mut scratch,
                    laid: &mut laid,
                    whole: &mut whole,
                },
            )?;
        }
        laid.settle();
        let Some(mut settled) = self.jit.settled.try_write() else {
            bail!(
                ResourceBusy,
                "a placement is settled while a reach reads the last one"
            )
        };
        *settled = placed;
        let object = whole.object(&Objecting {
            edges: &self.edges_ir(program)?,
            version: self.object_version,
        })?;
        ::wasm_direct_core::tracing::info!(
            records = program.records(),
            directed = laid.kept.len(),
            whole = whole.index.len(),
            bytes = object.len(),
            "an image is laid down"
        );
        Ok(Compiled { object, laid })
    }

    /// Answers what [`Self::reach_ir`] would ask of a machine.
    #[::wasm_direct_core::tracing::instrument(
        name = "aot_extent_ir",
        level = Level::INFO,
        fields(reach = ?extending.reach),
        err(Display),
    )]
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
        if !matches!(reach, Reach::Loaded) {
            return Ok(Extent::default());
        }
        self.measure(Measuring {
            bodies: &self.jit.shape_ir(program)?,
            plugin,
            capabilities,
        })
    }

    /// Opens every record of a program handed over as an IR.
    ///
    /// The path a frontend takes when it hands over an IR alone. The walk is
    /// the same walk `Reach` names above; only where the records are read
    /// from differs, and this backend walks both the same way.
    #[::wasm_direct_core::tracing::instrument(
        name = "aot_reach_ir",
        level = Level::INFO,
        fields(reach = ?directing.reach),
        err(Display),
    )]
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
        self.opened(Opened {
            bodies: &self.jit.shape_ir(program)?,
            plugin,
            machine,
        })
    }
}

/// The records a compilation hands whole to a machine that takes them so,
/// and the bytes they become.
struct Whole {
    /// The bytes, each record at an aligned offset from the first.
    code: Vec<u8>,
    /// Where each record's bytes sit in [`Self::code`].
    index: Vec<Placed>,
    /// The alignment each record's bytes begin at.
    align: usize,
    /// The room one record is written into.
    scratch: Vec<u8>,
}

/// What the object around the bytes carries.
struct Objecting<'a> {
    /// Every call site and what it binds to.
    edges: &'a [Edge],
    /// The version the object is stamped with.
    version: u16,
}

impl Whole {
    /// Lays one record's bytes down at the next aligned offset.
    fn push(&mut self, record: u32, written: usize) -> Result<()> {
        let Some(body) = self.scratch.get(..written) else {
            bail!(
                InvalidData,
                "record {record} reported {written} bytes into the {} it is \
                 lent",
                self.scratch.len()
            )
        };
        let start = self.code.len().next_multiple_of(self.align);
        self.code.resize(start, 0);
        self.code.extend_from_slice(body);
        let (Some(offset), Some(length)) =
            (u32::try_from_usize(start), u32::try_from_usize(written))
        else {
            bail!(
                StorageFull,
                "record {record} is laid past the bytes an object addresses"
            )
        };
        self.index.push(Placed {
            length,
            offset,
            record,
        });
        Ok(())
    }

    /// Writes the object: header, index, call graph, then the bytes.
    ///
    /// The index is written with offsets from the start of the object, so the
    /// bytes are placed at an aligned start past the call graph and every
    /// recorded offset is moved by that start.
    fn object(&self, objecting: &Objecting<'_>) -> Result<Vec<u8>> {
        let &Objecting { edges, version } = objecting;
        let table = object::HEADER_BYTES
            .saturating_add(
                self.index.len().saturating_mul(object::RECORD_BYTES),
            )
            .saturating_add(edges.len().saturating_mul(object::EDGE_BYTES));
        let start = table.next_multiple_of(self.align);
        let (Some(code_start), Some(code_bytes)) = (
            u32::try_from_usize(start),
            u32::try_from_usize(self.code.len()),
        ) else {
            bail!(StorageFull, "the object outgrows the bytes it addresses")
        };
        let mut index = Vec::with_capacity(self.index.len());
        for entry in &self.index {
            let Some(offset) = entry.offset.checked_add(code_start) else {
                bail!(StorageFull, "the object outgrows the bytes it addresses")
            };
            index.push(Placed { offset, ..*entry });
        }
        let mut object = vec![0_u8; start];
        object::write(
            version,
            &index,
            edges,
            code_start,
            code_bytes,
            &mut object,
        )?;
        object.extend_from_slice(&self.code);
        Ok(object)
    }
}

/// One record handed to the member a placement chose for it.
struct Handed<'a, 'p, M, L, P: ?Sized, G: ?Sized> {
    /// The backend whose policy lays the record.
    backend: &'a AotBackend<JitBackend<M, L>>,
    /// The program, shaped once.
    bodies: &'a Bodies,
    /// The record being laid.
    body: &'a Body,
    /// The program the record belongs to.
    program: &'a P,
    /// The composed plugin.
    plugin: &'a G,
    /// Where every record of the program stands.
    placed: &'a [PlacedOn],
    /// Which member of the placement the record goes to.
    here: usize,
    /// Where the plan is built.
    scratch: &'p mut Vec<(u32, Shape)>,
    /// Where a record left out is counted.
    laid: &'p mut Laid,
    /// The records laid whole and their bytes.
    whole: &'p mut Whole,
}

impl<M, L, P, G> Member<P> for Handed<'_, '_, M, L, P, G>
where
    P: Program + ?Sized,
    G: Guard + ?Sized,
{
    /// The unit, because the lay writes down what the record becomes on the
    /// way.
    type Answer = ();

    /// Lays the record into the member the set lends.
    fn with<D>(self, machine: &mut D) -> Result<Self::Answer>
    where
        D: Machine<P>,
    {
        let Self {
            backend,
            bodies,
            body,
            program,
            plugin,
            placed,
            here,
            scratch,
            laid,
            whole,
        } = self;
        if D::WHOLE {
            let mut stop = None;
            let written = (|| {
                if !plugin.admits_record(body.record) {
                    stop = Some(Stop::Record);
                    let first = bodies.window(body).first();
                    let pc = first.map_or(body.pc, |step| step.pc);
                    plugin.stopped(Stopped {
                        site: StopSite {
                            function: body.record,
                            pc,
                        },
                        stop: Stop::Record,
                    })?;
                    let opcode = first.map(|step| step.opcode);
                    bail!(
                        PermissionDenied,
                        "record {} at PC {pc} ({opcode:?}): Record",
                        body.record
                    )
                }
                let written = written_through(WrittenThrough {
                    into: &mut whole.scratch,
                    machine: &*machine,
                    program,
                    record: body.record,
                });
                let settled = plugin.settled(body.record).or_else(|fault| {
                    plugin.stopped(Stopped {
                        site: StopSite {
                            function: body.record,
                            pc: bodies
                                .window(body)
                                .last()
                                .map_or(body.pc, |step| step.pc),
                        },
                        stop: Stop::Settled,
                    })?;
                    Err(fault)
                });
                let written = written?;
                if let Err(fault) = settled {
                    stop = Some(Stop::Settled);
                    return Err(fault);
                }
                Ok(written)
            })();
            return match written {
                Ok(written) => whole.push(body.record, written),
                Err(fault) if backend.strict => Err(fault),
                Err(fault) => {
                    laid.tally(match stop {
                        Some(stop) => {
                            format!("a check stopped the body: {stop:?}")
                        }
                        None => format!(
                            "the machine stops {} while lowering this body whole",
                            fault.kind()
                        ),
                    });
                    Ok(())
                }
            };
        }
        backend.keep(Keep {
            bodies,
            body,
            plugin,
            machine,
            trial: &mut (),
            keeping: &mut (),
            scratch,
            placed,
            here,
            laid,
        })?;
        Ok(())
    }
}

/// Reads the PolyASM executable one program carries.
pub(crate) fn decode_image(program: &[u8]) -> Result<Image> {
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
/// records ahead of it, so the two readers of one format would disagree.
pub(crate) fn decode_program(program: &[u8]) -> Result<(Header, Image)> {
    let Ok(::polytime_core::portable::container::ExecutableContainer {
        header,
        sections,
    }) = ::polytime_core::portable::container::decode(program)
    else {
        bail!(InvalidData, "the bytes hold no container")
    };
    for section in &sections {
        if section.standardized_kind() != SectionKind::PolytimeExecutable {
            continue;
        }
        return match decode_executable(section) {
            Err(error) => {
                bail!(InvalidData, "the executable fails to decode: {error}")
            }
            Ok(image) => Ok((header, image)),
        };
    }
    bail!(InvalidData, "the container carries no PolyASM executable")
}
