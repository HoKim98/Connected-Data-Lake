//! One PolyASM program opened for a machine's record ABI, with its records
//! laid into that machine through `polytime::Runtime`.
//!
//! The frontend the source language names translates the input, the
//! ahead-of-time backend shapes it once under the inert policy, and every
//! record the entry reaches is laid into the chosen machine under the strict
//! stopping option, so the first record the machine stops ends the build.
//! The plugins come from the machine's own
//! [`polytime::core::capability::Capabilities::requires`], chained with the
//! fuel and cost checks the command line names.

use super::*;
use polyasm_format::{port, syscall::PointerWidth};
use polytime::{
    Laying, Runtime,
    backend_aot::{AotBackend, Laid},
    backend_jit::{
        JitBackend,
        allocation::{self, Allocated, Allocating, RegisterMap},
        analysis::{Bodies, ShapeOptions},
    },
    core::{
        ir::Image,
        machine::Emitter,
        plugin::{ChainPlugin, Plugin, Transforming},
        portable::link::DataPlacement,
    },
    frontend_polyasm::PolyasmFrontend,
    plugin_bounds::BoundsPlugin,
    plugin_cost::CostPlugin,
    plugin_fuel::FuelPlugin,
    plugin_loops::LoopsPlugin,
};
use wasm_direct_core::error::error;

/// The combination every machine target lays its records through, with the
/// plugin chain left to the machine.
type Lane<F, G> = Runtime<F, G, AotBackend<JitBackend>, ()>;

/// The source languages a machine build reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Language {
    /// A linked PolyASM container, `.poly`.
    Polyasm,
    /// C source, `.c`.
    #[cfg(feature = "machine-sources")]
    C,
    /// C++ source, `.cc`, `.cpp` and `.cxx`.
    #[cfg(feature = "machine-sources")]
    Cxx,
    /// The textual PolyASM source language, `.polysrc`.
    #[cfg(feature = "machine-sources")]
    Polysrc,
    /// LLVM IR, `.ll` and `.bc`.
    #[cfg(feature = "machine-sources")]
    Llvm,
}

impl Language {
    /// Answers the language a source file's extension names.
    fn of(source: &Path) -> Result<Self> {
        let extension = source
            .extension()
            .and_then(|extension| extension.to_str())
            .unwrap_or_default();
        match extension {
            "poly" => Ok(Self::Polyasm),
            #[cfg(feature = "machine-sources")]
            "c" => Ok(Self::C),
            #[cfg(feature = "machine-sources")]
            "cc" | "cpp" | "cxx" => Ok(Self::Cxx),
            #[cfg(feature = "machine-sources")]
            "polysrc" => Ok(Self::Polysrc),
            #[cfg(feature = "machine-sources")]
            "ll" | "bc" => Ok(Self::Llvm),
            _ => bail!(
                InvalidInput,
                "a machine reads a .poly container or a source its frontends \
                 translate: {}",
                source.display()
            ),
        }
    }
}

/// The checks every machine build chains beside the plugins its machine
/// requires. Their defaults admit everything.
#[derive(Clone, Debug, Args)]
#[group(skip)]
pub(super) struct Checks {
    #[command(flatten)]
    fuel: FuelPlugin,
    #[command(flatten)]
    cost: CostPlugin,
}

impl Checks {
    /// Answers the fuel and cost checks as one chain.
    pub(super) fn chain(&self) -> ChainPlugin<FuelPlugin, CostPlugin> {
        ChainPlugin {
            first: self.fuel,
            second: self.cost.clone(),
        }
    }
}

/// The options of the source-language frontends.
#[cfg(feature = "machine-sources")]
#[derive(Clone, Debug, Args)]
#[group(skip)]
pub(super) struct Sources {
    #[command(flatten)]
    c: polytime::frontend_c::CFrontend,
    #[command(flatten)]
    llvm: polytime::frontend_llvm::LlvmFrontend,
    #[command(flatten)]
    polysrc: polytime::frontend_cranelift::CraneliftFrontend,
}

pub(super) struct Opening<'a> {
    pub source: &'a Path,
    pub entry: Option<u32>,
    pub memory: Option<&'a Path>,
    /// The width of the machine the image lands on, which picks the port of
    /// a width-unfixed image.
    pub width: PointerWidth,
    /// The checks every build chains.
    pub checks: &'a Checks,
    /// The options of the source-language frontends.
    #[cfg(feature = "machine-sources")]
    pub sources: &'a Sources,
}

pub(super) struct Program {
    /// The program shaped once, the shape every machine lays from.
    bodies: Bodies,
    /// The checks every build chains.
    pub(super) checks: Checks,
    pub data_placements: Vec<DataPlacement>,
    pub entry: u32,
    /// The linked image, which a design reads its record table from, where
    /// the frontend answers a linked container.
    pub image: Option<Image>,
    pub linked_data_bytes: usize,
    pub memory: Vec<u8>,
}

/// One source a frontend translates into its own IR.
#[cfg(feature = "machine-sources")]
struct Translated<'a, F> {
    checks: &'a Checks,
    entry: Option<u32>,
    frontend: F,
    source: &'a [u8],
}

pub(super) struct Emission<'a, M: Emitter> {
    pub bodies: &'a Bodies,
    pub machine: &'a mut M,
}

/// Answers the combination a machine build lays a source frontend's program
/// through: the ahead-of-time backend over the inert shape, stopping at the
/// first record a machine stops.
#[cfg(feature = "machine-sources")]
fn lane<F>(frontend: F) -> Lane<F, ()> {
    Runtime::new(frontend, (), backend(), ())
}

/// Answers the combination that reads a `.poly` through the PolyASM frontend,
/// linked against the heap ceiling `heap_end`, and lays it the way [`lane`]
/// lays every source.
fn polyasm(heap_end: Option<u64>) -> Lane<PolyasmFrontend, ()> {
    Runtime::polyasm(heap_end).with_backend(backend())
}

/// Answers the ahead-of-time backend over the inert shape, stopping at the
/// first record a machine stops.
fn backend() -> AotBackend<JitBackend> {
    let jit = JitBackend {
        shape: ShapeOptions {
            spread_at_an_ending: false,
            ..ShapeOptions::inert()
        },
        ..JitBackend::default()
    };
    AotBackend {
        strict: true,
        ..AotBackend::from(jit)
    }
}

impl Program {
    pub(super) fn open(opening: Opening<'_>) -> Result<Self> {
        let Opening {
            source,
            entry,
            memory,
            width,
            checks,
            #[cfg(feature = "machine-sources")]
            sources,
        } = opening;
        let read = std::fs::read(source)?;
        let image = match Language::of(source)? {
            Language::Polyasm => {
                let bytes = match port::port(&read, width) {
                    Ok(bytes) => bytes,
                    Err(error) => bail!(
                        InvalidData,
                        "porting the image to a {}-bit machine answered \
                         {error}",
                        u8::from(width)
                    ),
                };
                polyasm(polytime_core::geometry::stack_base())
                    .translate(bytes)?
            }
            #[cfg(feature = "machine-sources")]
            Language::C => {
                return Self::translated(Translated {
                    checks,
                    entry,
                    frontend: sources.c.clone(),
                    source: &read,
                });
            }
            #[cfg(feature = "machine-sources")]
            Language::Cxx => {
                return Self::translated(Translated {
                    checks,
                    entry,
                    frontend: polytime::frontend_c::CxxFrontend::from(
                        sources.c.clone(),
                    ),
                    source: &read,
                });
            }
            #[cfg(feature = "machine-sources")]
            Language::Polysrc => {
                lane(sources.polysrc.clone()).translate(&read)?
            }
            #[cfg(feature = "machine-sources")]
            Language::Llvm => lane(sources.llvm.clone()).translate(&read)?,
        };
        if image.lifecycle().is_some() {
            bail!(
                InvalidInput,
                "this container declares runtime works; the selected machine \
                 enters a record ABI"
            )
        }
        let Some(entry) = entry.or(image.header().entry) else {
            bail!(
                InvalidInput,
                "the container declares no machine entry; name one with \
                 --machine-record"
            )
        };
        if !image
            .functions()
            .iter()
            .any(|function| function.record == entry)
        {
            bail!(InvalidInput, "the container defines no record {entry}")
        }
        let Ok(memory_bytes) = usize::try_from(image.memory_bytes()) else {
            bail!(OutOfMemory, "machine memory outgrows this process")
        };
        let initial = memory.map(std::fs::read).transpose()?;
        // A record borrows caller-owned memory at times without declaring a
        // guest allocation. The explicit input file supplies that
        // invocation's extent before execution begins.
        let memory_bytes =
            memory_bytes.max(initial.as_ref().map_or(0, Vec::len));
        let mut linear = Vec::new();
        linear
            .try_reserve_exact(memory_bytes)
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
        linear.resize(memory_bytes, 0);
        let Some(data) = linear.get_mut(..image.data().len()) else {
            bail!(InvalidData, "linked data outgrows declared linear memory")
        };
        data.copy_from_slice(image.data());
        if let Some(initial) = initial {
            linear[..initial.len()].copy_from_slice(&initial);
        }
        let bodies = polyasm(None).shape(&image)?;
        Ok(Self {
            bodies,
            checks: checks.clone(),
            data_placements: image.linked().data_placements.clone(),
            entry,
            linked_data_bytes: image.data().len(),
            image: Some(image),
            memory: linear,
        })
    }

    /// Opens a program a source frontend translates into its own IR.
    ///
    /// The IR carries its records and its constants, which land at the head
    /// of linear memory, and names no linked container, so a target that
    /// reads a container's record table stops on it.
    #[cfg(feature = "machine-sources")]
    fn translated<F>(translated: Translated<'_, F>) -> Result<Self>
    where
        F: polytime::core::frontend::Frontend,
    {
        use polyasm_format::ir::Program as _;

        let Translated {
            checks,
            entry,
            frontend,
            source,
        } = translated;
        let runtime = lane(frontend);
        let program = runtime.translate(source)?;
        let Some(entry) = entry.or(program.entry()) else {
            bail!(
                InvalidInput,
                "the translated program names no entry; name one with \
                 --machine-record"
            )
        };
        let bodies = runtime.shape(&program)?;
        let memory = program.constants().to_vec();
        Ok(Self {
            bodies,
            checks: checks.clone(),
            data_placements: Vec::new(),
            entry,
            linked_data_bytes: memory.len(),
            image: None,
            memory,
        })
    }

    /// Lays every record the entry reaches into `machine`.
    #[inline]
    pub(super) fn emit(&self, machine: &mut impl Emitter) -> Result<()> {
        self.emit_bodies(Emission {
            bodies: &self.bodies,
            machine,
        })
    }

    /// Answers the program with its registers allocated over one machine's
    /// register map, rooted at the entry.
    pub(super) fn allocated(&self, map: RegisterMap) -> Result<Allocated> {
        allocation::allocate(Allocating {
            entry: self.entry,
            map,
            program: &self.bodies,
        })
    }

    pub(super) fn allocated_all(&self, map: RegisterMap) -> Result<Allocated> {
        allocation::allocate_all(Allocating {
            entry: self.entry,
            map,
            program: &self.bodies,
        })
    }

    /// Conservatively bounds one invocation's statically reserved frame.
    pub(super) fn frame_bytes(&self) -> Result<u32> {
        let mut largest = 0_u32;
        for body in self.bodies.bodies() {
            let mut bytes = 0_u32;
            for step in self.bodies.window(body).iter().filter(|step| step.live)
            {
                let reserved = match step.opcode {
                    polyasm_format::executable::Opcode::PushFrameSave => {
                        u32::try_from(step.immediate).map_err(|_| {
                            error!(
                                InvalidData,
                                "frame extent lies beyond the guest address \
                                 range"
                            )
                        })?
                    }
                    polyasm_format::executable::Opcode::StackAlloc32 => {
                        step.aux
                    }
                    _ => continue,
                };
                bytes = bytes.checked_add(reserved).ok_or_else(|| {
                    error!(
                        InvalidData,
                        "frame reservations exceed the guest address range"
                    )
                })?;
            }
            largest = largest.max(bytes);
        }
        Ok(largest)
    }

    /// Lays every record the entry reaches over `bodies` into one machine,
    /// under the plugins the machine requires and the checks the command
    /// line names.
    pub(super) fn emit_bodies<M: Emitter>(
        &self,
        emission: Emission<'_, M>,
    ) -> Result<()> {
        let Emission { bodies, machine } = emission;
        let requires = machine.capabilities().requires;
        let bounded = requires.contains(&polyasm_format::plugin::Role::Bounds);
        let looped = requires.contains(&polyasm_format::plugin::Role::Loops);
        let checks = self.checks.chain();
        let laying = Laying {
            bodies,
            entry: self.entry,
            machine,
        };
        let laid = match (bounded, looped) {
            (true, true) => self.lay(
                ChainPlugin {
                    first: ChainPlugin {
                        first: self.bounds()?,
                        second: LoopsPlugin::default(),
                    },
                    second: checks,
                },
                laying,
            ),
            (true, false) => self.lay(
                ChainPlugin {
                    first: self.bounds()?,
                    second: checks,
                },
                laying,
            ),
            (false, true) => self.lay(
                ChainPlugin {
                    first: LoopsPlugin::default(),
                    second: checks,
                },
                laying,
            ),
            (false, false) => self.lay(checks, laying),
        }?;
        ::wasm_direct_core::tracing::debug!(
            laid = laid.kept.len(),
            "every reached record is laid"
        );
        Ok(())
    }

    /// Answers the bounds check over this program's linear memory.
    fn bounds(&self) -> Result<BoundsPlugin> {
        Ok(BoundsPlugin::from(
            u64::try_from(self.memory.len())
                .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?,
        ))
    }

    /// Lays through the combination that chains `plugin`.
    fn lay<G, M>(&self, plugin: G, laying: Laying<'_, '_, M>) -> Result<Laid>
    where
        G: Plugin<Image> + Plugin<Bodies>,
        M: Emitter,
    {
        let Laying {
            bodies,
            entry,
            machine,
        } = laying;
        let mut bodies = bodies.clone();
        let runtime = polyasm(None).with_plugin(plugin);
        runtime.plugin().transform(Transforming {
            ir: &mut bodies,
            capabilities: &machine.capabilities(),
        })?;
        runtime.lay(Laying {
            bodies: &bodies,
            entry,
            machine,
        })
    }
}
