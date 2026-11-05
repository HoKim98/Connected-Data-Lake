//! The RNGD card as polytime's [`Machine`]: the target a record the
//! placement leaves to the card runs on.
//!
//! [`RngdMachine`] carries its deployment settings as fields and its two
//! halves behind its trait impls:
//!
//! - lowering: [`Machine::warmed`] traces each warm-up entry of a record over
//!   the lifted records ([`Tracer`]) and keeps the call as one observed bucket
//!   of that record; [`Machine::region`] lowers a record's buckets into the
//!   stage set its calls run ([`compile::prepare_stage_offloads`]: one static
//!   TUC command schedule per stage) and writes the stage set's bytes, one emit
//!   per byte. The machine steps no record itself, so every row and directive
//!   of a sequential walk stops here and a backend takes each record whole
//!   ([`Machine::WHOLE`]).
//! - serving: iterating a machine opens it over [`RngdMachine::source`] and
//!   answers the call sites it binds (`crate::offload`): each bound call enters
//!   the machine's resident entry, which traces it during warm-up, deploys the
//!   stages its buckets lower into and runs every served call on the card. The
//!   host reaches the open machine through [`Environment`]:
//!   [`Environment::read_at`] and [`Environment::write_at`] bring device bytes
//!   back on the guest range a host operation reads or writes (the whole memory
//!   as a work leaves it), [`Environment::returned`] marks a work that
//!   answered, [`Environment::retired`] an operator row the host ran; and
//!   through [`Observer::hosted`], every host call the guest makes.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
};

use polyasm_format::ir::Program;
use polytime_core::{
    Result,
    capability::{Capabilities, Ground},
    environment::{Calling, Environment, Ranged},
    ir::Image,
    machine::{
        Bounding, Called, Emitter, Finishing, Labeled, Machine, Regioning,
        Selecting, Trapped,
    },
    observe::Observer,
    warm::Warmed,
};
use polytime_machine_host::library::OffloadBinding;
use wasm_direct_core::error::bail;

use crate::RngdMachine;
use crate::compiler::{
    compile::{self, StagePlacement},
    store::{FsStore, Store},
    trace::{self, Entry, MAX_WORDS, ObservedBucket, StagePlan, Tracer},
};
use crate::consts::machine::{DIRECTORY, PES, PROFILE_SHARE, REGISTERS};

/// The stage set bytes of one record, or why it has none.
type Lowered = std::result::Result<Arc<[u8]>, String>;

/// The deployment settings every execution of this process reads: the
/// settings fields of the first machine that serves.
pub(crate) struct Settings {
    /// The PEs each device stage spans.
    pub(crate) pes: u32,
    /// Where the linear deployment writes its written-granule comparison.
    pub(crate) npu_dump: Option<PathBuf>,
    /// The share of the outer time a stored profile ranks a candidate by.
    pub(crate) profile_share: u64,
    /// Every guest fault on device pages goes to the log.
    pub(crate) host_visibility_trace: bool,
    /// Per-stage phase timing of every resident call.
    pub(crate) resident_timing: bool,
    /// Each program's steps of every device stage carry profile pairs
    /// beside the stage's own (layout `profile` "kinds").
    pub(crate) profile_kinds: bool,
    /// Wide inputs of every resident call go to the log.
    pub(crate) resident_trace: bool,
    /// Every residency decision goes to the log.
    pub(crate) residency_decisions: bool,
    /// Sealed pages a later epoch left clean stay sealed.
    pub(crate) seal_log: bool,
    /// Fresh ports from 64 KiB take guest pages of their own.
    pub(crate) own_pages: bool,
    /// Outputs a call writes whole stay resident whole.
    pub(crate) resident_whole: bool,
    /// Inputs compare the pages opened since their last call.
    pub(crate) opened_pages: bool,
    /// Outputs the guest reads at once come back with the call.
    pub(crate) eager_reads: bool,
}

impl Default for Settings {
    #[inline]
    fn default() -> Self {
        Self {
            pes: PES,
            npu_dump: None,
            profile_share: PROFILE_SHARE,
            host_visibility_trace: false,
            resident_timing: false,
            profile_kinds: false,
            resident_trace: false,
            residency_decisions: false,
            seal_log: true,
            own_pages: true,
            resident_whole: true,
            opened_pages: true,
            eager_reads: true,
        }
    }
}

/// The lowering half of one machine: the image it compiles for, the buckets
/// each record's warm-up calls traced, and the stage set each record lowers
/// into.
pub(crate) struct Lowering {
    image: Image,
    tracer: Tracer,
    /// The wasm-direct-fs store the stage program and constant files go to.
    store: Arc<dyn Store>,
    placement: StagePlacement,
    /// The traced warm-up calls of each record.
    observed: BTreeMap<u32, Vec<ObservedBucket>>,
    /// Each record's stage set bytes, lowered on the first question about
    /// the record.
    lowered: Mutex<BTreeMap<u32, Lowered>>,
}

impl Default for RngdMachine {
    #[inline]
    fn default() -> Self {
        let settings = Settings::default();
        Self {
            source: Arc::from(&[][..]),
            store: String::new(),
            directory: String::from(DIRECTORY),
            pes: settings.pes,
            lazy: false,
            linear: false,
            wait: false,
            served: BTreeSet::new(),
            dump: settings.npu_dump,
            profile_share: settings.profile_share,
            host_visibility_trace: settings.host_visibility_trace,
            resident_timing: settings.resident_timing,
            profile_kinds: settings.profile_kinds,
            resident_trace: settings.resident_trace,
            residency_decisions: settings.residency_decisions,
            seal_log: settings.seal_log,
            own_pages: settings.own_pages,
            resident_whole: settings.resident_whole,
            opened_pages: settings.opened_pages,
            eager_reads: settings.eager_reads,
            observe: None,
            lowering: OnceLock::new(),
            #[cfg(all(feature = "linux", target_os = "linux"))]
            serving: OnceLock::new(),
            open: None,
            registers: [0; REGISTERS],
            floats: [0; REGISTERS],
        }
    }
}

impl RngdMachine {
    /// The lowering half, opened over the settings at its first use.
    fn lowering(&self) -> std::result::Result<&Lowering, String> {
        self.lowering
            .get_or_init(|| {
                let store: Arc<dyn Store> = if self.store.is_empty() {
                    Arc::new(FsStore::attached_or_default().ok_or_else(
                        || {
                            String::from(
                                "the stage sets need a wasm-direct-fs root",
                            )
                        },
                    )?)
                } else {
                    Arc::new(FsStore::attach(&self.store))
                };
                Lowering::open(
                    &self.source,
                    store,
                    trace::gateway_placement(self.pes),
                )
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    /// The stage set bytes of `record`, lowered once from its buckets.
    fn lowered(&self, record: u32) -> Lowered {
        let lowering = self.lowering()?;
        let mut lowered = lowering
            .lowered
            .lock()
            .map_err(|_| String::from("the lowered stage sets"))?;
        lowered
            .entry(record)
            .or_insert_with(|| self.lower(lowering, record))
            .clone()
    }

    /// Lowers the buckets of `record` into its stage set and answers the
    /// stage set's bytes.
    fn lower(&self, lowering: &Lowering, record: u32) -> Lowered {
        let buckets = lowering
            .observed
            .get(&record)
            .map_or(&[][..], Vec::as_slice);
        if buckets.is_empty() {
            return Err(format!("record {record} has no traced warm-up call"));
        }
        let stages = StagePlan::derive(record, buckets)?
            .into_iter()
            .map(|plan| plan.stage)
            .collect::<Vec<_>>();
        let prepared = compile::prepare_stage_offloads(
            lowering.store.clone(),
            &self.source,
            &format!("{}/record{record}", self.directory),
            &stages,
            &lowering.placement,
        )?;
        let bytes = std::fs::read(&prepared.output).map_err(|error| {
            format!(
                "the stage set {} of record {record}: {error}",
                prepared.output.display()
            )
        })?;
        Ok(Arc::from(bytes))
    }

    /// The serving half: opens the machine over its settings at the first
    /// question and answers the module that binds its call sites.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    fn serving(&self) -> Option<&crate::offload::OffloadModule> {
        self.serving
            .get_or_init(|| {
                crate::offload::publish(Settings {
                    pes: self.pes,
                    npu_dump: self.dump.clone(),
                    profile_share: self.profile_share,
                    host_visibility_trace: self.host_visibility_trace,
                    resident_timing: self.resident_timing,
                    profile_kinds: self.profile_kinds,
                    resident_trace: self.resident_trace,
                    residency_decisions: self.residency_decisions,
                    seal_log: self.seal_log,
                    own_pages: self.own_pages,
                    resident_whole: self.resident_whole,
                    opened_pages: self.opened_pages,
                    eager_reads: self.eager_reads,
                });
                crate::offload::open(
                    &self.source,
                    self.lazy,
                    self.linear,
                    self.wait,
                    &self.served,
                )
                .inspect_err(|error| {
                    ::wasm_direct_core::tracing::warn!(
                        "Polytime device offload: {error}; candidate calls \
                         use their source bodies"
                    );
                })
                .ok()
                .flatten()
            })
            .as_ref()
    }

    /// The opened serving half, without opening it.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    fn served_module(&self) -> Option<&crate::offload::OffloadModule> {
        self.serving.get().and_then(Option::as_ref)
    }
}

impl Lowering {
    fn open(
        polyasm: &[u8],
        store: Arc<dyn Store>,
        placement: StagePlacement,
    ) -> std::result::Result<Self, String> {
        let image = crate::compiler::decode_image(polyasm)?;
        let tracer = Tracer::new(&image)?;
        Ok(Self {
            image,
            tracer,
            store,
            placement,
            observed: BTreeMap::new(),
            lowered: Mutex::new(BTreeMap::new()),
        })
    }
}

/// The observer factory of a warm-up: every stepped instance writes its
/// captures into the machine's `observe` directory.
impl From<RngdMachine> for polytime_core::warm::ObserverFactory {
    #[inline]
    fn from(machine: RngdMachine) -> Self {
        crate::lift::observe::recorder(machine.observe.unwrap_or_default())
    }
}

/// What the card offers a placement: its PE cores, AArch64 with no
/// operating system beneath, their memory the windows the runtime maps.
fn capabilities() -> Capabilities {
    Capabilities {
        ground: Ground::Bare,
        ..Capabilities::DPU
    }
}

/// The call sites the open machine binds, each entering the machine's
/// resident entry with its context.
impl<'a> IntoIterator for &'a RngdMachine {
    type IntoIter = core::slice::Iter<'a, OffloadBinding>;
    type Item = &'a OffloadBinding;

    fn into_iter(self) -> Self::IntoIter {
        cfg_select! {
            all(feature = "linux", target_os = "linux") => self
                .serving()
                .map_or(&[][..], crate::offload::OffloadModule::bindings)
                .iter(),
            _ => [].iter(),
        }
    }
}

impl Environment for RngdMachine {
    #[inline]
    fn capabilities(&self) -> Capabilities {
        capabilities()
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut []
    }

    /// Brings device bytes back on the range before the host reads it, and
    /// answers its bytes in the guest memory the machine serves.
    #[inline]
    fn read_at(&mut self, ranged: Ranged) -> Option<&[u8]> {
        self.write_at(ranged).map(|bytes| &*bytes)
    }

    /// Brings device bytes back on the range and opens its pages before the
    /// host writes it, and answers its bytes in the guest memory the machine
    /// serves; a range from guest address zero over the whole memory is the
    /// memory a work leaves, and every device byte on it comes back while
    /// the seals of its inputs stand for the next work.
    fn write_at(&mut self, ranged: Ranged) -> Option<&mut [u8]> {
        cfg_select! {
            all(feature = "linux", target_os = "linux") => {
                let Ranged { at, len } = ranged;
                let module = self.served_module()?;
                let whole = at == 0 && len == usize::MAX;
                let answered = if whole {
                    if let Err(error) = module.leave() {
                        ::wasm_direct_core::tracing::warn!(
                            "resident guest release: {error}"
                        );
                    }
                    Ok(module.guest())
                } else {
                    crate::offload::gate(
                        at,
                        Some(u64::try_from(len).unwrap_or(u64::MAX)),
                    )
                };
                let (start, bytes) = answered
                    .inspect_err(|error| {
                        ::wasm_direct_core::tracing::warn!(
                            "Polytime host operation gate: {error}"
                        );
                    })
                    .ok()
                    .flatten()?;
                let bytes = usize::try_from(bytes).ok()?;
                let start = core::ptr::with_exposed_provenance_mut::<u8>(
                    usize::try_from(start).ok()?,
                );
                // SAFETY: the range lies inside the guest mapping the
                // machine's last call ran over, and that mapping stands for
                // every host operation on it.
                Some(unsafe { core::slice::from_raw_parts_mut(start, bytes) })
            }
            _ => {
                let _ = ranged;
                None
            }
        }
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    #[inline]
    fn floats(&mut self) -> Option<&mut [u64]> {
        Some(&mut self.floats)
    }

    /// The card runs stages through the runtime and steps no record.
    #[inline]
    fn enter(&mut self, record: u32) -> Result<u32> {
        bail!(
            Unsupported,
            "the RNGD machine runs record {record} as a stage"
        )
    }

    /// An operator row the host runs joins the open call that computes it.
    #[inline]
    fn retired(&mut self, _record: u32, _index: u32) {
        #[cfg(all(feature = "linux", target_os = "linux"))]
        crate::offload::observe_row();
    }

    /// A work answered: the first answer after candidate calls ranks the
    /// candidates, and the first answer after traced buckets ends the
    /// warm-up and starts the deployment.
    #[inline]
    fn returned(&mut self) {
        #[cfg(all(feature = "linux", target_os = "linux"))]
        if let Some(module) = self.served_module() {
            module.answered();
        }
    }

    #[inline]
    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        bail!(
            Unsupported,
            "the RNGD machine reaches host operation {} through its runtime",
            calling.ordinal
        )
    }
}

/// Every host call the guest makes: a file read during warm-up names the
/// file a deployment maps address words to, and a close forgets its
/// descriptor.
impl Observer for RngdMachine {
    #[inline]
    fn retired(&mut self, record: u32, index: u32) {
        Environment::retired(self, record, index);
    }

    #[inline]
    fn entered(&mut self, _record: u32, _environment: &mut dyn Environment) {}

    #[inline]
    fn returned(&mut self, _environment: &mut dyn Environment) {
        Environment::returned(self);
    }

    #[inline]
    fn read(&mut self, _at: u64, _bytes: &[u8]) {}

    #[inline]
    fn written(&mut self, _at: u64, _len: usize) {}

    #[inline]
    fn hosted(&mut self, ordinal: u32, arguments: &[u64], _answers: &[u64]) {
        cfg_select! {
            all(feature = "linux", target_os = "linux") => {
                if let Some(id) = u8::try_from(ordinal)
                    .ok()
                    .and_then(polyasm_format::syscall::Id::from_byte)
                {
                    crate::offload::observe_host_call(id, arguments);
                }
            }
            _ => {
                let _ = (ordinal, arguments);
            }
        }
    }
}

/// Writes the body every registry row stops with: the machine takes records
/// whole. An operator row keeps the `Emitter` default.
macro stopped_rows(
    $($name:ident = $tag:literal => $layout:ident $(($named:tt))?
        => $banks:tt => $immediate:expr
        $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+
) {
    $(stopped_row! { $name $($family)? })+
}

/// Writes one row of [`stopped_rows`].
macro stopped_row {
    ($name:ident described) => {},
    ($name:ident $($family:ident)?) => {
        #[inline]
        fn ${concat(emit_, $name)}(
            &mut self,
            _operands: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            bail!(
                Unsupported,
                "the RNGD machine takes records whole and directs no {} row",
                stringify!($name)
            )
        }
    },
}

#[allow(
    non_snake_case,
    reason = "every row method carries its registry row's own spelling"
)]
impl Emitter for RngdMachine {
    /// One byte of a record's stage set.
    type Emit = u8;

    const REGISTERS: usize = REGISTERS;

    ::polyasm_format::opcode_registry!(stopped_rows);

    #[inline]
    fn select(
        &self,
        _selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        bail!(Unsupported, "the RNGD machine selects records whole")
    }

    /// Writes the stage set bytes [`Machine::region`] selected.
    #[inline]
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        let Finishing { emits, into } = finishing;
        let Some(room) = into.get_mut(..emits.len()) else {
            bail!(
                OutOfMemory,
                "a stage set of {} bytes over room for {}",
                emits.len(),
                into.len()
            )
        };
        room.copy_from_slice(emits);
        Ok(emits.len())
    }

    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "record {record} opened while one is open")
        }
        self.open = Some(record);
        Ok(())
    }

    #[inline]
    fn close(&mut self) -> Result<usize> {
        if self.open.take().is_none() {
            bail!(InvalidInput, "a record closed with none open")
        }
        Ok(0)
    }

    #[inline]
    fn emit_label(&mut self, _labeled: Labeled) -> Result<()> {
        Ok(())
    }

    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        bail!(
            Unsupported,
            "a stage enters record {} through its own command schedule",
            called.record
        )
    }

    #[inline]
    fn emit_trap(&mut self, _trapped: Trapped) -> Result<()> {
        bail!(Unsupported, "a stage answers TRAPPED through its runtime")
    }
}

impl<P: Program + ?Sized> Machine<P> for RngdMachine {
    const WHOLE: bool = true;

    /// Writes the stage set of the record, lowered from its warm-up buckets.
    fn region(&self, regioning: Regioning<'_, P, Self::Emit>) -> Result<usize> {
        let Regioning { into, record, .. } = regioning;
        let bytes = match self.lowered(record) {
            Ok(bytes) => bytes,
            Err(reason) => bail!(Unsupported, "record {record}: {reason}"),
        };
        let Some(room) = into.get_mut(..bytes.len()) else {
            bail!(
                OutOfMemory,
                "the stage set of record {record} takes {} bytes over room \
                 for {}",
                bytes.len(),
                into.len()
            )
        };
        room.copy_from_slice(&bytes);
        Ok(bytes.len())
    }

    /// The bytes of the record's stage set; zero for a record with no
    /// lowering.
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        self.lowered(bounding.record).map_or(0, |bytes| bytes.len())
    }

    /// Traces the entry over the lifted records and keeps it as one bucket of
    /// the record; a call whose bucket the record holds already adds nothing.
    fn warmed(&mut self, warmed: Warmed<'_, P>) -> Result<()> {
        let Warmed {
            record,
            registers,
            stack,
            linear,
            ..
        } = warmed;
        if let Err(reason) = self.lowering() {
            bail!(Unsupported, "record {record}: {reason}")
        }
        let Some(Ok(lowering)) = self.lowering.get_mut() else {
            bail!(Unsupported, "record {record}: the lowering stands closed")
        };
        let Some(protocol) = trace::protocol(&lowering.image, record) else {
            bail!(
                Unsupported,
                "record {record} takes an argument outside both protocols"
            )
        };
        let memory = linear.as_ptr();
        let capacity = linear.len() as u64;
        let array;
        let entry = match protocol {
            trace::Protocol::Words => {
                let Some(&at) = registers.first() else {
                    bail!(InvalidInput, "a words call enters with no array")
                };
                let start = usize::try_from(at).unwrap_or(usize::MAX);
                array = linear
                    .get(start..)
                    .unwrap_or_default()
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .take(MAX_WORDS)
                    .map(|word| u64::from_le_bytes(*word))
                    .collect::<Vec<_>>();
                Entry {
                    protocol,
                    file: &array,
                    words_at: at,
                    stack: 0,
                }
            }
            trace::Protocol::Registers => Entry {
                protocol,
                file: registers,
                words_at: 0,
                stack,
            },
        };
        // SAFETY: `linear` names `capacity` readable bytes for the call.
        let traced =
            unsafe { lowering.tracer.trace(record, &entry, memory, capacity) };
        let trace = match traced {
            Ok(trace) => trace,
            Err(reason) => bail!(Unsupported, "record {record}: {reason}"),
        };
        // SAFETY: as above.
        let Some(words) = (unsafe {
            trace::resolve(&trace.paths, protocol, entry.file, memory, capacity)
        }) else {
            bail!(InvalidData, "record {record}'s argument words leave memory")
        };
        let key = trace::bucket_key(&words, &trace.values());
        let buckets = lowering.observed.entry(record).or_default();
        if buckets.iter().all(|bucket| {
            trace::bucket_key(&bucket.words, &bucket.trace.values()) != key
        }) {
            buckets.push(ObservedBucket {
                words,
                trace,
                files: BTreeMap::new(),
            });
            if let Ok(mut lowered) = lowering.lowered.lock() {
                lowered.remove(&record);
            }
        }
        Ok(())
    }
}
