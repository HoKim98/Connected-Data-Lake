//! The warm-up that hands a machine every entry of the records placed on it.
//!
//! A machine that lowers a record whole from the calls the record takes reads
//! each entry a warm-up steps through
//! [`::polytime_core::machine::Machine::warmed`]. [`warming`] answers the
//! observer factory a process names through [`crate::observe`]: every stepped
//! instance reports its entries, and each entry into one of the named records
//! reaches the machine as one [`::polytime_core::warm::Warmed`], carrying the
//! argument registers, the stack pointer and the guest bytes it is entered
//! with. Each stepped instance hands the machine a bounded number of entries
//! of each record, so a record entered in a hot loop costs the machine that
//! many warm-ups and the rest of the run steps at full speed. [`warm_up`] is
//! the warm-up itself: every work a container publishes, stepped once.

use ::alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use ::polyasm_format::executable::STACK_POINTER;
use ::polytime_core::{
    environment::Environment,
    ir::Image,
    machine::Machine,
    observe::Observer,
    portable::error::Result as PortableResult,
    warm::{ObserverFactory, Warmed},
};
use ::std::sync::Mutex;
use ::wasm_direct_core::primitive::ShortPrimitive;

/// One stepped instance's reports, read for the entries of the named records.
struct Warming<M> {
    /// The program every entry belongs to.
    image: Arc<Image>,

    /// The records whose entries reach the machine.
    records: Arc<BTreeSet<u32>>,

    /// The machine every entry of a named record reaches.
    machine: Arc<Mutex<M>>,

    /// The most entries of one record this instance hands the machine.
    entries: usize,

    /// How many entries of each record this instance handed the machine.
    handed: BTreeMap<u32, usize>,
}

impl<M: Machine<Image>> Observer for Warming<M> {
    #[inline]
    fn retired(&mut self, _record: u32, _index: u32) {}

    /// Hands the entry to the machine where the record is one of the named
    /// ones; an entry the machine leaves is reported and the warm-up goes on.
    fn entered(&mut self, record: u32, environment: &mut dyn Environment) {
        if !self.records.contains(&record) {
            return;
        }
        let handed = self.handed.entry(record).or_default();
        if *handed >= self.entries {
            return;
        }
        *handed = handed.saturating_add(1);
        let registers = environment.registers().to_vec();
        let stack = registers
            .get(STACK_POINTER.number().to_usize())
            .copied()
            .unwrap_or_default();
        let linear = environment.linear();
        let warmed = match self.machine.lock() {
            Ok(mut machine) => machine.warmed(Warmed {
                program: &*self.image,
                record,
                registers: &registers,
                stack,
                linear,
            }),
            Err(_) => return,
        };
        if let Err(error) = warmed {
            ::wasm_direct_core::tracing::debug!(
                record,
                %error,
                "the machine leaves one warm-up entry"
            );
        }
    }

    #[inline]
    fn returned(&mut self, _environment: &mut dyn Environment) {}

    #[inline]
    fn read(&mut self, _at: u64, _bytes: &[u8]) {}

    #[inline]
    fn written(&mut self, _at: u64, _len: usize) {}

    #[inline]
    fn hosted(&mut self, _ordinal: u32, _arguments: &[u64], _answers: &[u64]) {}
}

/// Answers the observer factory that hands `machine` the stepped entries into
/// each of `records` of `image`, at most `entries` of one record per stepped
/// instance.
///
/// A process names it once through [`crate::observe`] before it opens the
/// instances its warm-up steps; the machine then holds what each entry
/// carried, and a compilation that places those records on it lowers them from
/// those entries.
pub fn warming<M>(
    image: Arc<Image>,
    records: BTreeSet<u32>,
    machine: Arc<Mutex<M>>,
    entries: usize,
) -> ObserverFactory
where
    M: Machine<Image> + Send + 'static,
{
    let records = Arc::new(records);
    Box::new(move |_stepped: &Image| -> Box<dyn Observer + Send> {
        Box::new(Warming {
            image: image.clone(),
            records: records.clone(),
            machine: machine.clone(),
            entries,
            handed: BTreeMap::new(),
        })
    })
}

/// Steps every work the container `source` publishes once on the stepping
/// lane, and answers how many of them finished.
///
/// Each work is instantiated over a host that serves no import, started, and
/// polled until it answers; a work whose instance stops or that traps counts
/// as one that left the warm-up early, and the warm-up goes on with the next.
pub fn warm_up(source: &[u8]) -> PortableResult<usize> {
    let module = crate::RuntimeWorkModule::decode(source)?
        .with_host(::polytime_machine_host::UnsupportedPortableHost)?;
    let mut finished = 0_usize;
    for id in module.ids().collect::<::alloc::vec::Vec<_>>() {
        let mut work = match module.get(id)?.instantiate() {
            Ok(work) => work,
            Err(stopped) => {
                ::wasm_direct_core::tracing::info!(
                    work = id,
                    %stopped,
                    "the warm-up leaves one work its instance stops"
                );
                continue;
            }
        };
        let mut poll = work.start();
        while matches!(poll, ::wasm_direct_core::dylib::abi::GuestPoll::Pending)
        {
            poll = work.poll();
        }
        let ready =
            matches!(poll, ::wasm_direct_core::dylib::abi::GuestPoll::Ready);
        ::wasm_direct_core::tracing::info!(
            work = id,
            ready,
            "the warm-up steps one work"
        );
        finished = finished.saturating_add(usize::from(ready));
    }
    Ok(finished)
}
