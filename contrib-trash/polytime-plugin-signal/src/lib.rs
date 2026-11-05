// SPDX-License-Identifier: GPL-2.0-or-later
//! Signal relations over the operations of a PolyASM program.

#![no_std]

extern crate alloc;
extern crate std;

mod consts;
mod engine;
mod linux;
mod memory;
mod program;
mod purpose;
mod types;

use alloc::{collections::BTreeMap, string::String, sync::Arc, vec::Vec};
use core::{alloc::GlobalAlloc, cell::RefCell};
use polyasm_format::{
    ir::{External, ExternalReturn, Program, Site},
    plugin::Role,
};
use polytime_core::{
    Result,
    plugin::{Guard, Plugin, Transforming},
};
use wasm_direct_core::{clap, error::bail};

#[derive(Clone, Default)]
struct Guarding(Option<Arc<dyn Guard + Send + Sync>>);

impl core::fmt::Debug for Guarding {
    fn fmt(
        &self,
        formatter: &mut core::fmt::Formatter<'_>,
    ) -> core::fmt::Result {
        formatter
            .debug_tuple("Guarding")
            .field(&self.0.as_ref().map(|guard| guard.name()))
            .finish()
    }
}

/// Establishes declared signal relations by reading each selected record.
///
/// The selected callable receives five scalar signal words in integer
/// registers 0 through 4 and returns its signal word in integer register 0.
/// Calls and memory accesses retain the semantics of the PolyASM operations.
#[derive(Debug, clap::Parser)]
#[command(next_help_heading = "PolyASM signals")]
pub struct SignalPlugin {
    /// Record ordinals; an empty selection reads the entry record.
    #[arg(
        long = "signal-record",
        env = "POLYTIME_SIGNAL_RECORDS",
        value_delimiter = ','
    )]
    records: Vec<u32>,

    /// Per-record result relations, written as ordinal=relation for every
    /// body.
    #[arg(
        long = "signal-purpose",
        env = "POLYTIME_SIGNAL_PURPOSES",
        value_delimiter = ',',
        conflicts_with_all = ["records", "rules"]
    )]
    purposes: Vec<String>,

    /// Purpose records receiving their five words through one memory argument.
    #[arg(
        long = "signal-memory-record",
        requires = "purposes",
        value_delimiter = ','
    )]
    memory_records: Vec<u32>,

    /// Owned state frames, written as record:input_words:output_words.
    /// Zero output words selects a scalar result; positive sizes select
    /// a fully initialized returned frame.
    #[arg(long = "signal-frame-record", value_delimiter = ',')]
    frame_records: Vec<String>,

    /// Input bit ordering hints, written as record:argument:bit_offset.
    /// Every input retains its complete domain.
    #[arg(long = "signal-input-order", env = "POLYTIME_SIGNAL_INPUT_ORDER", value_delimiter = ',')]
    input_order: Vec<String>,

    /// Per-body executable relations, written as record=program_path.
    /// Each relation receives the original inputs followed by the results.
    #[arg(long = "signal-relation", value_delimiter = ',')]
    relations: Vec<String>,

    #[arg(skip)]
    related: BTreeMap<u32, Vec<u8>>,

    /// Signal declarations: hold, paired, or 176 little-endian bytes in hex.
    #[arg(
        long = "signal-rule",
        env = "POLYTIME_SIGNAL_RULES",
        value_delimiter = ',',
        default_value = "hold"
    )]
    rules: Vec<String>,

    /// Supply the five signal words through one read-only memory argument.
    #[arg(long = "signal-memory-input", env = "POLYTIME_SIGNAL_MEMORY_INPUT")]
    memory_input: bool,

    /// Decision node capacity of each record analysis.
    #[arg(
        long = "signal-nodes",
        env = "POLYTIME_SIGNAL_NODES",
        default_value_t = 262144
    )]
    nodes: u32,

    /// Simultaneously retained paths of each record analysis.
    #[arg(
        long = "signal-paths",
        env = "POLYTIME_SIGNAL_PATHS",
        default_value_t = 128
    )]
    paths: u32,

    /// Instruction and Boolean work capacity of each record analysis.
    #[arg(
        long = "signal-steps",
        env = "POLYTIME_SIGNAL_STEPS",
        default_value_t = 1000000
    )]
    steps: u32,

    #[arg(skip)]
    externals: BTreeMap<Vec<u8>, External>,

    #[arg(skip)]
    arguments: Vec<ExternalReturn>,

    #[arg(skip)]
    memory: memory::Memory,

    #[arg(skip)]
    depth: Guarding,

    #[arg(skip)]
    answers: RefCell<Vec<(u32, types::Outcome)>>,

    #[arg(skip)]
    failure: RefCell<Option<(Site, types::Outcome)>>,
}

impl Default for SignalPlugin {
    fn default() -> Self {
        let options = types::Options::default();
        Self {
            records: Vec::new(),
            purposes: Vec::new(),
            memory_records: Vec::new(),
            frame_records: Vec::new(),
            input_order: Vec::new(),
            relations: Vec::new(),
            related: BTreeMap::new(),
            rules: alloc::vec![String::from("hold")],
            memory_input: false,
            nodes: options.nodes,
            paths: options.paths,
            steps: options.steps,
            externals: BTreeMap::new(),
            arguments: Vec::new(),
            memory: memory::Memory::default(),
            depth: Guarding::default(),
            answers: RefCell::new(Vec::new()),
            failure: RefCell::new(None),
        }
    }
}

impl Clone for SignalPlugin {
    fn clone(&self) -> Self {
        Self {
            records: self.records.clone(),
            purposes: self.purposes.clone(),
            memory_records: self.memory_records.clone(),
            frame_records: self.frame_records.clone(),
            input_order: self.input_order.clone(),
            relations: self.relations.clone(),
            related: self.related.clone(),
            rules: self.rules.clone(),
            memory_input: self.memory_input,
            nodes: self.nodes,
            paths: self.paths,
            steps: self.steps,
            externals: self.externals.clone(),
            arguments: self.arguments.clone(),
            memory: self.memory.clone(),
            depth: self.depth.clone(),
            answers: RefCell::new(Vec::new()),
            failure: RefCell::new(None),
        }
    }
}

impl<A, C> From<(Self, A, C)> for SignalPlugin
where
    A: GlobalAlloc + Send + Sync + 'static,
    C: Fn() -> bool + Send + Sync + 'static,
{
    fn from((mut plugin, allocator, checkpoint): (Self, A, C)) -> Self {
        plugin.memory = memory::Memory::from((allocator, checkpoint));
        plugin.answers.get_mut().clear();
        *plugin.failure.get_mut() = None;
        plugin
    }
}

impl From<(Self, BTreeMap<Vec<u8>, External>)> for SignalPlugin {
    fn from(
        (mut plugin, externals): (Self, BTreeMap<Vec<u8>, External>),
    ) -> Self {
        plugin.externals = externals;
        plugin.answers.get_mut().clear();
        *plugin.failure.get_mut() = None;
        plugin
    }
}

impl From<(Self, BTreeMap<u32, Vec<u8>>)> for SignalPlugin {
    fn from((mut plugin, related): (Self, BTreeMap<u32, Vec<u8>>)) -> Self {
        plugin.related = related;
        plugin
    }
}

impl From<(Self, Vec<ExternalReturn>)> for SignalPlugin {
    fn from((mut plugin, arguments): (Self, Vec<ExternalReturn>)) -> Self {
        plugin.arguments = arguments;
        plugin.answers.get_mut().clear();
        *plugin.failure.get_mut() = None;
        plugin
    }
}

impl From<(Self, Arc<dyn Guard + Send + Sync>)> for SignalPlugin {
    fn from((mut plugin, guard): (Self, Arc<dyn Guard + Send + Sync>)) -> Self {
        plugin.depth = Guarding(Some(guard));
        plugin.answers.get_mut().clear();
        *plugin.failure.get_mut() = None;
        plugin
    }
}

impl SignalPlugin {
    fn declaration(rule: &str) -> Option<types::Rule> {
        match rule {
            "hold" => Some(types::Rule::hold()),
            "paired" => Some(types::Rule::paired()),
            hex => {
                if hex.len() != types::Rule::ENCODED_BYTES * 2 {
                    return None;
                }
                let mut bytes = [0; types::Rule::ENCODED_BYTES];
                for (byte, pair) in
                    bytes.iter_mut().zip(hex.as_bytes().chunks_exact(2))
                {
                    let high = char::from(pair[0]).to_digit(16)?;
                    let low = char::from(pair[1]).to_digit(16)?;
                    *byte = u8::try_from(high * 16 + low).ok()?;
                }
                types::Rule::from_le_bytes(&bytes)
            }
        }
    }

    fn report(site: Site, outcome: types::Outcome) -> Result<()> {
        bail!(
            InvalidInput,
            "signal status {} at record {} instruction {} counter {} rule {} inputs {:?} output {} steps {} nodes {} paths {}",
            outcome.status,
            site.record,
            site.index,
            outcome.instruction,
            outcome.rule,
            outcome.arguments,
            outcome.output,
            outcome.steps,
            outcome.nodes,
            outcome.paths,
        )
    }

    fn observed(site: Site, outcome: types::Outcome) {
        wasm_direct_core::tracing::info!(
            name: "signal_analysis",
            target: "polytime::signal",
            record = site.record,
            index = site.index,
            counter = outcome.instruction,
            status = outcome.status,
            rule = outcome.rule,
            nodes = outcome.nodes,
            paths = outcome.paths,
            steps = outcome.steps,
            argument_0 = outcome.arguments[0],
            argument_1 = outcome.arguments[1],
            argument_2 = outcome.arguments[2],
            argument_3 = outcome.arguments[3],
            argument_4 = outcome.arguments[4],
            output = outcome.output,
        );
    }
}

impl Guard for SignalPlugin {
    fn name(&self) -> Role {
        Role::Signal
    }

    fn admits_record(&self, record: u32) -> bool {
        self.failure.borrow().is_none()
            && self.answers.borrow().iter().any(|(ordinal, outcome)| {
                *ordinal == record && outcome.status == 0
            })
    }

    fn settled(&self, _record: u32) -> Result<()> {
        match *self.failure.borrow() {
            Some((site, outcome)) => Self::report(site, outcome),
            None => Ok(()),
        }
    }
}

impl<Ir: Program + ?Sized> Plugin<Ir> for SignalPlugin {
    fn transform(&self, transforming: Transforming<'_, Ir>) -> Result<()> {
        self.answers.borrow_mut().clear();
        *self.failure.borrow_mut() = None;
        let ir = &*transforming.ir;
        let options = types::Options {
            nodes: self.nodes,
            paths: self.paths,
            steps: self.steps,
            reserved: 0,
        };
        let Some(selected) = purpose::select(self, ir, options) else {
            let outcome = types::Outcome {
                status: 4,
                ..types::Outcome::default()
            };
            let site = Site {
                record: ir.entry().unwrap_or(0),
                index: 0,
            };
            Self::observed(site, outcome);
            *self.failure.borrow_mut() = Some((site, outcome));
            return Self::report(site, outcome);
        };
        for (record, task) in selected {
            let analyzed = if let Some(bytes) = task.relation {
                let relation = polytime_core::ir::Image::try_linked(polytime_core::ir::LinkedBytes {
                    bytes, heap_end: None,
                })?;
                program::relate(ir, record, &relation, options, &self.memory, task.frame, &task.order,
                    self.depth.0.as_deref().map(|guard| guard as &dyn Guard))
            } else { program::analyze(
                ir,
                record,
                &task.rules,
                options,
                &self.memory,
                task.frame,
                &task.order,
                &self.externals,
                &self.arguments,
                self.depth.0.as_deref().map(|guard| guard as &dyn Guard),
            ) };
            Self::observed(analyzed.site, analyzed.outcome);
            self.answers.borrow_mut().push((record, analyzed.outcome));
            if analyzed.outcome.status != 0 {
                *self.failure.borrow_mut() =
                    Some((analyzed.site, analyzed.outcome));
                if analyzed.arguments.len() > 5 {
                    bail!(InvalidInput, "signal status {} at record {} instruction {} frame {:?} output {}",
                        analyzed.outcome.status, record, analyzed.site.index,
                        analyzed.arguments, analyzed.outcome.output);
                }
                return Self::report(analyzed.site, analyzed.outcome);
            }
        }
        Ok(())
    }
}
